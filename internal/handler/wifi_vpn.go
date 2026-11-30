package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	lookupDomainIPs        = net.LookupIP
	wireguardConfigDir     = "/etc/wireguard"
	openWrtHotplugIfaceDir = "/etc/hotplug.d/iface"
)

func safePathInDir(baseDir, fileName string) (string, error) {
	if strings.Contains(fileName, "/") || strings.Contains(fileName, "\\") || fileName == "" || fileName == "." || fileName == ".." {
		return "", fmt.Errorf("invalid filename: %q", fileName)
	}
	cleanDir := filepath.Clean(baseDir)
	cleanPath := filepath.Clean(filepath.Join(cleanDir, fileName))
	if filepath.Dir(cleanPath) != cleanDir {
		return "", fmt.Errorf("path escapes directory: %s", cleanPath)
	}
	return cleanPath, nil
}

func isForbiddenWireguardUCIKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "preup", "postup", "predown", "postdown", "saveconfig", "pre_up", "post_up", "pre_down", "post_down", "save_config":
		return true
	default:
		return false
	}
}

func (d *Dispatcher) handleGetWifiInfo(req json.RawMessage) (interface{}, error) {
	devices, _ := d.uci.GetSections("wireless", "wifi-device")
	interfaces, _ := d.uci.GetSections("wireless", "wifi-iface")

	resp := make(map[string]interface{})
	for _, dev := range devices {
		out, _ := d.uci.Show("wireless." + dev)
		info := parseUCIShowSection(out)

		ifaceList := make([]map[string]interface{}, 0)
		for _, iface := range interfaces {
			parent, _ := d.uci.Get("wireless", iface, "device")
			if parent != dev {
				continue
			}

			ifaceOut, _ := d.uci.Show("wireless." + iface)
			ifaceInfo := parseUCIShowSection(ifaceOut)
			ifaceInfo["interface_name"] = iface
			ifaceList = append(ifaceList, ifaceInfo)
		}

		info["interfaces"] = ifaceList
		resp[dev] = info
	}

	netSections, _ := d.uci.GetSections("network", "interface")
	availableNetworks := make([]string, 0)
	for _, name := range netSections {
		proto, _ := d.uci.Get("network", name, "proto")
		if proto == "static" {
			availableNetworks = append(availableNetworks, name)
		}
	}
	resp["available_networks"] = availableNetworks

	return resp, nil
}

func (d *Dispatcher) handleSetWifiInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	if payload.Data == nil {
		return nil, fmt.Errorf("missing data")
	}

	var data map[string]map[string]interface{}
	err := json.Unmarshal(payload.Data, &data)

	// If hierarchical unmarshal fails, try flat format
	if err != nil {
		var flatData map[string]interface{}
		if err2 := json.Unmarshal(payload.Data, &flatData); err2 != nil {
			return nil, fmt.Errorf("invalid wifi data format: %v", err)
		}

		ifaceName, _ := flatData["interface"].(string)
		if ifaceName == "" {
			ifaceName, _ = flatData["interface_name"].(string)
		}

		radioName, _ := flatData["radio"].(string)
		if radioName == "" && ifaceName != "" {
			radioName, _ = d.uci.Get("wireless", ifaceName, "device")
		}

		if radioName == "" {
			radioName = "radio0"
		}

		if ifaceName != "" {
			flatData["interface_name"] = ifaceName
			data = map[string]map[string]interface{}{
				radioName: {
					"interfaces": []interface{}{flatData},
				},
			}
		} else {
			data = map[string]map[string]interface{}{
				radioName: flatData,
			}
		}
	}

	for radioName, radioConfig := range data {
		if !strings.HasPrefix(radioName, "radio") {
			continue
		}
		if _, devErr := validateWirelessDeviceName(radioName); devErr != nil {
			return nil, devErr
		}

		for _, key := range []string{"channel", "htmode", "cell_density"} {
			if value, ok := radioConfig[key]; ok {
				if err := d.uci.Set("wireless", radioName, key, fmt.Sprintf("%v", value)); err != nil {
					return nil, err
				}
			}
		}

		rawInterfaces, ok := radioConfig["interfaces"]
		if !ok {
			continue
		}

		interfaces, ok := rawInterfaces.([]interface{})
		if !ok {
			continue
		}

		for _, rawInterface := range interfaces {
			iface, ok := rawInterface.(map[string]interface{})
			if !ok {
				continue
			}

			ifaceName, _ := iface["interface_name"].(string)
			if ifaceName == "" {
				continue
			}
			if !uciOptionKeyPattern.MatchString(ifaceName) {
				return nil, fmt.Errorf("invalid wireless interface section: %q", ifaceName)
			}

			if err := d.uci.Set("wireless", ifaceName, "device", radioName); err != nil {
				return nil, err
			}

			for _, key := range []string{"mode", "ssid", "key", "encryption", "network", "mesh_id"} {
				if value, ok := iface[key]; ok {
					if err := d.uci.Set("wireless", ifaceName, key, fmt.Sprintf("%v", value)); err != nil {
						return nil, err
					}
				}
			}

			if value, ok := iface["disabled"]; ok {
				disabled := "0"
				if b, ok := value.(bool); ok && b {
					disabled = "1"
				}
				if s, ok := value.(string); ok && (s == "1" || strings.EqualFold(s, "true")) {
					disabled = "1"
				}
				if err := d.uci.Set("wireless", ifaceName, "disabled", disabled); err != nil {
					return nil, err
				}
			}
		}
	}

	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	_, _ = d.runArgs(30*time.Second, "wifi", "reload")
	d.notifyWifiChanged()

	return map[string]interface{}{
		"reloaded": true,
	}, nil
}

func (d *Dispatcher) handleScanWifi(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Band   string `json:"band"`
			Device string `json:"device"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	dev := strings.TrimSpace(p.Device)
	if dev == "" {
		dev = d.selectRadioByBand(p.Band)
	}
	if dev == "" {
		dev = "radio0"
	}
	cleanDev, err := validateWirelessDeviceName(dev)
	if err != nil {
		return nil, err
	}

	scanPayload, err := json.Marshal(map[string]string{"device": cleanDev})
	if err != nil {
		return nil, err
	}
	out, err := d.runArgs(30*time.Second, "ubus", "call", "iwinfo", "scan", string(scanPayload))
	if err != nil {
		out, err = d.runArgs(30*time.Second, "iwinfo", cleanDev, "scan")
	}

	trimmed := strings.TrimSpace(out)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed), nil
	}
	return map[string]string{"scan_result": out}, err
}

func (d *Dispatcher) selectRadioByBand(pref string) string {
	if pref == "" {
		pref = "2g"
	}

	out, err := d.runArgs(5*time.Second, "ubus", "call", "network.wireless", "status")
	if err != nil {
		if pref == "5g" {
			return "radio1"
		}
		return "radio0"
	}

	var status map[string]struct {
		Config map[string]interface{} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		if pref == "5g" {
			return "radio1"
		}
		return "radio0"
	}

	for name, radio := range status {
		if band, ok := radio.Config["band"].(string); ok && band == pref {
			return name
		}
	}

	if pref == "5g" {
		return "radio1"
	}
	return "radio0"
}

func (d *Dispatcher) ensureWWANInterface() error {
	if err := d.uci.Set("network", "wwan", "", "interface"); err != nil {
		return err
	}
	if err := d.uci.Set("network", "wwan", "proto", "dhcp"); err != nil {
		return err
	}
	return d.uci.Commit("network")
}

func (d *Dispatcher) removeExistingSTAInterfaces() error {
	ifaces, _ := d.uci.GetSections("wireless", "wifi-iface")
	for i := len(ifaces) - 1; i >= 0; i-- {
		iface := ifaces[i]
		mode, _ := d.uci.Get("wireless", iface, "mode")
		if mode == "sta" {
			if err := d.uci.Delete("wireless", iface, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *Dispatcher) disableMeshInterfaces() {
	ifaces, _ := d.uci.GetSections("wireless", "wifi-iface")
	for _, iface := range ifaces {
		mode, _ := d.uci.Get("wireless", iface, "mode")
		if mode == "mesh" {
			_ = d.uci.Set("wireless", iface, "disabled", "1")
		}
	}
}

func (d *Dispatcher) handleSetWifiRelay(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			SSID       string `json:"ssid"`
			BSSID      string `json:"bssid"`
			Key        string `json:"key"`
			Encryption string `json:"encryption"`
			Band       string `json:"band"`
			Apply      *bool  `json:"apply"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if p.SSID == "" {
		return nil, fmt.Errorf("missing ssid")
	}

	apply := true
	if p.Apply != nil {
		apply = *p.Apply
	}

	if p.Encryption == "none" && p.Key != "" {
		return nil, fmt.Errorf("key must not be provided when encryption is none")
	}
	if (strings.HasPrefix(p.Encryption, "psk") || p.Encryption == "sae") && p.Key == "" {
		return nil, fmt.Errorf("key is required for the selected encryption")
	}

	if err := d.ensureWWANInterface(); err != nil {
		return nil, err
	}
	if err := d.removeExistingSTAInterfaces(); err != nil {
		return nil, err
	}

	dev := d.selectRadioByBand(p.Band)
	sectionName := "wifinet4"
	if err := d.uci.Set("wireless", sectionName, "", "wifi-iface"); err != nil {
		return nil, err
	}

	for key, value := range map[string]string{
		"device":   dev,
		"network":  "wwan",
		"mode":     "sta",
		"ssid":     p.SSID,
		"disabled": "0",
	} {
		if err := d.uci.Set("wireless", sectionName, key, value); err != nil {
			return nil, err
		}
	}

	if p.BSSID != "" {
		if err := d.uci.Set("wireless", sectionName, "bssid", p.BSSID); err != nil {
			return nil, err
		}
	}
	if p.Encryption != "" {
		if err := d.uci.Set("wireless", sectionName, "encryption", p.Encryption); err != nil {
			return nil, err
		}
	} else {
		if err := d.uci.Set("wireless", sectionName, "encryption", "none"); err != nil {
			return nil, err
		}
	}
	if p.Key != "" {
		if err := d.uci.Set("wireless", sectionName, "key", p.Key); err != nil {
			return nil, err
		}
	}

	d.disableMeshInterfaces()

	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	if err := d.uci.Commit("network"); err != nil {
		return nil, err
	}

	if apply {
		_, _ = d.runArgs(30*time.Second, "wifi", "reload")
		d.notifyWifiChanged()
	}

	return map[string]interface{}{
		"ssid":  p.SSID,
		"band":  p.Band,
		"apply": apply,
	}, nil
}

func (d *Dispatcher) hasDefaultRouteV4() bool {
	out, err := d.runArgs(5*time.Second, "ip", "route", "show", "default")
	return err == nil && strings.TrimSpace(out) != ""
}

func (d *Dispatcher) recoverDefaultRoute() bool {
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.runArgs(10*time.Second, "ifup", "wan")
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.runArgs(10*time.Second, "ifup", "wwan")
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.runArgs(20*time.Second, "/etc/init.d/network", "reload")
	return d.hasDefaultRouteV4()
}

func (d *Dispatcher) handleDeleteWifiRelay(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Apply *bool `json:"apply"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil && string(req) != "" && string(req) != "null" {
		return nil, err
	}
	p := payload.Data

	apply := true
	if p.Apply != nil {
		apply = *p.Apply
	}

	if err := d.removeExistingSTAInterfaces(); err != nil {
		return nil, err
	}
	d.disableMeshInterfaces()

	_ = d.uci.Delete("network", "wwan", "")
	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	_ = d.uci.Commit("network")

	defaultRouteRestored := true
	if apply {
		_, _ = d.runArgs(30*time.Second, "wifi", "reload")
		d.notifyWifiChanged()
		if !d.hasDefaultRouteV4() {
			defaultRouteRestored = d.recoverDefaultRoute()
		}
	}

	return map[string]interface{}{
		"apply":                  apply,
		"default_route_restored": defaultRouteRestored,
	}, nil
}

func (d *Dispatcher) handleGetWireguardVpn(req json.RawMessage) (interface{}, error) {
	if d.distro != nil && d.distro.IsOpenWrt() {
		return d.handleGetWireguardVpnOpenWrt()
	}
	return d.handleGetWireguardVpnGeneric()
}

// handleGetWireguardVpnOpenWrt reads WireGuard config from UCI (OpenWrt native).
func (d *Dispatcher) handleGetWireguardVpnOpenWrt() (interface{}, error) {
	iface := make(map[string]interface{})
	proto, _ := d.uci.Get("network", "wg0", "proto")
	if proto == "wireguard" {
		out, _ := d.uci.Show("network.wg0")
		iface = parseUCIShowSection(out)
	}

	peers := make([]map[string]interface{}, 0)
	sections, _ := d.uci.GetSections("network", "wireguard_wg0")
	for _, name := range sections {
		sectionOut, _ := d.uci.Show("network." + name)
		peer := parseUCIShowSection(sectionOut)
		peer["_name"] = name
		peers = append(peers, peer)
	}

	return map[string]interface{}{
		"interface": iface,
		"peers":     peers,
	}, nil
}

// handleGetWireguardVpnGeneric reads WireGuard config from /etc/wireguard/wg0.conf (Ubuntu/CentOS).
func (d *Dispatcher) handleGetWireguardVpnGeneric() (interface{}, error) {
	confPath, err := safePathInDir(wireguardConfigDir, "wg0.conf")
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		return map[string]interface{}{
			"interface": map[string]interface{}{},
			"peers":     []map[string]interface{}{},
		}, nil
	}

	iface, peers := parseWireguardConf(string(data))

	return map[string]interface{}{
		"interface": iface,
		"peers":     peers,
	}, nil
}

func (d *Dispatcher) handleSetWireguardVpn(req json.RawMessage) (interface{}, error) {
	if d.distro != nil && d.distro.IsOpenWrt() {
		return d.handleSetWireguardVpnOpenWrt(req)
	}
	return d.handleSetWireguardVpnGeneric(req)
}

func (d *Dispatcher) handleResetWireguardVpn(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface   string `json:"interface"`
			FlushRoutes *bool  `json:"flush_routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil && string(req) != "" && string(req) != "null" {
		return nil, err
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "wg0"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	flushRoutes := true
	if payload.Data.FlushRoutes != nil {
		flushRoutes = *payload.Data.FlushRoutes
	}

	if d.distro != nil && d.distro.IsOpenWrt() {
		endpointHosts := make([]string, 0)
		peerSections := make([]string, 0)
		if d.uci != nil {
			peerSections, _ = d.uci.GetSections("network", "wireguard_"+iface)
			for _, peer := range peerSections {
				if host, err := d.uci.Get("network", peer, "endpoint_host"); err == nil {
					host = strings.TrimSpace(host)
					if host != "" {
						endpointHosts = append(endpointHosts, host)
					}
				}
			}
		}

		_, _ = d.runArgs(15*time.Second, "ifdown", iface)
		if d.uci != nil {
			_ = d.uci.Delete("network", iface, "")
			for i := len(peerSections) - 1; i >= 0; i-- {
				if err := d.uci.Delete("network", peerSections[i], ""); err != nil {
					return nil, err
				}
			}
			if err := d.uci.Commit("network"); err != nil {
				return nil, err
			}

			zones, _ := d.uci.GetSections("firewall", "zone")
			for _, zone := range zones {
				name, _ := d.uci.Get("firewall", zone, "name")
				if name == "wan" {
					_ = d.uci.DelList("firewall", zone, "network", iface)
					_ = d.uci.Commit("firewall")
					_, _ = d.runArgs(10*time.Second, "/etc/init.d/firewall", "reload")
					break
				}
			}
		}

		if flushRoutes {
			_, _ = d.runArgs(10*time.Second, "ip", "route", "flush", "dev", iface, "proto", "static")
			d.cleanupStaticRoutesByHosts(endpointHosts)
		}
		_ = d.deleteOpenWrtVpnRoutesHotplugScript(iface)

		return map[string]interface{}{
			"interface":    iface,
			"flush_routes": flushRoutes,
			"distro":       "openwrt",
		}, nil
	}

	_, _ = d.runArgs(30*time.Second, "wg-quick", "down", iface)
	if confPath, pathErr := safePathInDir(wireguardConfigDir, iface+".conf"); pathErr == nil {
		_ = os.Remove(confPath)
	}
	if flushRoutes {
		_, _ = d.runArgs(10*time.Second, "ip", "route", "flush", "dev", iface, "proto", "static")
	}

	return map[string]interface{}{
		"interface":    iface,
		"flush_routes": flushRoutes,
		"distro":       "generic",
	}, nil
}

func (d *Dispatcher) handleReloadNetworkAsync(req json.RawMessage) (interface{}, error) {
	if d == nil || d.exec == nil {
		return nil, fmt.Errorf("executor unavailable")
	}

	go func() {
		if _, err := d.runArgs(20*time.Second, "/etc/init.d/network", "reload"); err != nil {
			log.Printf("reload_network_async failed: %v", err)
		}
	}()

	return map[string]interface{}{
		"scheduled": true,
		"async":     true,
		"op":        "reload_network_async",
	}, nil
}

func (d *Dispatcher) cleanupStaticRoutesByHosts(hosts []string) {
	seen := make(map[string]struct{})
	for _, rawHost := range hosts {
		for _, cidr := range endpointHostToCIDRs(rawHost) {
			if _, ok := seen[cidr]; ok {
				continue
			}
			seen[cidr] = struct{}{}
			_, _ = d.runArgs(10*time.Second, "ip", "route", "del", cidr, "proto", "static")
		}
	}
}

func endpointHostToCIDRs(rawHost string) []string {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return nil
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return []string{ip.String() + "/32"}
		}
		return []string{ip.String() + "/128"}
	}

	if strings.Count(host, ":") == 1 && !strings.Contains(host, "]") {
		parts := strings.SplitN(host, ":", 2)
		if len(parts) == 2 {
			host = parts[0]
		}
	}

	ips, err := lookupDomainIPs(host)
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		cidr := ""
		if ip.To4() != nil {
			cidr = ip.String() + "/32"
		} else {
			cidr = ip.String() + "/128"
		}
		if _, ok := seen[cidr]; ok {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}

	return out
}

// handleSetWireguardVpnOpenWrt configures WireGuard via UCI (OpenWrt native).
func (d *Dispatcher) handleSetWireguardVpnOpenWrt(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface map[string]interface{}   `json:"interface"`
			Peers     []map[string]interface{} `json:"peers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.Interface == nil {
		return nil, fmt.Errorf("missing data.interface")
	}
	if err := validateWireguardPeerRoutingPolicy(payload.Data.Peers); err != nil {
		return nil, err
	}
	if err := validateWGFieldValues(payload.Data.Interface); err != nil {
		return nil, err
	}
	for _, peer := range payload.Data.Peers {
		if err := validateWGFieldValues(peer); err != nil {
			return nil, err
		}
	}

	privKey, _ := d.uci.Get("network", "wg0", "private_key")
	if pk, ok := payload.Data.Interface["private_key"].(string); ok && pk != "" {
		privKey = stripWGControlChars(pk)
	}

	_ = d.uci.Delete("network", "wg0", "")
	peerSections, _ := d.uci.GetSections("network", "wireguard_wg0")
	for i := len(peerSections) - 1; i >= 0; i-- {
		if err := d.uci.Delete("network", peerSections[i], ""); err != nil {
			return nil, err
		}
	}

	if err := d.uci.Set("network", "wg0", "", "interface"); err != nil {
		return nil, err
	}
	if err := d.uci.Set("network", "wg0", "proto", "wireguard"); err != nil {
		return nil, err
	}
	for k, v := range payload.Data.Interface {
		if k == "_name" || k == "_type" || k == "proto" || k == "private_key" || isForbiddenWireguardUCIKey(k) {
			continue
		}
		if !uciOptionKeyPattern.MatchString(k) {
			return nil, fmt.Errorf("invalid wireguard interface option key: %q", k)
		}
		if slice, ok := toStringSlice(v); ok {
			cleaned := make([]string, 0, len(slice))
			for _, s := range slice {
				cleaned = append(cleaned, stripWGControlChars(s))
			}
			if err := d.uci.SetList("network", "wg0", k, cleaned); err != nil {
				return nil, err
			}
		} else {
			if err := d.uci.Set("network", "wg0", k, stripWGControlChars(fmt.Sprintf("%v", v))); err != nil {
				return nil, err
			}
		}
	}
	if privKey != "" {
		if err := d.uci.Set("network", "wg0", "private_key", privKey); err != nil {
			return nil, err
		}
	}

	for _, peer := range payload.Data.Peers {
		name, err := d.uci.Add("network", "wireguard_wg0")
		if err != nil {
			return nil, err
		}
		for k, v := range peer {
			if k == "_name" || k == "_type" || k == "interface" || isForbiddenWireguardUCIKey(k) {
				continue
			}
			if !uciOptionKeyPattern.MatchString(k) {
				return nil, fmt.Errorf("invalid wireguard peer option key: %q", k)
			}
			if slice, ok := toStringSlice(v); ok {
				cleaned := make([]string, 0, len(slice))
				for _, s := range slice {
					cleaned = append(cleaned, stripWGControlChars(s))
				}
				if err := d.uci.SetList("network", name, k, cleaned); err != nil {
					return nil, err
				}
			} else {
				if err := d.uci.Set("network", name, k, stripWGControlChars(fmt.Sprintf("%v", v))); err != nil {
					return nil, err
				}
			}
		}
	}

	if err := d.uci.Commit("network"); err != nil {
		return nil, err
	}

	// Ensure wg0 is in the 'wan' firewall zone
	zones, _ := d.uci.GetSections("firewall", "zone")
	for _, zone := range zones {
		name, _ := d.uci.Get("firewall", zone, "name")
		if name == "wan" {
			currentNetworks, _ := d.uci.GetList("firewall", zone, "network")
			alreadyExists := false
			for _, netName := range currentNetworks {
				if netName == "wg0" {
					alreadyExists = true
					break
				}
			}
			if !alreadyExists {
				_ = d.uci.AddList("firewall", zone, "network", "wg0")
				_ = d.uci.Commit("firewall")
				_, _ = d.runArgs(10*time.Second, "/etc/init.d/firewall", "reload")
			}
			break
		}
	}

	_, _ = d.runArgs(15*time.Second, "ifdown", "wg0")
	out, err := d.runArgs(30*time.Second, "ifup", "wg0")
	resp := map[string]interface{}{}
	if err != nil {
		resp["ifup_exit_code"] = 1
		resp["apply_output"] = out
	}
	return resp, nil
}

// handleSetWireguardVpnGeneric configures WireGuard via wg-quick conf (Ubuntu/CentOS).
func (d *Dispatcher) handleSetWireguardVpnGeneric(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface map[string]interface{}   `json:"interface"`
			Peers     []map[string]interface{} `json:"peers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.Interface == nil {
		return nil, fmt.Errorf("missing data.interface")
	}
	if err := validateWireguardPeerRoutingPolicy(payload.Data.Peers); err != nil {
		return nil, err
	}
	if err := validateWGFieldValues(payload.Data.Interface); err != nil {
		return nil, err
	}
	for _, peer := range payload.Data.Peers {
		if err := validateWGFieldValues(peer); err != nil {
			return nil, err
		}
	}

	// Build wg-quick style config using strict key whitelist
	conf := buildWireguardConf(payload.Data.Interface, payload.Data.Peers)

	if err := os.MkdirAll(wireguardConfigDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create %s: %v", wireguardConfigDir, err)
	}
	confPath, err := safePathInDir(wireguardConfigDir, "wg0.conf")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		return nil, fmt.Errorf("failed to write wg0.conf: %v", err)
	}
	_ = os.Chmod(confPath, 0600)

	// Apply: down then up
	_, _ = d.runArgs(15*time.Second, "wg-quick", "down", "wg0")
	out, applyErr := d.runArgs(30*time.Second, "wg-quick", "up", "wg0")
	resp := map[string]interface{}{}
	if applyErr != nil {
		resp["wg_quick_exit_code"] = 1
		resp["apply_output"] = out
	}
	return resp, nil
}

func (d *Dispatcher) handleGetWireguardVpnStatus(req json.RawMessage) (interface{}, error) {
	out, err := d.runArgs(10*time.Second, "wg", "show")
	return map[string]string{"status": out}, err
}

func validateWireguardPeerRoutingPolicy(peers []map[string]interface{}) error {
	for i, peer := range peers {
		disabled, explicit := parseRouteAllowedIPsDisabled(peer["route_allowed_ips"])
		if !explicit || !disabled {
			continue
		}

		allowed := normalizeAllowedIPsFromPeer(peer["allowed_ips"])
		if len(allowed) == 1 && isHostOnlyCIDR(allowed[0]) {
			return fmt.Errorf(
				"invalid peer[%d] config: route_allowed_ips=0 with single host allowed_ips=%q is forbidden; use allowed_ips=0.0.0.0/0 and control traffic via set_vpn_routes",
				i,
				allowed[0],
			)
		}
	}

	return nil
}

func parseRouteAllowedIPsDisabled(value interface{}) (disabled bool, explicit bool) {
	switch v := value.(type) {
	case nil:
		return false, false
	case bool:
		return !v, true
	case float64:
		return v == 0, true
	case int:
		return v == 0, true
	case string:
		normalized := strings.TrimSpace(strings.ToLower(v))
		switch normalized {
		case "", "0", "false", "off", "no":
			return true, true
		case "1", "true", "on", "yes":
			return false, true
		default:
			return false, true
		}
	default:
		return false, true
	}
}

func normalizeAllowedIPsFromPeer(value interface{}) []string {
	raw := make([]string, 0)
	if arr, ok := toStringSlice(value); ok {
		raw = append(raw, arr...)
	} else if s, ok := value.(string); ok {
		raw = append(raw, strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n'
		})...)
	}

	out := make([]string, 0, len(raw))
	for _, item := range raw {
		norm, err := normalizeCIDR(item)
		if err == nil && norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func isHostOnlyCIDR(cidr string) bool {
	parts := strings.Split(strings.TrimSpace(cidr), "/")
	if len(parts) != 2 {
		return false
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return prefix == 32 || prefix == 128
}

func (d *Dispatcher) handleGenerateWireguardKeys(req json.RawMessage) (interface{}, error) {
	if d.distro != nil && d.distro.IsOpenWrt() {
		return d.handleGenerateWireguardKeysOpenWrt()
	}
	return d.handleGenerateWireguardKeysGeneric()
}

// handleGenerateWireguardKeysOpenWrt generates keys once and stores them under /etc/wireguard.
func (d *Dispatcher) handleGenerateWireguardKeysOpenWrt() (interface{}, error) {
	syncWireguardPrivateKey := func(privateKey string) error {
		if d.uci == nil {
			return nil
		}
		if err := d.uci.Set("network", "wg0", "", "interface"); err != nil {
			return err
		}
		if err := d.uci.Set("network", "wg0", "proto", "wireguard"); err != nil {
			return err
		}
		if err := d.uci.Set("network", "wg0", "private_key", privateKey); err != nil {
			return err
		}
		return d.uci.Commit("network")
	}

	if err := os.MkdirAll(wireguardConfigDir, 0700); err != nil {
		return nil, err
	}
	privKeyPath, err := safePathInDir(wireguardConfigDir, "wg0_private.key")
	if err != nil {
		return nil, err
	}
	pubKeyPath, err := safePathInDir(wireguardConfigDir, "wg0_public.key")
	if err != nil {
		return nil, err
	}

	readKey := func(path string) (string, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		key := strings.TrimSpace(string(data))
		if key == "" {
			return "", fmt.Errorf("empty key file: %s", path)
		}
		return key, nil
	}

	priv, privErr := readKey(privKeyPath)
	pub, pubErr := readKey(pubKeyPath)
	if privErr == nil && pubErr == nil {
		_ = os.Chmod(privKeyPath, 0600)
		if err := syncWireguardPrivateKey(priv); err != nil {
			return nil, err
		}
		return map[string]string{"public_key": pub}, nil
	}

	privOut, err := d.runArgs(5*time.Second, "wg", "genkey")
	if err != nil {
		return nil, err
	}
	priv = strings.TrimSpace(privOut)

	pubOut, err := d.runArgsWithInput(5*time.Second, priv, "wg", "pubkey")
	if err != nil {
		return nil, err
	}
	pub = strings.TrimSpace(pubOut)

	if err := os.WriteFile(privKeyPath, []byte(priv+"\n"), 0600); err != nil {
		return nil, fmt.Errorf("failed to write private key file: %v", err)
	}
	_ = os.Chmod(privKeyPath, 0600)

	if err := os.WriteFile(pubKeyPath, []byte(pub+"\n"), 0600); err != nil {
		return nil, fmt.Errorf("failed to write public key file: %v", err)
	}
	_ = os.Chmod(pubKeyPath, 0600)

	if err := syncWireguardPrivateKey(priv); err != nil {
		return nil, err
	}

	return map[string]string{"public_key": pub}, nil
}

// handleGenerateWireguardKeysGeneric generates keys and stores private key in wg0.conf (Ubuntu/CentOS).
func (d *Dispatcher) handleGenerateWireguardKeysGeneric() (interface{}, error) {
	privOut, err := d.runArgs(5*time.Second, "wg", "genkey")
	if err != nil {
		return nil, err
	}
	priv := stripWGControlChars(privOut)

	pubOut, err := d.runArgsWithInput(5*time.Second, priv, "wg", "pubkey")
	if err != nil {
		return nil, err
	}
	pub := strings.TrimSpace(pubOut)

	if err := os.MkdirAll(wireguardConfigDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create %s: %v", wireguardConfigDir, err)
	}
	confPath, err := safePathInDir(wireguardConfigDir, "wg0.conf")
	if err != nil {
		return nil, err
	}

	content := fmt.Sprintf("[Interface]\nPrivateKey = %s\n", priv)
	if err := os.WriteFile(confPath, []byte(content), 0600); err != nil {
		return nil, fmt.Errorf("failed to write wg0.conf: %v", err)
	}
	_ = os.Chmod(confPath, 0600)

	return map[string]string{"public_key": pub}, nil
}

func (d *Dispatcher) handleGetIpsecVpn(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleSetIpsecVpn(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleGetIpsecVpnStatus(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleGetVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string `json:"interface"`
		} `json:"data"`
	}
	if len(bytes.TrimSpace(req)) > 0 {
		if err := json.Unmarshal(req, &payload); err != nil {
			return nil, err
		}
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "wg0"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	out, err := d.runArgs(10*time.Second, "ip", "route", "show", "dev", iface, "proto", "static")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, err
	}

	return map[string]interface{}{
		"interface": iface,
		"routes":    parseRouteTable(out),
	}, nil
}

func (d *Dispatcher) handleSetVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string          `json:"interface"`
			Mode      string          `json:"mode"`
			Routes    json.RawMessage `json:"routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		log.Printf("handleSetVpnRoutes: unmarshal failed: %v", err)
		return nil, err
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "wg0"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	mode := payload.Data.Mode
	if mode == "" {
		mode = "selective"
	}

	log.Printf(
		"handleSetVpnRoutes: start interface=%s mode=%s raw_routes_bytes=%d",
		iface,
		mode,
		len(payload.Data.Routes),
	)

	if mode != "selective" {
		log.Printf("handleSetVpnRoutes: unsupported mode interface=%s mode=%s", iface, mode)
		return nil, fmt.Errorf("unsupported mode: %s", mode)
	}

	routes, err := parseRouteTargets(payload.Data.Routes)
	if err != nil {
		log.Printf("handleSetVpnRoutes: parse routes failed interface=%s err=%v", iface, err)
		return nil, err
	}
	if len(routes) == 0 {
		log.Printf("handleSetVpnRoutes: missing routes interface=%s", iface)
		return nil, fmt.Errorf("missing routes")
	}
	log.Printf("handleSetVpnRoutes: selective routes parsed interface=%s count=%d", iface, len(routes))

	isOpenWrt := d.distro != nil && d.distro.IsOpenWrt()
	if _, err := d.runArgs(10*time.Second, "ip", "route", "flush", "dev", iface, "proto", "static"); err != nil {
		log.Printf("handleSetVpnRoutes: flush existing routes failed interface=%s err=%v", iface, err)
	} else {
		log.Printf("handleSetVpnRoutes: flushed existing routes interface=%s", iface)
	}

	added := 0
	failed := 0

	for _, route := range routes {
		if _, err := d.runArgs(10*time.Second, "ip", "route", "add", route.dest, "dev", iface, "proto", "static"); err == nil {
			added++
		} else {
			failed++
			log.Printf("handleSetVpnRoutes: add selective route failed interface=%s dest=%s err=%v", iface, route.dest, err)
		}
	}

	if isOpenWrt {
		if err := d.writeOpenWrtVpnRoutesHotplugScript(iface, routes); err != nil {
			log.Printf("handleSetVpnRoutes: write hotplug script failed interface=%s err=%v", iface, err)
			return nil, err
		}
		log.Printf("handleSetVpnRoutes: wrote hotplug script interface=%s routes=%d", iface, len(routes))
	}

	log.Printf("handleSetVpnRoutes: completed interface=%s mode=%s added=%d failed=%d", iface, mode, added, failed)

	return map[string]interface{}{
		"interface": iface,
		"mode":      mode,
		"added":     added,
		"failed":    failed,
	}, nil
}

func (d *Dispatcher) writeOpenWrtVpnRoutesHotplugScript(iface string, routes []routeTarget) error {
	cleanIface, err := validateIfaceName(iface)
	if err != nil {
		return err
	}

	scriptPath, err := openWrtVpnRoutesHotplugScriptPath(cleanIface)
	if err != nil {
		return err
	}

	var script strings.Builder
	script.WriteString("#!/bin/sh\n")
	script.WriteString("[ \"$ACTION\" = \"ifup\" ] || exit 0\n")
	script.WriteString(fmt.Sprintf("[ \"$INTERFACE\" = \"%s\" ] || exit 0\n", cleanIface))
	for _, route := range routes {
		cleanDest, cidrErr := normalizeCIDR(route.dest)
		if cidrErr != nil {
			return cidrErr
		}
		script.WriteString(fmt.Sprintf("ip route replace %s dev %s proto static\n", cleanDest, cleanIface))
	}

	if err := os.MkdirAll(openWrtHotplugIfaceDir, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(scriptPath, []byte(script.String()), 0755); err != nil {
		return err
	}
	return os.Chmod(scriptPath, 0755)
}

func (d *Dispatcher) deleteOpenWrtVpnRoutesHotplugScript(iface string) error {
	cleanIface, err := validateIfaceName(iface)
	if err != nil {
		return err
	}

	scriptPath, err := openWrtVpnRoutesHotplugScriptPath(cleanIface)
	if err != nil {
		return err
	}
	err = os.Remove(scriptPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func openWrtVpnRoutesHotplugScriptPath(iface string) (string, error) {
	cleanIface, err := validateIfaceName(iface)
	if err != nil {
		return "", err
	}
	return safePathInDir(openWrtHotplugIfaceDir, "99-clawwrt-wg-vpn-routes-"+cleanIface)
}

func (d *Dispatcher) handleSetVpnDomainRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string   `json:"interface"`
			Domains   []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "wg0"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	domains := make([]string, 0, len(payload.Data.Domains))
	seenDomains := make(map[string]struct{}, len(payload.Data.Domains))
	for _, domain := range payload.Data.Domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		key := strings.ToLower(domain)
		if _, ok := seenDomains[key]; ok {
			continue
		}
		seenDomains[key] = struct{}{}
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("missing domains")
	}

	resolvedRoutes := make([]string, 0)
	seenRoutes := make(map[string]struct{})
	failedDomains := make([]string, 0)

	for _, domain := range domains {
		ips, err := lookupDomainIPs(domain)
		if err != nil {
			failedDomains = append(failedDomains, domain)
			continue
		}

		addedForDomain := 0
		for _, ip := range ips {
			ipv4 := ip.To4()
			if ipv4 == nil {
				continue
			}
			route := ipv4.String() + "/32"
			if _, ok := seenRoutes[route]; ok {
				continue
			}
			if _, err := d.runArgs(10*time.Second, "ip", "route", "replace", route, "dev", iface, "proto", "static"); err != nil {
				continue
			}
			seenRoutes[route] = struct{}{}
			resolvedRoutes = append(resolvedRoutes, route)
			addedForDomain++
		}

		if addedForDomain == 0 {
			failedDomains = append(failedDomains, domain)
		}
	}

	sort.Strings(resolvedRoutes)
	if len(resolvedRoutes) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses resolved from domains")
	}

	return map[string]interface{}{
		"interface":       iface,
		"domains":         domains,
		"resolved_routes": resolvedRoutes,
		"added":           len(resolvedRoutes),
		"failed":          len(failedDomains),
		"failed_domains":  failedDomains,
	}, nil
}

func (d *Dispatcher) handleDeleteVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string          `json:"interface"`
			FlushAll  bool            `json:"flush_all"`
			Routes    json.RawMessage `json:"routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "wg0"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	deleted := 0
	failed := 0
	if payload.Data.FlushAll {
		if _, err := d.runArgs(10*time.Second, "ip", "route", "flush", "dev", iface, "proto", "static"); err != nil {
			failed = 1
		} else {
			deleted = -1
		}
	} else {
		routes, err := parseRouteTargets(payload.Data.Routes)
		if err != nil {
			return nil, err
		}
		if len(routes) == 0 {
			return nil, fmt.Errorf("missing routes")
		}

		for _, route := range routes {
			if _, err := d.runArgs(10*time.Second, "ip", "route", "del", route.dest, "dev", iface, "proto", "static"); err == nil {
				deleted++
			} else {
				failed++
			}
		}
	}

	_ = d.deleteOpenWrtVpnRoutesHotplugScript(iface)

	return map[string]interface{}{
		"interface": iface,
		"deleted":   deleted,
		"failed":    failed,
		"flush_all": payload.Data.FlushAll,
	}, nil
}
