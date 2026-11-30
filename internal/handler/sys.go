package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/version"
)

func (d *Dispatcher) handleGetSysInfo(req json.RawMessage) (interface{}, error) {
	return sysutil.CollectSysInfo(d.start), nil
}

func (d *Dispatcher) handleGetNetworkInterfaces(req json.RawMessage) (interface{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	res := []map[string]interface{}{}
	for _, i := range ifaces {
		addrs, _ := i.Addrs()
		ips := []string{}
		for _, addr := range addrs {
			ips = append(ips, addr.String())
		}
		res = append(res, map[string]interface{}{
			"name":      i.Name,
			"mtu":       i.MTU,
			"hwaddr":    i.HardwareAddr.String(),
			"flags":     i.Flags.String(),
			"addresses": ips,
		})
	}
	return res, nil
}

func (d *Dispatcher) getSelectedAuthServer() string {
	val, _ := d.uci.Get("wifidogx", "common", "selected_auth_server")
	return strings.TrimSpace(val)
}

func (d *Dispatcher) getSelectedLongConn() string {
	if val, err := d.uci.Get("wifidogx", "common", "selected_long_conn"); err == nil && strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	sections, err := d.uci.GetSections("wifidogx", "longconn")
	if err == nil && len(sections) > 0 {
		return strings.TrimSpace(sections[0])
	}
	return ""
}

func (d *Dispatcher) getLongConnMode(section string) string {
	if section == "" {
		return ""
	}
	val, _ := d.uci.Get("wifidogx", section, "long_conn_mode")
	return val
}

func (d *Dispatcher) handleGetStatus(req json.RawMessage) (interface{}, error) {
	info := sysutil.CollectSysInfo(d.start)
	selected := d.getSelectedAuthServer()

	authMode := "Bypass"
	if mode, _ := d.uci.Get("clawwrt", "main", "auth_mode"); mode != "" {
		switch strings.TrimSpace(mode) {
		case "0":
			authMode = "Cloud"
		case "2":
			authMode = "Local"
		}
	} else if modeStr, _ := d.uci.Get("wifidogx", "common", "auth_server_mode"); modeStr != "" {
		switch strings.ToLower(strings.TrimSpace(modeStr)) {
		case "cloud":
			authMode = "Cloud"
		case "local":
			authMode = "Local"
		}
	}

	internetConnectivity := "no"
	if out, err := d.runArgs(5*time.Second, "ip", "route", "show", "default"); err == nil && strings.TrimSpace(out) != "" {
		internetConnectivity = "yes"
	}

	authServerReachable := "no"
	if d.wdctlx != nil && d.wdctlx.IsAvailable() {
		authServerReachable = "yes"
	}

	authServer := map[string]interface{}{}
	if selected != "" {
		hostname, _ := d.uci.Get("wifidogx", selected, "auth_server_hostname")
		port, _ := d.uci.Get("wifidogx", selected, "auth_server_port")
		path, _ := d.uci.Get("wifidogx", selected, "auth_server_path")
		authServer["hostname"] = hostname
		authServer["port"] = atoiDefault(port, 0)
		authServer["path"] = path
	}

	gatewaySettings := make([]map[string]interface{}, 0)
	sections, _ := d.uci.GetSections("wifidogx", "gateway")
	for _, section := range sections {
		iface := d.getFirstNonEmptyUCIOption("wifidogx", section, "gateway_name", "gateway_interface", "gw_interface")
		gatewayID := d.getFirstNonEmptyUCIOption("wifidogx", section, "gateway_id", "gw_id")
		ipv4 := d.getFirstNonEmptyUCIOption("wifidogx", section, "gateway_subnetv4", "gw_address_v4")
		ipv6 := d.getFirstNonEmptyUCIOption("wifidogx", section, "gateway_subnetv6", "gw_address_v6")
		channel := d.getFirstNonEmptyUCIOption("wifidogx", section, "gateway_channel", "gw_channel")
		gatewaySettings = append(gatewaySettings, map[string]interface{}{
			"interface":  nonEmptyOrDefault(iface, "N/A"),
			"gateway_id": nonEmptyOrDefault(gatewayID, "N/A"),
			"ipv4":       nonEmptyOrDefault(ipv4, "N/A"),
			"ipv6":       nonEmptyOrDefault(ipv6, "N/A"),
			"channel":    nonEmptyOrDefault(channel, "N/A"),
		})
	}

	fw4Enabled, _ := d.uci.Get("wifidogx", "common", "fw4_enable")
	antiNAT, _ := d.uci.Get("wifidogx", "common", "enable_anti_nat")
	delConntrack, _ := d.uci.Get("wifidogx", "common", "enable_del_conntrack")
	gwPort, _ := d.uci.Get("wifidogx", "common", "gw_port")
	gwHTTPSPort, _ := d.uci.Get("wifidogx", "common", "gw_https_port")
	checkInterval := d.getFirstNonEmptyUCIOption("wifidogx", "common", "check_interval", "checkinterval")
	clientTimeout := d.getFirstNonEmptyUCIOption("wifidogx", "common", "client_timeout", "clienttimeout")

	return map[string]interface{}{
		"service":               "apfree-wifidog",
		"version":               version.Version,
		"uptime":                formatDurationCompact(time.Since(d.start)),
		"uptime_seconds":        info.WifidogUptime,
		"has_been_restarted":    "no",
		"restart_orig_pid":      0,
		"auth_server_mode":      authMode,
		"portal_auth":           "Enabled",
		"bypass_mode":           map[string]string{"Cloud": "No", "Local": "No", "Bypass": "Yes"}[authMode],
		"gateway_port":          atoiDefault(gwPort, 2060),
		"https_port":            atoiDefault(gwHTTPSPort, 8443),
		"check_interval":        atoiDefault(checkInterval, 60),
		"client_timeout":        atoiDefault(clientTimeout, 5),
		"internet_connectivity": internetConnectivity,
		"auth_server_reachable": authServerReachable,
		"selected_auth_server":  selected,
		"auth_server":           authServer,
		"gateway_settings":      gatewaySettings,
		"system_resources": map[string]interface{}{
			"system_uptime_seconds": info.SysUptime,
			"free_memory_kb":        info.SysMemFree,
			"load_average":          info.SysLoad,
			"cpu_usage_percent":     info.CPUUsage,
			"cpu_temperature_c":     info.CPUTemp,
			"netfilter_conntrack":   info.NFConntrackCount,
		},
		"firewall_features": map[string]interface{}{
			"fw4_enabled":           isTruthy(fw4Enabled),
			"anti_nat_enabled":      isTruthy(antiNAT),
			"del_conntrack_enabled": isTruthy(delConntrack),
		},
	}, nil
}

func nonEmptyOrDefault(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func valueOrDefault(v string, err error, fallback string) string {
	if err != nil || strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (d *Dispatcher) handleShell(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Command string `json:"command"`
			Timeout int    `json:"timeout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if p.Command == "" {
		return nil, fmt.Errorf("empty command")
	}
	if len(p.Command) > 512 {
		log.Printf("Shell command too long (%d > 512)", len(p.Command))
		return nil, fmt.Errorf("command too long: %d bytes", len(p.Command))
	}
	log.Printf("Executing shell command (len=%d)", len(p.Command))

	timeout := time.Duration(p.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}

	out, err := d.exec.Run(p.Command, timeout)
	response := map[string]interface{}{
		"output":    out,
		"exit_code": 0,
	}
	if err != nil {
		response["exit_code"] = 1
		response["error"] = err.Error()
	}
	return response, nil
}

func (d *Dispatcher) handleVersion(req json.RawMessage) (interface{}, error) {
	return map[string]interface{}{
		"version":    version.Version,
		"git_commit": version.GitCommit,
		"build_time": version.BuildTime,
	}, nil
}

func (d *Dispatcher) handleRebootDevice(req json.RawMessage) (interface{}, error) {
	go func() {
		time.Sleep(1 * time.Second)
		_, _ = d.runArgs(5*time.Second, "reboot")
	}()
	return "rebooting...", nil
}

func (d *Dispatcher) handleGetAuthServer(req json.RawMessage) (interface{}, error) {
	section := d.getSelectedAuthServer()
	if section == "" {
		return nil, fmt.Errorf("no selected_auth_server")
	}

	hostname, _ := d.uci.Get("wifidogx", section, "auth_server_hostname")
	port, _ := d.uci.Get("wifidogx", section, "auth_server_port")
	path, _ := d.uci.Get("wifidogx", section, "auth_server_path")

	return map[string]interface{}{
		"hostname": hostname,
		"port":     atoiDefault(port, 0),
		"path":     path,
	}, nil
}

func (d *Dispatcher) handleSetAuthServer(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Hostname string `json:"hostname"`
			Port     string `json:"port"`
			Path     string `json:"path"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	section := d.getSelectedAuthServer()
	if section == "" {
		return nil, fmt.Errorf("no selected_auth_server")
	}

	if p.Hostname != "" {
		if err := d.uci.Set("wifidogx", section, "auth_server_hostname", p.Hostname); err != nil {
			return nil, err
		}
	}
	if p.Port != "" {
		if err := d.uci.Set("wifidogx", section, "auth_server_port", p.Port); err != nil {
			return nil, err
		}
	}
	if p.Path != "" {
		if err := d.uci.Set("wifidogx", section, "auth_server_path", p.Path); err != nil {
			return nil, err
		}
	}

	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

func (d *Dispatcher) handleGetMqttServer(req json.RawMessage) (interface{}, error) {
	section := d.getSelectedLongConn()
	if section == "" {
		return nil, fmt.Errorf("no selected_long_conn")
	}

	hostname, _ := d.uci.Get("wifidogx", section, "mqtt_server_hostname")
	port, _ := d.uci.Get("wifidogx", section, "mqtt_server_port")
	username, _ := d.uci.Get("wifidogx", section, "mqtt_username")
	password, _ := d.uci.Get("wifidogx", section, "mqtt_password")

	return map[string]interface{}{
		"hostname": hostname,
		"port":     atoiDefault(port, 0),
		"username": username,
		"password": password,
		"use_ssl":  d.getLongConnMode(section) == "mqtts",
	}, nil
}

func (d *Dispatcher) handleSetMqttServer(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Hostname string `json:"hostname"`
			Port     string `json:"port"`
			Username string `json:"username"`
			Password string `json:"password"`
			UseSSL   bool   `json:"use_ssl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	section := d.getSelectedLongConn()
	if section == "" {
		return nil, fmt.Errorf("no selected_long_conn")
	}

	for key, value := range map[string]string{
		"mqtt_server_hostname": p.Hostname,
		"mqtt_server_port":     p.Port,
		"mqtt_username":        p.Username,
		"mqtt_password":        p.Password,
	} {
		if value != "" {
			if err := d.uci.Set("wifidogx", section, key, value); err != nil {
				return nil, err
			}
		}
	}

	mode := "mqtt"
	if p.UseSSL {
		mode = "mqtts"
	}
	if err := d.uci.Set("wifidogx", section, "long_conn_mode", mode); err != nil {
		return nil, err
	}

	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

func (d *Dispatcher) handleGetWebsocketServer(req json.RawMessage) (interface{}, error) {
	section := d.getSelectedLongConn()
	if section == "" {
		return nil, fmt.Errorf("no selected_long_conn")
	}

	hostname, _ := d.uci.Get("wifidogx", section, "ws_server_hostname")
	port, _ := d.uci.Get("wifidogx", section, "ws_server_port")
	path, _ := d.uci.Get("wifidogx", section, "ws_server_path")

	return map[string]interface{}{
		"hostname": hostname,
		"port":     atoiDefault(port, 0),
		"path":     path,
		"use_ssl":  d.getLongConnMode(section) == "wss",
	}, nil
}

func (d *Dispatcher) handleSetWebsocketServer(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Hostname string `json:"hostname"`
			Port     string `json:"port"`
			Path     string `json:"path"`
			UseSSL   bool   `json:"use_ssl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	section := d.getSelectedLongConn()
	if section == "" {
		return nil, fmt.Errorf("no selected_long_conn")
	}

	for key, value := range map[string]string{
		"ws_server_hostname": p.Hostname,
		"ws_server_port":     p.Port,
		"ws_server_path":     p.Path,
	} {
		if value != "" {
			if err := d.uci.Set("wifidogx", section, key, value); err != nil {
				return nil, err
			}
		}
	}

	mode := "ws"
	if p.UseSSL {
		mode = "wss"
	}
	if err := d.uci.Set("wifidogx", section, "long_conn_mode", mode); err != nil {
		return nil, err
	}

	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

const localPortalPageName = "page.html"

func sanitizeLocalPortalPage(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
		return "", fmt.Errorf("invalid portal path: %q", raw)
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid portal path: %q", raw)
		}
	}
	cleaned := strings.TrimLeft(trimmed, "/")
	if cleaned == "" {
		return "", fmt.Errorf("invalid portal path: %q", raw)
	}
	return cleaned, nil
}

func resolveLocalPortalURL(getOption func(config, section, option string) (string, error)) string {
	serverAddr, addrErr := getOption("clawwrt", "main", "server_addr")
	serverPort, portErr := getOption("clawwrt", "main", "server_port")
	useSSL, sslErr := getOption("clawwrt", "main", "use_ssl")

	addr := valueOrDefault(serverAddr, addrErr, "127.0.0.1")
	port := atoiDefault(serverPort, 8001)
	if portErr != nil || strings.TrimSpace(serverPort) == "" || port <= 0 {
		port = 8001
	}
	if sslErr != nil {
		useSSL = ""
	}

	scheme := "http"
	if isTruthy(useSSL) {
		scheme = "https"
	}

	return fmt.Sprintf("%s://%s/%s", scheme, net.JoinHostPort(strings.TrimSpace(addr), strconv.Itoa(port)), localPortalPageName)
}

func (d *Dispatcher) resolveLocalPortalURL() string {
	if d == nil || d.uci == nil {
		return resolveLocalPortalURL(func(string, string, string) (string, error) { return "", fmt.Errorf("uci not available") })
	}
	return resolveLocalPortalURL(d.uci.Get)
}

func (d *Dispatcher) resolveLocalPortalURLWithPage(page string) string {
	if d == nil || d.uci == nil {
		return resolveLocalPortalURLWithCustomPage(func(string, string, string) (string, error) { return "", fmt.Errorf("uci not available") }, page)
	}
	return resolveLocalPortalURLWithCustomPage(d.uci.Get, page)
}

func resolveLocalPortalURLWithCustomPage(getOption func(config, section, option string) (string, error), page string) string {
	serverAddr, addrErr := getOption("clawwrt", "main", "server_addr")
	serverPort, portErr := getOption("clawwrt", "main", "server_port")
	useSSL, sslErr := getOption("clawwrt", "main", "use_ssl")

	addr := valueOrDefault(serverAddr, addrErr, "127.0.0.1")
	port := atoiDefault(serverPort, 8001)
	if portErr != nil || strings.TrimSpace(serverPort) == "" || port <= 0 {
		port = 8001
	}
	if sslErr != nil {
		useSSL = ""
	}

	scheme := "http"
	if isTruthy(useSSL) {
		scheme = "https"
	}

	trimmedPage := strings.TrimLeft(strings.TrimSpace(page), "/")
	if trimmedPage == "" {
		trimmedPage = localPortalPageName
	}

	return fmt.Sprintf("%s://%s/%s", scheme, net.JoinHostPort(strings.TrimSpace(addr), strconv.Itoa(port)), trimmedPage)
}

func (d *Dispatcher) handleGetLocalPortal(req json.RawMessage) (interface{}, error) {
	return map[string]interface{}{"portal": d.resolveLocalPortalURL()}, nil
}

func isWdctlxSuccessResponse(response string) bool {
	trimmed := strings.TrimSpace(response)
	return trimmed == "Yes" || trimmed == "OK"
}

func buildSetLocalPortalCommand(portal string) string {
	return fmt.Sprintf("set_local_portal %s", portal)
}

func (d *Dispatcher) handleSetLocalPortal(req json.RawMessage) (interface{}, error) {
	log.Printf("set_local_portal: request received")
	if d.wdctlx == nil {
		log.Printf("set_local_portal: wdctlx client is nil")
		return nil, fmt.Errorf("wdctlx not available")
	}

	if !d.wdctlx.IsAvailable() {
		log.Printf("set_local_portal: wdctlx socket is not available at %s", d.wdctlx.SockPath())
		return nil, fmt.Errorf("wdctlx not available")
	}

	var payload struct {
		Data struct {
			Portal string `json:"portal"`
		} `json:"data"`
	}
	if len(bytes.TrimSpace(req)) > 0 {
		if err := json.Unmarshal(req, &payload); err != nil {
			log.Printf("set_local_portal: failed to unmarshal request: %v", err)
			return nil, fmt.Errorf("invalid request: %w", err)
		}
	}

	cleanPage, err := sanitizeLocalPortalPage(payload.Data.Portal)
	if err != nil {
		return nil, err
	}

	portalURL := d.resolveLocalPortalURL()
	if cleanPage != "" {
		// If a specific portal name is provided, use it to override the default page.html
		portalURL = d.resolveLocalPortalURLWithPage(cleanPage)
	}

	command := buildSetLocalPortalCommand(portalURL)
	log.Printf("set_local_portal: resolved portal=%q command=%q", portalURL, command)

	out, err := d.wdctlx.Send(command)
	if err != nil {
		log.Printf("set_local_portal: wdctlx send failed command=%q err=%v", command, err)
		return nil, err
	}

	trimmed := strings.TrimSpace(out)
	log.Printf("set_local_portal: wdctlx response=%q", trimmed)
	if !isWdctlxSuccessResponse(trimmed) {
		log.Printf("set_local_portal: server rejected command=%q response=%q", command, trimmed)
		if trimmed == "" {
			return nil, fmt.Errorf("set_local_portal failed: empty wdctlx response")
		}
		return nil, fmt.Errorf("set_local_portal failed: %s", trimmed)
	}

	log.Printf("set_local_portal: success portal=%q", portalURL)
	return map[string]string{
		"command": "set_local_portal",
		"output":  trimmed,
		"portal":  portalURL,
	}, nil
}
