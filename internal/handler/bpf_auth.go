package handler

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

// --- bpf.go ---

func isValidMac(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	var sep rune
	for i, c := range mac {
		if (i+1)%3 == 0 {
			if c != ':' && c != '-' {
				return false
			}
			if sep == 0 {
				sep = c
			} else if c != sep {
				return false
			}
		} else {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func normalizeMac(mac string) (string, error) {
	trimmed := strings.TrimSpace(mac)
	if !isValidMac(trimmed) {
		return "", fmt.Errorf("invalid mac address: %q", mac)
	}
	return strings.ReplaceAll(strings.ToLower(trimmed), "-", ":"), nil
}

func validateBpfTarget(table, rawTarget string) (string, error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return "", fmt.Errorf("missing target for table %s", table)
	}
	switch table {
	case "ipv4":
		if strings.Contains(target, ":") {
			return "", fmt.Errorf("invalid IPv4 address: %q", rawTarget)
		}
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("invalid IPv4 address: %q", rawTarget)
		}
		return ip.To4().String(), nil
	case "ipv6":
		if !strings.Contains(target, ":") {
			return "", fmt.Errorf("invalid IPv6 address: %q", rawTarget)
		}
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("invalid IPv6 address: %q", rawTarget)
		}
		return ip.String(), nil
	case "mac":
		return normalizeMac(target)
	case "sid":
		id, err := strconv.ParseUint(target, 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid sid target: %q", rawTarget)
		}
		return strconv.FormatUint(id, 10), nil
	default:
		return "", fmt.Errorf("unsupported table: %s", table)
	}
}

func isValidBpfTable(table string) bool {
	return table == "ipv4" || table == "ipv6" || table == "mac"
}

func isValidBpfUpdateTable(table string) bool {
	return isValidBpfTable(table) || table == "sid"
}

func isValidBpfJsonTable(table string) bool {
	return isValidBpfTable(table) || table == "sid" || table == "l7"
}

// normalizeWdctlxResult keeps JSON passthrough behavior but never returns invalid RawMessage.
func normalizeWdctlxResult(out string) interface{} {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return map[string]interface{}{"raw": ""}
	}

	var v interface{}
	if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
		return v
	}

	return map[string]interface{}{"raw": trimmed}
}

func (d *Dispatcher) handleBpfAdd(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table   string `json:"table"`
			Address string `json:"address"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	cleanAddr, err := validateBpfTarget(p.Table, p.Address)
	if err != nil {
		return nil, err
	}
	out, err := d.runArgs(10*time.Second, "aw-bpfctl", p.Table, "add", cleanAddr)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfDel(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table   string `json:"table"`
			Address string `json:"address"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	cleanAddr, err := validateBpfTarget(p.Table, p.Address)
	if err != nil {
		return nil, err
	}
	out, err := d.runArgs(10*time.Second, "aw-bpfctl", p.Table, "del", cleanAddr)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfFlush(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table string `json:"table"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.runArgs(10*time.Second, "aw-bpfctl", p.Table, "flush")
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfJson(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table string `json:"table"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfJsonTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.runArgs(10*time.Second, "aw-bpfctl", p.Table, "json")
	if err != nil {
		return map[string]string{"output": out, "error": err.Error()}, nil
	}
	trimmed := strings.TrimSpace(out)
	if trimmed != "" && json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed), nil
	}
	return map[string]string{"raw": trimmed}, nil
}

func (d *Dispatcher) handleBpfUpdate(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table    string `json:"table"`
			Target   string `json:"target"`
			Downrate int64  `json:"downrate"`
			Uprate   int64  `json:"uprate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	cleanTarget, err := validateBpfTarget(p.Table, p.Target)
	if err != nil {
		return nil, err
	}
	if p.Downrate < 0 || p.Uprate < 0 {
		return nil, fmt.Errorf("downrate and uprate must be >= 0")
	}
	out, err := d.runArgs(
		10*time.Second,
		"aw-bpfctl",
		p.Table,
		"update",
		cleanTarget,
		"downrate",
		strconv.FormatInt(p.Downrate, 10),
		"uprate",
		strconv.FormatInt(p.Uprate, 10),
	)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfUpdateAll(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table    string `json:"table"`
			Downrate int64  `json:"downrate"`
			Uprate   int64  `json:"uprate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	if p.Downrate < 0 || p.Uprate < 0 {
		return nil, fmt.Errorf("downrate and uprate must be >= 0")
	}
	out, err := d.runArgs(
		10*time.Second,
		"aw-bpfctl",
		p.Table,
		"update_all",
		"downrate",
		strconv.FormatInt(p.Downrate, 10),
		"uprate",
		strconv.FormatInt(p.Uprate, 10),
	)
	return map[string]string{"output": out}, err
}

// --- domain.go & trusted_mac.go ---

func (d *Dispatcher) handleSyncTrustedDomain(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Domains []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	if err := d.uci.SetList("wifidogx", "common", "trusted_domains", p.Domains); err != nil {
		return nil, err
	}
	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Domains []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	if err := d.uci.SetList("wifidogx", "common", "trusted_wildcard_domains", p.Domains); err != nil {
		return nil, err
	}
	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_wildcard_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedMac(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			MACs   []string `json:"macs"`
			Values []string `json:"values"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	macs := p.MACs
	if len(macs) == 0 {
		macs = p.Values
	}

	cleaned := make([]string, 0, len(macs))
	for _, m := range macs {
		norm, err := normalizeMac(m)
		if err != nil {
			return nil, err
		}
		cleaned = append(cleaned, norm)
	}

	if err := d.uci.SetList("wifidogx", "common", "trusted_macs", cleaned); err != nil {
		return nil, err
	}
	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedMac(req json.RawMessage) (interface{}, error) {
	macs, _ := d.uci.GetList("wifidogx", "common", "trusted_macs")
	return map[string]interface{}{"macs": macs}, nil
}

// --- auth.go ---

func (d *Dispatcher) handleGatewayHeartbeat(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Gateway []struct {
				GwID     string `json:"gw_id"`
				AuthMode int    `json:"auth_mode"`
			} `json:"gateway"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err == nil {
		// Update UCI if auth_mode changed (simplified logic)
		for _, gw := range payload.Data.Gateway {
			curr, _ := d.uci.Get("clawwrt", "main", "auth_mode")
			newMode := fmt.Sprintf("%d", gw.AuthMode)
			if curr != newMode {
				_ = d.uci.Set("clawwrt", "main", "auth_mode", newMode)
				_ = d.uci.Commit("clawwrt")
			}
		}
	}

	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		return map[string]string{"status": "waiting_wdctlx"}, nil
	}
	res, err := d.wdctlx.Send("status wifidogx")
	if err != nil {
		return nil, err
	}
	return normalizeWdctlxResult(res), nil
}

func (d *Dispatcher) handleKickoff(req json.RawMessage) (interface{}, error) {
	return d.handleKickoffClient(req)
}

func (d *Dispatcher) handleGetClients(req json.RawMessage) (interface{}, error) {
	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send("status client")
	if err != nil {
		return nil, err
	}
	return normalizeWdctlxResult(res), nil
}

func (d *Dispatcher) handleGetClientInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			MAC string `json:"mac"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	mac, err := normalizeMac(payload.Data.MAC)
	if err != nil {
		return nil, err
	}
	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send("status client")
	if err != nil {
		return nil, err
	}

	var statusResp struct {
		Clients []map[string]interface{} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res)), &statusResp); err != nil {
		return nil, fmt.Errorf("invalid status client response: %w", err)
	}
	for _, client := range statusResp.Clients {
		rawMAC, _ := client["mac"].(string)
		normClientMAC, macErr := normalizeMac(rawMAC)
		if macErr == nil && normClientMAC == mac {
			return client, nil
		}
	}
	return nil, fmt.Errorf("client not found: %s", mac)
}

func (d *Dispatcher) handleAuth(req json.RawMessage) (interface{}, error) {
	return d.handleAuthClient(req)
}

func (d *Dispatcher) handleTmpPass(req json.RawMessage) (interface{}, error) {
	return d.handleTmpPassClient(req)
}

func (d *Dispatcher) handleAuthClient(req json.RawMessage) (interface{}, error) {
	var outer struct {
		Data struct {
			ClientIP  string `json:"client_ip"`
			ClientMAC string `json:"client_mac"`
			Token     string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &outer); err != nil {
		return nil, err
	}
	p := outer.Data
	clientIP := strings.TrimSpace(p.ClientIP)
	if clientIP == "" || strings.TrimSpace(p.ClientMAC) == "" {
		return nil, fmt.Errorf("missing client_ip or client_mac")
	}
	parsedIP := net.ParseIP(clientIP)
	if parsedIP == nil {
		return nil, fmt.Errorf("invalid client_ip: %q", p.ClientIP)
	}
	clientMAC, err := normalizeMac(p.ClientMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid client_mac: %w", err)
	}
	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	payload, err := json.Marshal(map[string]string{
		"ip":  parsedIP.String(),
		"mac": clientMAC,
	})
	if err != nil {
		return nil, err
	}
	out, err := d.wdctlx.Send(fmt.Sprintf("add_auth_client %s", string(payload)))
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"command":    "add_auth_client",
		"output":     out,
		"client_ip":  parsedIP.String(),
		"client_mac": clientMAC,
	}, nil
}

func (d *Dispatcher) handleKickoffClient(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Target    string `json:"target"`
			ClientIP  string `json:"client_ip"`
			ClientMAC string `json:"client_mac"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		log.Printf("handleKickoffClient: unmarshal failed: %v", err)
		return nil, err
	}
	p := payload.Data

	rawTarget := strings.TrimSpace(p.Target)
	if rawTarget == "" {
		if strings.TrimSpace(p.ClientMAC) != "" {
			rawTarget = strings.TrimSpace(p.ClientMAC)
		} else {
			rawTarget = strings.TrimSpace(p.ClientIP)
		}
	}

	if rawTarget == "" {
		log.Printf("handleKickoffClient: missing target in request")
		return nil, fmt.Errorf("missing target")
	}

	var target string
	if isValidMac(rawTarget) {
		norm, err := normalizeMac(rawTarget)
		if err != nil {
			return nil, err
		}
		target = norm
	} else if ip := net.ParseIP(rawTarget); ip != nil {
		target = ip.String()
	} else {
		return nil, fmt.Errorf("invalid target %q: must be valid IP or MAC", rawTarget)
	}

	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		log.Printf("handleKickoffClient: wdctlx not available")
		return nil, fmt.Errorf("wdctlx not available")
	}

	command := fmt.Sprintf("reset %s", target)
	log.Printf("handleKickoffClient: sending command to wdctlx: %q", command)
	out, err := d.wdctlx.Send(command)
	if err != nil {
		log.Printf("handleKickoffClient: wdctlx send failed: %v", err)
		return nil, err
	}

	log.Printf("handleKickoffClient: wdctlx response: %q", out)
	return map[string]string{
		"command": "reset",
		"output":  out,
		"target":  target,
	}, nil
}

func (d *Dispatcher) handleTmpPassClient(req json.RawMessage) (interface{}, error) {
	var outer struct {
		Data struct {
			ClientMAC string `json:"client_mac"`
			Timeout   int    `json:"timeout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &outer); err != nil {
		return nil, err
	}
	p := outer.Data
	if strings.TrimSpace(p.ClientMAC) == "" {
		return nil, fmt.Errorf("missing client_mac")
	}
	clientMAC, err := normalizeMac(p.ClientMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid client_mac: %w", err)
	}
	if d.wdctlx == nil || !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 300
	}
	payload, err := json.Marshal(map[string]interface{}{
		"user": []map[string]string{{
			"serial": fmt.Sprintf("clawwrt-%d", time.Now().UnixNano()),
			"time":   fmt.Sprintf("%d", timeout),
			"mac":    clientMAC,
			"nat":    "0",
		}},
	})
	if err != nil {
		return nil, err
	}
	out, err := d.wdctlx.Send(fmt.Sprintf("user_auth %s", string(payload)))
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"command":    "user_auth",
		"output":     out,
		"client_mac": clientMAC,
		"timeout":    fmt.Sprintf("%d", timeout),
	}, nil
}
