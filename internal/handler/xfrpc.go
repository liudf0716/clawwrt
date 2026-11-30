package handler

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type XfrpcCommonConfig struct {
	Enabled    string `json:"enabled"`
	LogLevel   string `json:"loglevel"`
	ServerAddr string `json:"server_addr"`
	ServerPort string `json:"server_port"`
	Token      string `json:"token"`
}

type XfrpcTcpServiceConfig struct {
	Name       string `json:"name"`
	Enabled    string `json:"enabled"`
	LocalIp    string `json:"local_ip"`
	LocalPort  string `json:"local_port"`
	RemotePort string `json:"remote_port"`
	StartTime  string `json:"start_time"`
	EndTime    string `json:"end_time"`
}

var xfrpcServiceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func validateXfrpcServiceName(name string) error {
	if name == "" {
		return fmt.Errorf("tcp service name is required")
	}
	if !xfrpcServiceNamePattern.MatchString(name) {
		return fmt.Errorf("invalid tcp service name %q: only letters, numbers, and underscore are allowed", name)
	}
	if strings.EqualFold(name, "common") {
		return fmt.Errorf("tcp service name %q is reserved", name)
	}
	return nil
}

func validatePortString(raw, field string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	port, err := strconv.Atoi(trimmed)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid %s %q: must be between 1 and 65535", field, raw)
	}
	return strconv.Itoa(port), nil
}

func (d *Dispatcher) handleSetXfrpcCommon(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data XfrpcCommonConfig `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	cfg := payload.Data

	serverAddr := strings.TrimSpace(cfg.ServerAddr)
	if serverAddr == "" {
		return nil, fmt.Errorf("server_addr is required")
	}
	if strings.ContainsAny(serverAddr, " \t\r\n") {
		return nil, fmt.Errorf("invalid server_addr: %q", cfg.ServerAddr)
	}
	if strings.TrimSpace(cfg.ServerPort) == "" {
		return nil, fmt.Errorf("server_port is required")
	}
	serverPort, err := validatePortString(cfg.ServerPort, "server_port")
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, fmt.Errorf("token is required")
	}
	if strings.ContainsAny(token, "\r\n") {
		return nil, fmt.Errorf("invalid token")
	}

	config := "xfrpc"
	section := "common"

	// Ensure section exists. Avoid delete-and-recreate to prevent dropping existing keys on partial failures.
	if err := d.uci.Set(config, section, "", "xfrpc"); err != nil {
		return nil, fmt.Errorf("failed to create xfrpc common section: %v", err)
	}

	if cfg.Enabled != "" {
		if err := d.uci.Set(config, section, "enabled", strings.TrimSpace(cfg.Enabled)); err != nil {
			return nil, err
		}
	}
	if cfg.LogLevel != "" {
		if err := d.uci.Set(config, section, "loglevel", strings.TrimSpace(cfg.LogLevel)); err != nil {
			return nil, err
		}
	}
	if err := d.uci.Set(config, section, "server_addr", serverAddr); err != nil {
		return nil, err
	}
	if err := d.uci.Set(config, section, "server_port", serverPort); err != nil {
		return nil, err
	}
	if err := d.uci.Set(config, section, "token", token); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleAddXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data XfrpcTcpServiceConfig `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	cfg := payload.Data

	if err := validateXfrpcServiceName(cfg.Name); err != nil {
		return nil, err
	}

	localIP := strings.TrimSpace(cfg.LocalIp)
	if localIP != "" {
		ip := net.ParseIP(localIP)
		if ip == nil {
			return nil, fmt.Errorf("invalid local_ip %q", cfg.LocalIp)
		}
		localIP = ip.String()
	}

	localPort := ""
	if strings.TrimSpace(cfg.LocalPort) != "" {
		var err error
		localPort, err = validatePortString(cfg.LocalPort, "local_port")
		if err != nil {
			return nil, err
		}
	}

	remotePort := ""
	if strings.TrimSpace(cfg.RemotePort) != "" {
		var err error
		remotePort, err = validatePortString(cfg.RemotePort, "remote_port")
		if err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(cfg.StartTime) != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(cfg.StartTime)); err != nil || v < 0 {
			return nil, fmt.Errorf("invalid start_time %q", cfg.StartTime)
		}
	}
	if strings.TrimSpace(cfg.EndTime) != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(cfg.EndTime)); err != nil || v < 0 {
			return nil, fmt.Errorf("invalid end_time %q", cfg.EndTime)
		}
	}

	config := "xfrpc"
	section := cfg.Name

	// Prevent overwriting non-tcp sections (e.g. http/https/stcp/xfrpc)
	if existingType, err := d.uci.Get(config, section, ""); err == nil && existingType != "" && existingType != "tcp" {
		return nil, fmt.Errorf("section %q already exists with type %q", section, existingType)
	}

	// Create section of type 'tcp'
	_ = d.uci.Delete(config, section, "")
	if err := d.uci.Set(config, section, "", "tcp"); err != nil {
		return nil, fmt.Errorf("failed to create xfrpc tcp section: %v", err)
	}

	if cfg.Enabled != "" {
		if err := d.uci.Set(config, section, "enabled", strings.TrimSpace(cfg.Enabled)); err != nil {
			return nil, err
		}
	}
	if localIP != "" {
		if err := d.uci.Set(config, section, "local_ip", localIP); err != nil {
			return nil, err
		}
	}
	if localPort != "" {
		if err := d.uci.Set(config, section, "local_port", localPort); err != nil {
			return nil, err
		}
	}
	if remotePort != "" {
		if err := d.uci.Set(config, section, "remote_port", remotePort); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.StartTime) != "" {
		if err := d.uci.Set(config, section, "start_time", strings.TrimSpace(cfg.StartTime)); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.EndTime) != "" {
		if err := d.uci.Set(config, section, "end_time", strings.TrimSpace(cfg.EndTime)); err != nil {
			return nil, err
		}
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleGetXfrpcCommonConfig(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"

	// Get common config
	common := make(map[string]string)
	keys := []string{"enabled", "loglevel", "server_addr", "server_port", "token"}
	for _, k := range keys {
		val, _ := d.uci.Get(config, "common", k)
		common[k] = val
	}

	return common, nil
}

func (d *Dispatcher) handleRestartXfrpc(req json.RawMessage) (interface{}, error) {
	out, err := d.runArgs(20*time.Second, "/etc/init.d/xfrpc", "restart")
	trimmedOut := strings.TrimSpace(out)
	if err != nil {
		if trimmedOut != "" {
			return nil, fmt.Errorf("failed to restart xfrpc: %v (output: %s)", err, trimmedOut)
		}
		return nil, fmt.Errorf("failed to restart xfrpc: %v", err)
	}

	return map[string]interface{}{
		"status": "ok",
		"output": trimmedOut,
	}, nil
}

func (d *Dispatcher) handleGetXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	keys := []string{"enabled", "local_ip", "local_port", "remote_port", "start_time", "end_time"}

	if params.Name == "" {
		services := make([]map[string]string, 0, len(sections))
		for _, sec := range sections {
			svc := map[string]string{"name": sec}
			for _, k := range keys {
				val, _ := d.uci.Get(config, sec, k)
				svc[k] = val
			}
			services = append(services, svc)
		}
		return services, nil
	}

	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	svc := make(map[string]string)
	svc["name"] = params.Name
	for _, k := range keys {
		val, _ := d.uci.Get(config, params.Name, k)
		svc[k] = val
	}
	return svc, nil
}

func (d *Dispatcher) handleDelXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}

	if params.Name == "" {
		// Delete all TCP services in reverse order so anonymous indices (@tcp[i]) do not shift.
		for i := len(sections) - 1; i >= 0; i-- {
			if err := d.uci.Delete(config, sections[i], ""); err != nil {
				return nil, err
			}
		}
		if err := d.uci.Commit(config); err != nil {
			return nil, err
		}
		return "ok", nil
	}
	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	if err := d.uci.Delete(config, params.Name, ""); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleDisableXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data
	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	if err := d.uci.Set(config, params.Name, "enabled", "0"); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleDisableXfrpcService(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"
	if err := d.uci.Set(config, "common", "enabled", "0"); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleGetAllXfrpcTcpServices(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	return sections, nil
}
