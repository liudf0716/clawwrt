package handler

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// netmaskToPrefixLen converts a dotted-decimal netmask (e.g. "255.255.255.0")
// to a prefix length (e.g. 24). Returns an error if the string is not a valid
// IPv4 netmask.
func netmaskToPrefixLen(netmask string) (int, error) {
	if strings.Contains(netmask, ":") {
		return 0, fmt.Errorf("not an IPv4 netmask: %s", netmask)
	}
	ip := net.ParseIP(netmask)
	if ip == nil {
		return 0, fmt.Errorf("invalid netmask: %s", netmask)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("not an IPv4 netmask: %s", netmask)
	}
	ones, bits := net.IPMask(ip4).Size()
	if bits == 0 {
		return 0, fmt.Errorf("non-contiguous netmask: %s", netmask)
	}
	return ones, nil
}

// prefixLenToNetmask converts a prefix length (e.g. 24) to a dotted-decimal
// netmask string (e.g. "255.255.255.0").
func prefixLenToNetmask(prefix int) string {
	mask := net.CIDRMask(prefix, 32)
	return fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
}

// networkAddress computes the network address for a given host IP and prefix length.
func networkAddress(ipStr string, prefix int) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ipStr
	}
	masked := ip4.Mask(net.CIDRMask(prefix, 32))
	return masked.String()
}

func validateLanUnicastIPv4(rawIP string, prefix int) (string, error) {
	ipaddr := strings.TrimSpace(rawIP)
	if ipaddr == "" {
		return "", fmt.Errorf("ipaddr is required")
	}
	if strings.Contains(ipaddr, ":") {
		return "", fmt.Errorf("ipaddr must be an IPv4 address: %q", rawIP)
	}
	parsed := net.ParseIP(ipaddr)
	if parsed == nil {
		return "", fmt.Errorf("invalid ipaddr: %q", rawIP)
	}
	ip4 := parsed.To4()
	if ip4 == nil {
		return "", fmt.Errorf("ipaddr must be an IPv4 address: %q", rawIP)
	}
	if ip4.IsUnspecified() {
		return "", fmt.Errorf("ipaddr cannot be unspecified (0.0.0.0)")
	}
	if ip4.IsLoopback() {
		return "", fmt.Errorf("ipaddr cannot be loopback: %q", rawIP)
	}
	if ip4.IsMulticast() || ip4.IsLinkLocalMulticast() {
		return "", fmt.Errorf("ipaddr cannot be multicast: %q", rawIP)
	}
	if ip4.IsLinkLocalUnicast() {
		return "", fmt.Errorf("ipaddr cannot be link-local: %q", rawIP)
	}
	if ip4.Equal(net.IPv4bcast) || ip4[0] >= 240 {
		return "", fmt.Errorf("ipaddr cannot be broadcast or reserved: %q", rawIP)
	}

	if prefix < 1 || prefix > 30 {
		return "", fmt.Errorf("prefix_len must be between 1 and 30, got %d", prefix)
	}

	ipUint := binary.BigEndian.Uint32(ip4)
	hostMask := uint32(0xffffffff) >> uint(prefix)
	hostBits := ipUint & hostMask
	if hostBits == 0 {
		return "", fmt.Errorf("ipaddr %q cannot be the subnet network address for /%d", ip4.String(), prefix)
	}
	if hostBits == hostMask {
		return "", fmt.Errorf("ipaddr %q cannot be the subnet broadcast address for /%d", ip4.String(), prefix)
	}

	return ip4.String(), nil
}

// handleGetBrLan returns the current br-lan (LAN) IP address, netmask, and
// computed CIDR for the router.
func (d *Dispatcher) handleGetBrLan(req json.RawMessage) (interface{}, error) {
	ipaddr, _ := d.uci.Get("network", "lan", "ipaddr")
	netmask, _ := d.uci.Get("network", "lan", "netmask")

	ipaddr = strings.TrimSpace(ipaddr)
	netmask = strings.TrimSpace(netmask)

	if ipaddr == "" {
		return nil, fmt.Errorf("br-lan ipaddr not found in UCI (network.lan.ipaddr)")
	}

	// Default netmask when not explicitly set.
	if netmask == "" {
		netmask = "255.255.255.0"
	}

	prefix, err := netmaskToPrefixLen(netmask)
	if err != nil {
		return nil, fmt.Errorf("invalid br-lan netmask %q: %w", netmask, err)
	}

	netAddr := networkAddress(ipaddr, prefix)
	cidr := fmt.Sprintf("%s/%d", netAddr, prefix)

	return map[string]interface{}{
		"ipaddr":  ipaddr,
		"netmask": netmask,
		"prefix":  prefix,
		"cidr":    cidr,
	}, nil
}

// handleSetBrLan updates the br-lan LAN interface IP address and optional
// netmask, then commits and reloads the network configuration.
//
// ⚠️ This operation changes the router's LAN subnet. All connected LAN clients
// will lose their current IP leases. This should only be called when the user
// has explicitly confirmed the change.
func (d *Dispatcher) handleSetBrLan(req json.RawMessage) (interface{}, error) {
	var outer struct {
		Data struct {
			Ipaddr    string `json:"ipaddr"`
			Netmask   string `json:"netmask"`
			PrefixLen *int   `json:"prefix_len"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &outer); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}
	payload := outer.Data

	// Resolve netmask: prefix_len takes priority, then netmask field, then default /24.
	var prefix int
	switch {
	case payload.PrefixLen != nil:
		p := *payload.PrefixLen
		if p < 1 || p > 30 {
			return nil, fmt.Errorf("prefix_len must be between 1 and 30, got %d", p)
		}
		prefix = p
	case strings.TrimSpace(payload.Netmask) != "":
		var err error
		prefix, err = netmaskToPrefixLen(strings.TrimSpace(payload.Netmask))
		if err != nil {
			return nil, fmt.Errorf("invalid netmask %q: %w", payload.Netmask, err)
		}
		if prefix < 1 || prefix > 30 {
			return nil, fmt.Errorf("netmask prefix_len must be between 1 and 30, got %d", prefix)
		}
	default:
		prefix = 24
	}

	ipaddr, err := validateLanUnicastIPv4(payload.Ipaddr, prefix)
	if err != nil {
		return nil, err
	}
	netmask := prefixLenToNetmask(prefix)

	if err := d.uci.Set("network", "lan", "ipaddr", ipaddr); err != nil {
		return nil, fmt.Errorf("uci set network.lan.ipaddr failed: %w", err)
	}
	if err := d.uci.Set("network", "lan", "netmask", netmask); err != nil {
		return nil, fmt.Errorf("uci set network.lan.netmask failed: %w", err)
	}
	if err := d.uci.Commit("network"); err != nil {
		return nil, fmt.Errorf("uci commit network failed: %w", err)
	}

	// Reload network in background; the LAN IP change takes effect after reload.
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = d.runArgs(30*time.Second, "/etc/init.d/network", "reload")
	}()

	netAddr := networkAddress(ipaddr, prefix)
	cidr := fmt.Sprintf("%s/%d", netAddr, prefix)

	return map[string]interface{}{
		"ipaddr":   ipaddr,
		"netmask":  netmask,
		"prefix":   prefix,
		"cidr":     cidr,
		"reloaded": true,
	}, nil
}
