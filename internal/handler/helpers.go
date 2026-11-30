package handler

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type routeTarget struct {
	dest string
}

var (
	ifaceNamePattern      = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	wirelessDevicePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
	uciOptionKeyPattern   = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
)

func validateIfaceName(iface string) (string, error) {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid interface name: %q", iface)
	}
	if !ifaceNamePattern.MatchString(trimmed) {
		return "", fmt.Errorf("invalid interface name: %q", iface)
	}
	return trimmed, nil
}

func validateWirelessDeviceName(dev string) (string, error) {
	trimmed := strings.TrimSpace(dev)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("invalid wireless device name: %q", dev)
	}
	if !wirelessDevicePattern.MatchString(trimmed) {
		return "", fmt.Errorf("invalid wireless device name: %q", dev)
	}
	return trimmed, nil
}

// toStringSlice converts a JSON-decoded value to []string if it is a slice,
// returning (nil, false) for scalar values. This is used to distinguish UCI
// list fields (e.g. allowed_ips, addresses) from plain option fields so that
// list entries are written with uci add_list instead of uci set.
func toStringSlice(v interface{}) ([]string, bool) {
	switch arr := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			out = append(out, fmt.Sprintf("%v", item))
		}
		return out, true
	case []string:
		out := make([]string, len(arr))
		copy(out, arr)
		return out, true
	default:
		return nil, false
	}
}

// parseUCIShowValue parses a `uci show` option or list RHS value.
// Multi-value UCI lists like `'10.0.0.2/24' 'fd00::2/64'` are returned as []string;
// scalar values like `'wireguard'` are returned as string.
func parseUCIShowValue(raw string) interface{} {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "'") {
		return strings.Trim(s, "'")
	}

	var items []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] != '\'' {
			// Fallback: unquoted remainder
			items = append(items, strings.Trim(s[i:], "'"))
			break
		}
		i++ // skip opening quote
		var item strings.Builder
		closed := false
		for i < len(s) {
			if s[i] == '\'' {
				// Handle UCI '\'' escaped single quote sequence
				if i+3 < len(s) && s[i+1] == '\\' && s[i+2] == '\'' && s[i+3] == '\'' {
					item.WriteByte('\'')
					i += 4
					continue
				}
				i++ // skip closing quote
				closed = true
				break
			}
			item.WriteByte(s[i])
			i++
		}
		if !closed {
			// Malformed trailing quote, return best-effort unquoted string
			return strings.Trim(s, "'")
		}
		items = append(items, item.String())
	}

	if len(items) == 0 {
		return ""
	}
	if len(items) == 1 {
		return items[0]
	}
	return items
}

func parseUCIShowSection(out string) map[string]interface{} {
	res := make(map[string]interface{})
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		lhs := strings.TrimSpace(parts[0])
		firstDot := strings.Index(lhs, ".")
		lastDot := strings.LastIndex(lhs, ".")
		if firstDot <= 0 || lastDot <= firstDot || lastDot+1 >= len(lhs) {
			continue
		}

		key := lhs[lastDot+1:]
		res[key] = parseUCIShowValue(parts[1])
	}
	return res
}

func asStringMap(raw map[string]interface{}) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = fmt.Sprintf("%v", v)
	}
	return out
}

func parseQuotedKVFile(content string) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		result[parts[0]] = strings.Trim(parts[1], "'")
	}
	return result
}

func formatDurationCompact(d time.Duration) string {
	if d < 0 {
		d = 0
	}

	total := int64(d.Seconds())
	days := total / 86400
	total %= 86400
	hours := total / 3600
	total %= 3600
	minutes := total / 60
	seconds := total % 60

	parts := make([]string, 0, 4)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 || len(parts) > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 || len(parts) > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	parts = append(parts, fmt.Sprintf("%ds", seconds))
	return strings.Join(parts, " ")
}

func normalizeCIDR(dest string) (string, error) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return "", fmt.Errorf("empty CIDR")
	}
	if !strings.Contains(dest, "/") {
		ip := net.ParseIP(dest)
		if ip == nil {
			return "", fmt.Errorf("invalid IP or CIDR: %q", dest)
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	_, ipNet, err := net.ParseCIDR(dest)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR %q: %w", dest, err)
	}
	return ipNet.String(), nil
}

func parseRouteTargets(raw json.RawMessage) ([]routeTarget, error) {
	var stringsOnly []string
	if err := json.Unmarshal(raw, &stringsOnly); err == nil {
		out := make([]routeTarget, 0, len(stringsOnly))
		for _, v := range stringsOnly {
			if strings.TrimSpace(v) == "" {
				continue
			}
			normalized, normErr := normalizeCIDR(v)
			if normErr != nil {
				return nil, normErr
			}
			out = append(out, routeTarget{dest: normalized})
		}
		return out, nil
	}

	var objects []map[string]interface{}
	if err := json.Unmarshal(raw, &objects); err == nil {
		out := make([]routeTarget, 0, len(objects))
		for _, item := range objects {
			dest := ""
			if v, ok := item["destination"].(string); ok {
				dest = v
			} else if v, ok := item["dest"].(string); ok {
				dest = v
			}
			if strings.TrimSpace(dest) == "" {
				continue
			}
			normalized, normErr := normalizeCIDR(dest)
			if normErr != nil {
				return nil, normErr
			}
			out = append(out, routeTarget{dest: normalized})
		}
		return out, nil
	}

	return nil, fmt.Errorf("invalid route list")
}

func parseRouteTable(out string) []string {
	routes := make([]string, 0)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			routes = append(routes, fields[0])
		}
	}
	sort.Strings(routes)
	return routes
}

func atoiDefault(s string, fallback int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return v
	}
	return fallback
}

// parseWireguardConf parses a wg-quick style WireGuard config into an interface map and peer list.
func parseWireguardConf(content string) (map[string]interface{}, []map[string]interface{}) {
	iface := make(map[string]interface{})
	var peers []map[string]interface{}

	var current *map[string]interface{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "[Interface]") {
			m := make(map[string]interface{})
			iface = m
			current = &m
			continue
		}
		if strings.HasPrefix(line, "[Peer]") {
			m := make(map[string]interface{})
			peers = append(peers, m)
			current = &m
			continue
		}

		if current == nil {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		(*current)[key] = val
	}

	if peers == nil {
		peers = make([]map[string]interface{}, 0)
	}
	return iface, peers
}

func validateWGFieldValues(m map[string]interface{}) error {
	for k, v := range m {
		if slice, ok := toStringSlice(v); ok {
			for _, item := range slice {
				if strings.ContainsAny(item, "\r\n\x00") {
					return fmt.Errorf("invalid control character in wireguard field %q", k)
				}
			}
		} else if v != nil {
			if strings.ContainsAny(fmt.Sprintf("%v", v), "\r\n\x00") {
				return fmt.Errorf("invalid control character in wireguard field %q", k)
			}
		}
	}
	return nil
}

func sanitizeWGValue(v interface{}) string {
	var raw string
	if slice, ok := toStringSlice(v); ok {
		cleaned := make([]string, 0, len(slice))
		for _, item := range slice {
			s := stripWGControlChars(item)
			if s != "" {
				cleaned = append(cleaned, s)
			}
		}
		return strings.Join(cleaned, ", ")
	}
	if v == nil {
		return ""
	}
	raw = fmt.Sprintf("%v", v)
	return stripWGControlChars(raw)
}

func stripWGControlChars(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func lookupWGField(m map[string]interface{}, keys ...string) (interface{}, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

// buildWireguardConf builds a wg-quick style config string using an explicit whitelist of
// safe WireGuard fields (stripping shell hook keys like PreUp/PostUp/PreDown/PostDown/SaveConfig).
func buildWireguardConf(iface map[string]interface{}, peers []map[string]interface{}) string {
	var sb strings.Builder

	sb.WriteString("[Interface]\n")
	ifaceSpec := []struct {
		canonical string
		aliases   []string
	}{
		{"PrivateKey", []string{"PrivateKey", "private_key"}},
		{"Address", []string{"Address", "addresses", "address"}},
		{"ListenPort", []string{"ListenPort", "listen_port"}},
		{"DNS", []string{"DNS", "dns"}},
		{"MTU", []string{"MTU", "mtu"}},
		{"FwMark", []string{"FwMark", "fwmark"}},
		{"Table", []string{"Table", "table"}},
	}
	for _, spec := range ifaceSpec {
		if v, ok := lookupWGField(iface, spec.aliases...); ok {
			if cleaned := sanitizeWGValue(v); cleaned != "" {
				sb.WriteString(fmt.Sprintf("%s = %s\n", spec.canonical, cleaned))
			}
		}
	}

	peerSpec := []struct {
		canonical string
		aliases   []string
	}{
		{"PublicKey", []string{"PublicKey", "public_key"}},
		{"PresharedKey", []string{"PresharedKey", "preshared_key"}},
		{"Endpoint", []string{"Endpoint", "endpoint"}},
		{"PersistentKeepalive", []string{"PersistentKeepalive", "persistent_keepalive"}},
	}

	for _, peer := range peers {
		sb.WriteString("\n[Peer]\n")
		for _, spec := range peerSpec {
			if v, ok := lookupWGField(peer, spec.aliases...); ok {
				if cleaned := sanitizeWGValue(v); cleaned != "" {
					sb.WriteString(fmt.Sprintf("%s = %s\n", spec.canonical, cleaned))
				}
			}
		}
		if allowedIPs, ok := lookupWGField(peer, "AllowedIPs", "allowed_ips"); ok {
			if slice, isSlice := toStringSlice(allowedIPs); isSlice {
				for _, ip := range slice {
					if cleaned := stripWGControlChars(ip); cleaned != "" {
						sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", cleaned))
					}
				}
			} else if s, isStr := allowedIPs.(string); isStr {
				for _, ip := range strings.Split(s, ",") {
					if cleaned := stripWGControlChars(ip); cleaned != "" {
						sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", cleaned))
					}
				}
			}
		}
	}

	return sb.String()
}
