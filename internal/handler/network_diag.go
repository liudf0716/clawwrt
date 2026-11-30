package handler

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

var dhcpVirtualIfaceKinds = []string{"macvlan", "ipvlan", "veth"}

var dhcpVirtualIfaceState = struct {
	mu        sync.Mutex
	supported map[string]bool
	known     map[string]bool
}{
	supported: make(map[string]bool),
	known:     make(map[string]bool),
}

type dhcpDiagnosePayload struct {
	Data struct {
		Interface      string `json:"interface"`
		DHCPServer     string `json:"dhcp_server"`
		TimeoutSec     int    `json:"timeout_sec"`
		ProbeCount     int    `json:"probe_count"`
		ProbeIntervalM int    `json:"probe_interval_ms"`
	} `json:"data"`
}

type dnsDiagnosePayload struct {
	Data struct {
		DNSServer      string   `json:"dns_server"`
		Domain         string   `json:"domain"`
		Domains        []string `json:"domains"`
		TimeoutSec     int      `json:"timeout_sec"`
		ProbeCount     int      `json:"probe_count"`
		ProbeIntervalM int      `json:"probe_interval_ms"`
	} `json:"data"`
}

type webDiagnosePayload struct {
	Data struct {
		Host           string `json:"host"`
		Port           int    `json:"port"`
		Path           string `json:"path"`
		TimeoutSec     int    `json:"timeout_sec"`
		ProbeCount     int    `json:"probe_count"`
		ProbeIntervalM int    `json:"probe_interval_ms"`
	} `json:"data"`
}

var defaultCaptiveDomains = []string{
	"captive.apple.com",
	"www.apple.com",
	"connect.rom.miui.com",
	"www.msftconnecttest.com",
	"www.gstatic.com",
	"www.gstatic.cn",
	"www.google.cn",
	"www.qualcomm.cn",
	"conn1.oppomobile.com",
	"conn2.oppomobile.com",
	"connectivitycheck.platform.hicloud.com",
	"connectivitycheck.cbg-app.huawei.com",
	"connectivitycheck.gstatic.com",
	"cp.cloudflare.com",
	"wifi.vivo.com.cn",
	"connectivitycheck.platform.hihonorcloud.com",
}

type latencySummary struct {
	Count        int     `json:"count"`
	Success      int     `json:"success"`
	Failure      int     `json:"failure"`
	SuccessRate  float64 `json:"success_rate"`
	AvgLatencyMS int64   `json:"avg_latency_ms"`
	MinLatencyMS int64   `json:"min_latency_ms"`
	MaxLatencyMS int64   `json:"max_latency_ms"`
	P50LatencyMS int64   `json:"p50_latency_ms"`
	P95LatencyMS int64   `json:"p95_latency_ms"`
	AvgLatencyUS int64   `json:"avg_latency_us"`
	MinLatencyUS int64   `json:"min_latency_us"`
	MaxLatencyUS int64   `json:"max_latency_us"`
	P50LatencyUS int64   `json:"p50_latency_us"`
	P95LatencyUS int64   `json:"p95_latency_us"`
}

type probeResult struct {
	Index       int    `json:"index"`
	OK          bool   `json:"ok"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	ElapsedUS   int64  `json:"elapsed_us"`
	Error       string `json:"error,omitempty"`
	TargetURL   string `json:"target_url,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	OfferedIP   string `json:"offered_ip,omitempty"`
	ResolvedIP  string `json:"resolved_ip,omitempty"`
	DHCPServer  string `json:"dhcp_server,omitempty"`
	MessageType string `json:"message_type,omitempty"`
}

var rfc1123LabelPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validateWebDiagnoseHost(rawHost string) (string, error) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return "127.0.0.1", nil
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) > 2 {
		inner := host[1 : len(host)-1]
		if ip := net.ParseIP(inner); ip != nil {
			return ip.String(), nil
		}
		return "", fmt.Errorf("invalid host: %q", rawHost)
	}
	if strings.ContainsAny(host, "@/\\?#%\t\r\n ") {
		return "", fmt.Errorf("invalid host: %q", rawHost)
	}
	for _, r := range host {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid host: %q", rawHost)
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if strings.Contains(host, ":") || len(host) > 253 {
		return "", fmt.Errorf("invalid host: %q", rawHost)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !rfc1123LabelPattern.MatchString(label) {
			return "", fmt.Errorf("invalid host: %q", rawHost)
		}
	}
	return host, nil
}

func validateWebDiagnosePath(rawPath string) (string, error) {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return "/", nil
	}
	for _, r := range path {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid path: %q", rawPath)
		}
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSpace(host), "localhost") {
		return true
	}
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func (d *Dispatcher) handleHTTPServiceDiagnose(req json.RawMessage) (interface{}, error) {
	return d.handleWebServiceDiagnose(req, false)
}

func (d *Dispatcher) handleHTTPSServiceDiagnose(req json.RawMessage) (interface{}, error) {
	return d.handleWebServiceDiagnose(req, true)
}

func (d *Dispatcher) handleWebServiceDiagnose(req json.RawMessage, isHTTPS bool) (interface{}, error) {
	var payload webDiagnosePayload
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	host, err := validateWebDiagnoseHost(payload.Data.Host)
	if err != nil {
		return nil, err
	}

	port := payload.Data.Port
	if port <= 0 {
		if isHTTPS {
			v, _ := d.uci.Get("wifidogx", "common", "gw_https_port")
			port = atoiDefault(v, 8443)
		} else {
			v, _ := d.uci.Get("wifidogx", "common", "gw_port")
			port = atoiDefault(v, 2060)
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", port)
	}

	path, err := validateWebDiagnosePath(payload.Data.Path)
	if err != nil {
		return nil, err
	}

	timeout := normalizeTimeout(payload.Data.TimeoutSec)
	probeCount := normalizeProbeCount(payload.Data.ProbeCount)
	interval := normalizeProbeInterval(payload.Data.ProbeIntervalM)

	scheme := "http"
	if isHTTPS {
		scheme = "https"
	}
	targetURL := (&url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   path,
	}).String()

	transport := &http.Transport{}
	if isHTTPS {
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: isLoopbackHost(host),
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	started := time.Now()
	results := make([]probeResult, 0, probeCount)
	latencies := make([]int64, 0, probeCount)
	errors := make([]string, 0, probeCount)

	for i := 0; i < probeCount; i++ {
		dur, statusCode, err := probeWebOnce(client, targetURL, timeout)
		item := probeResult{Index: i + 1, ElapsedMS: dur.Milliseconds(), ElapsedUS: dur.Microseconds(), TargetURL: targetURL}
		if err != nil {
			item.OK = false
			item.Error = err.Error()
			errors = append(errors, err.Error())
		} else {
			item.OK = true
			item.StatusCode = statusCode
			latencies = append(latencies, dur.Milliseconds())
		}
		results = append(results, item)

		if i < probeCount-1 {
			time.Sleep(interval)
		}
	}

	summary := buildLatencySummary(probeCount, latencies)
	diagnosis := buildWebDiagnosis(summary, errors, isHTTPS)

	serviceName := "apfree_wifidog_http"
	if isHTTPS {
		serviceName = "apfree_wifidog_https"
	}

	return map[string]interface{}{
		"service":           serviceName,
		"target_url":        targetURL,
		"host":              host,
		"port":              port,
		"path":              path,
		"probe_count":       probeCount,
		"timeout_ms":        timeout.Milliseconds(),
		"probe_interval_ms": interval.Milliseconds(),
		"summary":           summary,
		"diagnosis":         diagnosis,
		"results":           results,
		"total_elapsed_ms":  time.Since(started).Milliseconds(),
	}, nil
}

func (d *Dispatcher) handleDHCPDiagnose(req json.RawMessage) (interface{}, error) {
	var payload dhcpDiagnosePayload
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	rawIface := strings.TrimSpace(payload.Data.Interface)
	if rawIface == "" {
		rawIface = "br-lan"
	}
	iface, err := validateIfaceName(rawIface)
	if err != nil {
		return nil, err
	}

	dhcpServer := strings.TrimSpace(payload.Data.DHCPServer)
	if dhcpServer == "" {
		dhcpServer = "255.255.255.255"
	}
	if net.ParseIP(dhcpServer) == nil {
		return nil, fmt.Errorf("invalid dhcp_server: %q", dhcpServer)
	}

	timeout := normalizeTimeout(payload.Data.TimeoutSec)
	probeCount := normalizeProbeCount(payload.Data.ProbeCount)
	interval := normalizeProbeInterval(payload.Data.ProbeIntervalM)

	var probeOnce func() (time.Duration, string, string, string, error)
	var cleanup func()

	if isBridgeInterface(iface) {
		nsName, hostVeth, nsVeth, nsMAC, nsCleanup, err := prepareDHCPNetns(iface)
		if err != nil {
			return nil, fmt.Errorf("prepare dhcp netns failed: %w", err)
		}
		cleanup = nsCleanup
		probeOnce = func() (time.Duration, string, string, string, error) {
			return withNetworkNamespace(nsName, func() (time.Duration, string, string, string, error) {
				return runDHCPHandshake(nsVeth, fmt.Sprintf("ns=%s host=%s parent=%s", nsName, hostVeth, iface), dhcpServer, timeout, nsMAC)
			})
		}
	} else {
		tempIfaceName, tempIfaceMAC, tempCleanup, err := prepareTemporaryDHCPInterface(iface)
		if err != nil {
			return nil, fmt.Errorf("prepare temporary dhcp interface failed: %w", err)
		}
		cleanup = tempCleanup
		probeOnce = func() (time.Duration, string, string, string, error) {
			return runDHCPHandshake(tempIfaceName, iface, dhcpServer, timeout, tempIfaceMAC)
		}
	}

	defer cleanup()

	// Warm up one DHCP handshake and ignore its result to reduce first-probe
	// cold-start jitter in measured samples.
	_, _, _, _, _ = probeOnce()

	started := time.Now()
	results := make([]probeResult, 0, probeCount)
	latencies := make([]int64, 0, probeCount)
	errors := make([]string, 0, probeCount)

	for i := 0; i < probeCount; i++ {
		dur, offeredIP, serverID, msgType, err := probeOnce()
		item := probeResult{Index: i + 1, ElapsedMS: dur.Milliseconds(), ElapsedUS: dur.Microseconds()}
		if err != nil {
			item.OK = false
			item.Error = err.Error()
			errors = append(errors, err.Error())
		} else {
			item.OK = true
			item.OfferedIP = offeredIP
			item.DHCPServer = serverID
			item.MessageType = msgType
			latencies = append(latencies, dur.Milliseconds())
		}
		results = append(results, item)

		if i < probeCount-1 {
			time.Sleep(interval)
		}
	}

	summary := buildLatencySummary(probeCount, latencies)
	diagnosis := buildDHCPDiagnosis(summary, errors)

	return map[string]interface{}{
		"service":           "dnsmasq_dhcp",
		"interface":         iface,
		"target_server":     dhcpServer,
		"probe_count":       probeCount,
		"timeout_ms":        timeout.Milliseconds(),
		"probe_interval_ms": interval.Milliseconds(),
		"summary":           summary,
		"diagnosis":         diagnosis,
		"results":           results,
		"total_elapsed_ms":  time.Since(started).Milliseconds(),
	}, nil
}

func (d *Dispatcher) handleDNSDiagnose(req json.RawMessage) (interface{}, error) {
	var payload dnsDiagnosePayload
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	dnsServer := strings.TrimSpace(payload.Data.DNSServer)
	if dnsServer == "" {
		dnsServer = "127.0.0.1"
	}
	if net.ParseIP(dnsServer) == nil {
		return nil, fmt.Errorf("invalid dns_server: %q", dnsServer)
	}

	domains := normalizeDNSDomains(payload.Data.Domain, payload.Data.Domains)

	timeout := normalizeTimeout(payload.Data.TimeoutSec)
	probeCount := normalizeDNSProbeCount(payload.Data.ProbeCount, len(domains))
	interval := normalizeProbeInterval(payload.Data.ProbeIntervalM)

	started := time.Now()
	results := make([]probeResult, 0, probeCount)
	latencies := make([]int64, 0, probeCount)
	errors := make([]string, 0, probeCount)
	byDomainLat := make(map[string][]int64, len(domains))
	byDomainErr := make(map[string][]string, len(domains))

	for i := 0; i < probeCount; i++ {
		domain := domains[i%len(domains)]
		dur, resolvedIP, err := probeDNSOnce(dnsServer, domain, timeout)
		item := probeResult{Index: i + 1, ElapsedMS: dur.Milliseconds(), ElapsedUS: dur.Microseconds()}
		if err != nil {
			item.OK = false
			item.Error = err.Error()
			errors = append(errors, err.Error())
			byDomainErr[domain] = append(byDomainErr[domain], err.Error())
		} else {
			item.OK = true
			item.ResolvedIP = resolvedIP
			latencies = append(latencies, dur.Milliseconds())
			byDomainLat[domain] = append(byDomainLat[domain], dur.Milliseconds())
		}
		results = append(results, item)

		if i < probeCount-1 {
			time.Sleep(interval)
		}
	}

	summary := buildLatencySummary(probeCount, latencies)
	diagnosis := buildDNSDiagnosis(summary, errors)
	perDomainSummary := make(map[string]interface{}, len(domains))
	for _, domain := range domains {
		domainSummary := buildLatencySummary(countDomainProbes(domain, domains, probeCount), byDomainLat[domain])
		perDomainSummary[domain] = map[string]interface{}{
			"summary":   domainSummary,
			"diagnosis": buildDNSDiagnosis(domainSummary, byDomainErr[domain]),
		}
	}

	return map[string]interface{}{
		"service":           "dnsmasq_dns",
		"target_server":     dnsServer,
		"domains":           domains,
		"domain":            domains[0],
		"probe_count":       probeCount,
		"timeout_ms":        timeout.Milliseconds(),
		"probe_interval_ms": interval.Milliseconds(),
		"summary":           summary,
		"diagnosis":         diagnosis,
		"per_domain":        perDomainSummary,
		"results":           results,
		"total_elapsed_ms":  time.Since(started).Milliseconds(),
	}, nil
}

func normalizeDNSDomains(single string, multiple []string) []string {
	if len(multiple) > 0 {
		out := make([]string, 0, len(multiple))
		seen := make(map[string]struct{}, len(multiple))
		for _, d := range multiple {
			d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
			if d == "" {
				continue
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
		if len(out) > 0 {
			return out
		}
	}

	if d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(single, "."))); d != "" {
		return []string{d}
	}

	out := make([]string, len(defaultCaptiveDomains))
	copy(out, defaultCaptiveDomains)
	return out
}

func countDomainProbes(domain string, domains []string, total int) int {
	if len(domains) == 0 || total <= 0 {
		return 0
	}
	count := 0
	for i := 0; i < total; i++ {
		if domains[i%len(domains)] == domain {
			count++
		}
	}
	return count
}

func normalizeProbeCount(v int) int {
	if v <= 0 {
		return 5
	}
	if v > 50 {
		return 50
	}
	return v
}

func normalizeDNSProbeCount(v int, domainCount int) int {
	if v <= 0 {
		count := 5
		if domainCount > count {
			count = domainCount
		}
		if count > 50 {
			count = 50
		}
		return count
	}
	if v > 50 {
		return 50
	}
	return v
}

func normalizeTimeout(v int) time.Duration {
	timeout := time.Duration(v) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	return timeout
}

func normalizeProbeInterval(v int) time.Duration {
	interval := time.Duration(v) * time.Millisecond
	if interval < 0 {
		interval = 0
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	return interval
}

func buildLatencySummary(total int, latencies []int64) latencySummary {
	s := latencySummary{Count: total, Success: len(latencies), Failure: total - len(latencies)}
	if total > 0 {
		s.SuccessRate = float64(s.Success) / float64(total)
	}
	if len(latencies) == 0 {
		return s
	}

	sorted := append([]int64(nil), latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var sum int64
	for _, v := range sorted {
		sum += v
	}

	s.MinLatencyMS = sorted[0]
	s.MaxLatencyMS = sorted[len(sorted)-1]
	s.AvgLatencyMS = sum / int64(len(sorted))
	s.P50LatencyMS = percentile(sorted, 50)
	s.P95LatencyMS = percentile(sorted, 95)
	s.MinLatencyUS = s.MinLatencyMS * 1000
	s.MaxLatencyUS = s.MaxLatencyMS * 1000
	s.AvgLatencyUS = s.AvgLatencyMS * 1000
	s.P50LatencyUS = s.P50LatencyMS * 1000
	s.P95LatencyUS = s.P95LatencyMS * 1000
	return s
}

func percentile(sorted []int64, p int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	idx := (len(sorted) - 1) * p / 100
	return sorted[idx]
}

func buildDHCPDiagnosis(summary latencySummary, errs []string) map[string]interface{} {
	level := "good"
	note := "dnsmasq DHCP service appears healthy"
	suggestion := dhcpSuggestion(level)

	if hasVirtualIfaceCreationFailure(errs) {
		level = "critical"
		note = "DHCP self-probe cannot create a temporary virtual interface on this kernel"
		suggestion = "当前内核不支持 macvlan/veth，请启用相应内核模块（如 kmod-macvlan 或 kmod-veth）后再执行 DHCP 诊断"
		return map[string]interface{}{
			"level":            level,
			"note":             note,
			"suggestion":       suggestion,
			"error_samples":    uniqueStrings(errs, 3),
			"for_ai_reference": true,
		}
	}

	switch {
	case summary.Success == 0:
		level = "critical"
		note = "no DHCP response received; check dnsmasq DHCP bind interface and firewall"
	case summary.SuccessRate < 0.6:
		level = "critical"
		note = "DHCP response success rate is very low"
	case summary.SuccessRate < 0.9:
		level = "warning"
		note = "DHCP response has intermittent timeout/loss"
	case summary.P95LatencyMS > 800:
		level = "warning"
		note = "DHCP latency p95 is high"
	}
	suggestion = dhcpSuggestion(level)

	return map[string]interface{}{
		"level":            level,
		"note":             note,
		"suggestion":       suggestion,
		"error_samples":    uniqueStrings(errs, 3),
		"for_ai_reference": true,
	}
}

func hasVirtualIfaceCreationFailure(errs []string) bool {
	for _, errText := range errs {
		text := strings.ToLower(strings.TrimSpace(errText))
		if strings.Contains(text, "virtual interface creation failed") {
			return true
		}
		if strings.Contains(text, "rtnetlink answers: not supported") {
			return true
		}
	}
	return false
}

func buildDNSDiagnosis(summary latencySummary, errs []string) map[string]interface{} {
	level := "good"
	note := "dnsmasq DNS service appears healthy"

	switch {
	case summary.Count == 0:
		level = "skipped"
		note = "domain was not probed (probe_count smaller than domain list)"
	case summary.Success == 0:
		level = "critical"
		note = "no DNS response received; check dnsmasq DNS listener and upstream reachability"
	case summary.SuccessRate < 0.7:
		level = "critical"
		note = "DNS response success rate is very low"
	case summary.SuccessRate < 0.95:
		level = "warning"
		note = "DNS response has intermittent timeout/loss"
	case summary.P95LatencyMS > 300:
		level = "warning"
		note = "DNS latency p95 is high"
	}

	return map[string]interface{}{
		"level":            level,
		"note":             note,
		"suggestion":       dnsSuggestion(level),
		"error_samples":    uniqueStrings(errs, 3),
		"for_ai_reference": true,
	}
}

func buildWebDiagnosis(summary latencySummary, errs []string, isHTTPS bool) map[string]interface{} {
	level := "good"
	note := "service latency is healthy"

	scheme := "HTTP"
	if isHTTPS {
		scheme = "HTTPS"
	}

	switch {
	case summary.Success == 0:
		level = "critical"
		note = scheme + " service is unreachable"
	case summary.SuccessRate < 0.7:
		level = "critical"
		note = scheme + " service response success rate is very low"
	case summary.SuccessRate < 0.95:
		level = "warning"
		note = scheme + " service has intermittent timeout/loss"
	case summary.P95LatencyMS > 1200:
		level = "warning"
		note = scheme + " service latency p95 is high"
	}

	return map[string]interface{}{
		"level":            level,
		"note":             note,
		"suggestion":       webSuggestion(level, isHTTPS),
		"error_samples":    uniqueStrings(errs, 3),
		"for_ai_reference": true,
	}
}

func dhcpSuggestion(level string) string {
	switch level {
	case "critical":
		return "检查dnsmasq DHCP配置、接口绑定、地址池与防火墙67/UDP转发规则"
	case "warning":
		return "检查LAN广播质量、CPU占用和dnsmasq日志中的超时/冲突信息"
	default:
		return "当前DHCP性能正常，可结合业务高峰持续观测"
	}
}

func dnsSuggestion(level string) string {
	switch level {
	case "skipped":
		return "增加 probe_count 以覆盖全部域名，或缩减待测域名列表"
	case "critical":
		return "检查dnsmasq监听地址、53/UDP可达性、以及上游DNS连通性"
	case "warning":
		return "检查上游DNS质量、缓存命中率和本机负载"
	default:
		return "当前DNS性能正常，可周期性采样留档"
	}
}

func webSuggestion(level string, isHTTPS bool) string {
	service := "HTTP"
	if isHTTPS {
		service = "HTTPS"
	}

	switch level {
	case "critical":
		return "检查apfree-wifidog " + service + "监听端口、进程状态与防火墙放行规则"
	case "warning":
		return "检查apfree-wifidog " + service + "线程负载、证书握手(HTTPS)与系统资源占用"
	default:
		return "当前apfree-wifidog " + service + "服务性能正常，可持续观测"
	}
}

func uniqueStrings(items []string, max int) []string {
	if max <= 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, max)
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		out = append(out, it)
		if len(out) >= max {
			break
		}
	}
	return out
}

func probeDHCPOnce(ifaceName, serverIP string, timeout time.Duration) (time.Duration, string, string, string, error) {
	if isBridgeInterface(ifaceName) {
		return probeDHCPOnceViaNetns(ifaceName, serverIP, timeout)
	}

	tempIfaceName, tempIfaceMAC, cleanup, err := prepareTemporaryDHCPInterface(ifaceName)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("prepare temporary dhcp interface failed: %w", err)
	}
	defer cleanup()

	return runDHCPHandshake(tempIfaceName, ifaceName, serverIP, timeout, tempIfaceMAC)
}

func probeDHCPOnceViaNetns(parentIface, serverIP string, timeout time.Duration) (time.Duration, string, string, string, error) {
	if _, err := net.InterfaceByName(parentIface); err != nil {
		return 0, "", "", "", fmt.Errorf("parent interface not found: %w", err)
	}

	nsName, hostVeth, nsVeth, nsMAC, cleanup, err := prepareDHCPNetns(parentIface)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("prepare dhcp netns failed: %w", err)
	}
	defer cleanup()

	return withNetworkNamespace(nsName, func() (time.Duration, string, string, string, error) {
		return runDHCPHandshake(nsVeth, fmt.Sprintf("ns=%s host=%s parent=%s", nsName, hostVeth, parentIface), serverIP, timeout, nsMAC)
	})
}

func runDHCPHandshake(bindIface, ifaceContext, serverIP string, timeout time.Duration, chaddr net.HardwareAddr) (time.Duration, string, string, string, error) {
	start := time.Now()

	if _, err := net.InterfaceByName(bindIface); err != nil {
		return time.Since(start), "", "", "", fmt.Errorf("interface not found: %w", err)
	}

	xid := randomBytes(4)
	if len(chaddr) < 6 {
		chaddr = randomLocalAdminMAC()
	}
	if len(chaddr) > 16 {
		chaddr = chaddr[:16]
	}

	target := &net.UDPAddr{IP: net.ParseIP(serverIP).To4(), Port: 67}
	if target.IP == nil {
		return time.Since(start), "", "", "", fmt.Errorf("invalid target dhcp server")
	}

	offerDeadline := time.Now().Add(timeout)

	packetFD, err := openDHCPPacketSocket(bindIface)
	if err != nil {
		return time.Since(start), "", "", "", fmt.Errorf("open packet socket failed: %w", err)
	}
	defer unix.Close(packetFD)

	if err := sendDHCPRawPacket(bindIface, chaddr, net.IPv4zero, target.IP, buildDHCPDiscoverPacket(xid, chaddr)); err != nil {
		return time.Since(start), "", "", "", fmt.Errorf("send discover failed: %w", err)
	}

	offerIP, serverID, srcIP, err := waitDHCPMessageOnPacketSocket(packetFD, xid, map[int]struct{}{2: {}}, offerDeadline)
	if err != nil {
		return time.Since(start), "", "", "", fmt.Errorf("wait offer timeout/fail iface=%s(%s) target=%s: %w", bindIface, ifaceContext, target.IP.String(), err)
	}

	serverForRequest := net.ParseIP(serverID).To4()
	if serverForRequest == nil {
		serverForRequest = srcIP
	}
	reqIP := net.ParseIP(offerIP).To4()
	if reqIP == nil {
		return time.Since(start), "", "", "", fmt.Errorf("invalid offered ip %q", offerIP)
	}

	reqPacket := buildDHCPRequestPacket(xid, chaddr, reqIP, serverForRequest)
	if err := sendDHCPRawPacket(bindIface, chaddr, net.IPv4zero, target.IP, reqPacket); err != nil {
		return time.Since(start), offerIP, serverID, "offer", nil
	}

	ackDeadline := time.Now().Add(timeout)
	ackIP, ackServerID, _, ackErr := waitDHCPMessageOnPacketSocket(packetFD, xid, map[int]struct{}{5: {}, 6: {}}, ackDeadline)
	if ackErr != nil {
		return time.Since(start), offerIP, serverID, "offer", nil
	}
	if ackIP == "" {
		ackIP = offerIP
	}
	if ackServerID == "" {
		ackServerID = serverID
	}
	if ackErr == nil && ackServerID == "" {
		ackServerID = serverID
	}
	return time.Since(start), ackIP, ackServerID, "ack", nil
}

func openDHCPPacketSocket(ifaceName string) (int, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return 0, fmt.Errorf("interface lookup failed: %w", err)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return 0, fmt.Errorf("open packet socket failed: %w", err)
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		unix.Close(fd)
		return 0, fmt.Errorf("bind packet socket failed: %w", err)
	}

	return fd, nil
}

func waitDHCPMessageOnPacketSocket(fd int, xid []byte, acceptTypes map[int]struct{}, deadline time.Time) (string, string, net.IP, error) {

	buf := make([]byte, 2048)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return "", "", nil, fmt.Errorf("i/o timeout")
		}
		tv := unix.NsecToTimeval(remaining.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return "", "", nil, fmt.Errorf("set packet socket timeout failed: %w", err)
		}

		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			return "", "", nil, err
		}

		yiaddr, serverID, msgType, srcIP, ok := parseDHCPFromIPv4Frame(buf[:n], xid)
		if !ok {
			continue
		}
		if _, ok := acceptTypes[msgType]; !ok {
			continue
		}
		return yiaddr, serverID, srcIP, nil
	}
}

func sendDHCPRawPacket(ifaceName string, srcMAC net.HardwareAddr, srcIP net.IP, dstIP net.IP, dhcpPayload []byte) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("interface lookup failed: %w", err)
	}

	if len(srcMAC) < 6 {
		return fmt.Errorf("source mac too short")
	}

	dstMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	frame := buildDHCPIPv4EthernetFrame(srcMAC[:6], dstMAC, srcIP.To4(), dstIP.To4(), dhcpPayload)

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return fmt.Errorf("open packet socket failed: %w", err)
	}
	defer unix.Close(fd)

	addr := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_IP),
		Ifindex:  iface.Index,
		Halen:    6,
	}
	copy(addr.Addr[:], dstMAC)

	if err := unix.Sendto(fd, frame, 0, addr); err != nil {
		return fmt.Errorf("send packet failed: %w", err)
	}
	return nil
}

func buildDHCPIPv4EthernetFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, dhcpPayload []byte) []byte {
	if srcIP == nil {
		srcIP = net.IPv4zero
	}
	if dstIP == nil {
		dstIP = net.IPv4bcast
	}

	udpLen := 8 + len(dhcpPayload)
	ipLen := 20 + udpLen

	eth := make([]byte, 14)
	copy(eth[0:6], dstMAC)
	copy(eth[6:12], srcMAC)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], uint16(binary.BigEndian.Uint16(randomBytes(2))))
	binary.BigEndian.PutUint16(ip[6:8], 0)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip))

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	binary.BigEndian.PutUint16(udp[6:8], 0)

	frame := make([]byte, 0, len(eth)+len(ip)+len(udp)+len(dhcpPayload))
	frame = append(frame, eth...)
	frame = append(frame, ip...)
	frame = append(frame, udp...)
	frame = append(frame, dhcpPayload...)
	return frame
}

func ipv4HeaderChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func parseDHCPFromIPv4Frame(frame []byte, xid []byte) (string, string, int, net.IP, bool) {
	if len(frame) < 14 {
		return "", "", 0, nil, false
	}

	offset := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(frame) < 18 {
			return "", "", 0, nil, false
		}
		offset = 18
		etherType = binary.BigEndian.Uint16(frame[16:18])
	}
	if etherType != 0x0800 {
		return "", "", 0, nil, false
	}

	if len(frame) < offset+20 {
		return "", "", 0, nil, false
	}
	ip := frame[offset:]
	if (ip[0] >> 4) != 4 {
		return "", "", 0, nil, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+8 {
		return "", "", 0, nil, false
	}
	if ip[9] != 17 {
		return "", "", 0, nil, false
	}

	srcIP := net.IPv4(ip[12], ip[13], ip[14], ip[15])
	udp := ip[ihl:]
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if srcPort != 67 || dstPort != 68 {
		return "", "", 0, nil, false
	}

	payload := udp[8:]
	if len(payload) < 240 {
		return "", "", 0, nil, false
	}
	if payload[0] != 2 {
		return "", "", 0, nil, false
	}
	if string(payload[4:8]) != string(xid) {
		return "", "", 0, nil, false
	}

	msgType, serverID := parseDHCPResponseOptions(payload[240:])
	yiaddr := net.IPv4(payload[16], payload[17], payload[18], payload[19]).String()
	return yiaddr, serverID, msgType, srcIP, true
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}

func withNetworkNamespace(nsName string, fn func() (time.Duration, string, string, string, error)) (time.Duration, string, string, string, error) {
	origNs, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return 0, "", "", "", fmt.Errorf("open current netns failed: %w", err)
	}
	defer origNs.Close()

	targetNs, err := os.Open("/var/run/netns/" + nsName)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("open target netns %s failed: %w", nsName, err)
	}
	defer targetNs.Close()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := unix.Setns(int(targetNs.Fd()), unix.CLONE_NEWNET); err != nil {
		return 0, "", "", "", fmt.Errorf("setns to %s failed: %w", nsName, err)
	}

	defer func() {
		_ = unix.Setns(int(origNs.Fd()), unix.CLONE_NEWNET)
	}()

	return fn()
}

func prepareDHCPNetns(parentIface string) (string, string, string, net.HardwareAddr, func(), error) {
	nsName := fmt.Sprintf("dhcpns-%x", randomBytes(3))
	hostVeth := fmt.Sprintf("dhcph-%x", randomBytes(3))
	nsVeth := fmt.Sprintf("dhcpn-%x", randomBytes(3))
	nsMAC := randomLocalAdminMAC()

	run := func(cmd string, args ...string) error {
		out, err := exec.Command(cmd, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s failed: %v output=%s", cmd, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	cleanup := func() {
		_, _ = exec.Command("ip", "link", "del", "dev", hostVeth).CombinedOutput()
		_, _ = exec.Command("ip", "netns", "del", nsName).CombinedOutput()
	}

	if err := run("ip", "netns", "add", nsName); err != nil {
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "link", "add", "name", hostVeth, "type", "veth", "peer", "name", nsVeth); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "link", "set", "dev", hostVeth, "master", parentIface); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "link", "set", "dev", hostVeth, "up"); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "link", "set", "dev", nsVeth, "netns", nsName); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "netns", "exec", nsName, "ip", "link", "set", "dev", "lo", "up"); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "netns", "exec", nsName, "ip", "link", "set", "dev", nsVeth, "address", nsMAC.String()); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}
	if err := run("ip", "netns", "exec", nsName, "ip", "link", "set", "dev", nsVeth, "up"); err != nil {
		cleanup()
		return "", "", "", nil, nil, err
	}

	return nsName, hostVeth, nsVeth, nsMAC, cleanup, nil
}

func prepareTemporaryDHCPInterface(parentIface string) (string, net.HardwareAddr, func(), error) {
	parentIface = strings.TrimSpace(parentIface)
	if parentIface == "" {
		return "", nil, nil, fmt.Errorf("parent interface is empty")
	}

	if _, err := net.InterfaceByName(parentIface); err != nil {
		return "", nil, nil, fmt.Errorf("parent interface not found: %w", err)
	}

	kinds := orderedVirtualInterfaceKinds(parentIface)
	attemptErrs := make([]string, 0, len(kinds))

	for _, kind := range kinds {
		name := fmt.Sprintf("dhcpv-%x", randomBytes(3))
		peerName := fmt.Sprintf("dhcpp-%x", randomBytes(3))
		mac := randomLocalAdminMAC()

		bindIface, cleanup, err := setupProbeInterface(kind, parentIface, name, peerName, mac)
		if err == nil {
			rememberVirtualIfaceSupport(kind, true)
			return bindIface, mac, cleanup, nil
		}

		rememberVirtualIfaceSupport(kind, !isVirtualIfaceNotSupportedError(err))
		attemptErrs = append(attemptErrs, fmt.Sprintf("%s=%v", kind, err))
	}

	return "", nil, nil, fmt.Errorf("virtual interface creation failed (parent=%s): %s", parentIface, strings.Join(attemptErrs, "; "))
}

func setupProbeInterface(kind, parentIface, ifaceName, peerName string, mac net.HardwareAddr) (string, func(), error) {
	switch kind {
	case "macvlan":
		return setupMacvlanProbeInterface(parentIface, ifaceName, mac)
	case "ipvlan":
		return setupIPvlanProbeInterface(parentIface, ifaceName, mac)
	case "veth":
		return setupVethProbeInterface(parentIface, ifaceName, peerName, mac)
	default:
		return "", nil, fmt.Errorf("unsupported probe interface kind: %s", kind)
	}
}

func orderedVirtualInterfaceKinds(parentIface string) []string {
	baseKinds := append([]string{}, dhcpVirtualIfaceKinds...)
	if isBridgeInterface(parentIface) {
		// Minimal strategy for bridge parents: inject via a bridge-attached veth.
		// This avoids ambiguous behavior from macvlan/ipvlan on bridge masters.
		return []string{"veth"}
	}

	dhcpVirtualIfaceState.mu.Lock()
	defer dhcpVirtualIfaceState.mu.Unlock()

	ordered := make([]string, 0, len(baseKinds))
	for _, kind := range baseKinds {
		if dhcpVirtualIfaceState.known[kind] && dhcpVirtualIfaceState.supported[kind] {
			ordered = append(ordered, kind)
		}
	}
	for _, kind := range baseKinds {
		if !dhcpVirtualIfaceState.known[kind] {
			ordered = append(ordered, kind)
		}
	}
	for _, kind := range baseKinds {
		if dhcpVirtualIfaceState.known[kind] && !dhcpVirtualIfaceState.supported[kind] {
			ordered = append(ordered, kind)
		}
	}
	if len(ordered) == 0 {
		return append([]string{}, baseKinds...)
	}
	return ordered
}

func isBridgeInterface(ifaceName string) bool {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/sys/class/net/%s/bridge", ifaceName))
	return err == nil
}

func rememberVirtualIfaceSupport(kind string, supported bool) {
	dhcpVirtualIfaceState.mu.Lock()
	dhcpVirtualIfaceState.known[kind] = true
	dhcpVirtualIfaceState.supported[kind] = supported
	dhcpVirtualIfaceState.mu.Unlock()
}

func isVirtualIfaceNotSupportedError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "not supported") {
		return true
	}
	if strings.Contains(text, "operation not supported") {
		return true
	}
	return false
}

func setupMacvlanProbeInterface(parentIface, ifaceName string, mac net.HardwareAddr) (string, func(), error) {
	if output, err := exec.Command("ip", "link", "add", "link", parentIface, "name", ifaceName, "type", "macvlan", "mode", "bridge").CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("create macvlan failed: %v output=%s", err, strings.TrimSpace(string(output)))
	}

	cleanup := func() {
		_, _ = exec.Command("ip", "link", "del", "dev", ifaceName).CombinedOutput()
	}

	if output, err := exec.Command("ip", "link", "set", "dev", ifaceName, "address", mac.String()).CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("set mac on %s failed: %v output=%s", ifaceName, err, strings.TrimSpace(string(output)))
	}

	if output, err := exec.Command("ip", "link", "set", "dev", ifaceName, "up").CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("bring up %s failed: %v output=%s", ifaceName, err, strings.TrimSpace(string(output)))
	}

	return ifaceName, cleanup, nil
}

func setupIPvlanProbeInterface(parentIface, ifaceName string, mac net.HardwareAddr) (string, func(), error) {
	if output, err := exec.Command("ip", "link", "add", "link", parentIface, "name", ifaceName, "type", "ipvlan", "mode", "l2").CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("create ipvlan failed: %v output=%s", err, strings.TrimSpace(string(output)))
	}

	cleanup := func() {
		_, _ = exec.Command("ip", "link", "del", "dev", ifaceName).CombinedOutput()
	}

	if output, err := exec.Command("ip", "link", "set", "dev", ifaceName, "address", mac.String()).CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("set mac on %s failed: %v output=%s", ifaceName, err, strings.TrimSpace(string(output)))
	}

	if output, err := exec.Command("ip", "link", "set", "dev", ifaceName, "up").CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("bring up %s failed: %v output=%s", ifaceName, err, strings.TrimSpace(string(output)))
	}

	return ifaceName, cleanup, nil
}

func setupVethProbeInterface(parentIface, ifaceName, peerName string, mac net.HardwareAddr) (string, func(), error) {
	if output, err := exec.Command("ip", "link", "add", "name", ifaceName, "type", "veth", "peer", "name", peerName).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("create veth failed: %v output=%s", err, strings.TrimSpace(string(output)))
	}

	cleanup := func() {
		_, _ = exec.Command("ip", "link", "del", "dev", ifaceName).CombinedOutput()
	}

	if output, err := exec.Command("ip", "link", "set", "dev", peerName, "master", parentIface).CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("attach peer %s to %s failed: %v output=%s", peerName, parentIface, err, strings.TrimSpace(string(output)))
	}

	if output, err := exec.Command("ip", "link", "set", "dev", peerName, "address", mac.String()).CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("set mac on peer %s failed: %v output=%s", peerName, err, strings.TrimSpace(string(output)))
	}

	if output, err := exec.Command("ip", "link", "set", "dev", peerName, "up").CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("bring up peer %s failed: %v output=%s", peerName, err, strings.TrimSpace(string(output)))
	}

	if output, err := exec.Command("ip", "link", "set", "dev", ifaceName, "up").CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("bring up %s failed: %v output=%s", ifaceName, err, strings.TrimSpace(string(output)))
	}

	// For bridge parents, bind/send on the bridge-attached endpoint so packets
	// enter the parent bridge broadcast domain directly.
	return peerName, cleanup, nil
}

func randomLocalAdminMAC() net.HardwareAddr {
	mac := randomBytes(6)
	// Set local-admin bit and clear multicast bit.
	mac[0] = (mac[0] | 0x02) & 0xfe
	return net.HardwareAddr(mac)
}

func probeDNSOnce(dnsServer, domain string, timeout time.Duration) (time.Duration, string, error) {
	start := time.Now()

	queryID := binary.BigEndian.Uint16(randomBytes(2))
	query, err := buildDNSQuery(queryID, domain)
	if err != nil {
		return time.Since(start), "", fmt.Errorf("build query failed: %w", err)
	}

	conn, err := net.DialTimeout("udp", net.JoinHostPort(dnsServer, "53"), timeout)
	if err != nil {
		return time.Since(start), "", fmt.Errorf("dial dns failed: %w", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return time.Since(start), "", fmt.Errorf("set deadline failed: %w", err)
	}

	if _, err := conn.Write(query); err != nil {
		return time.Since(start), "", fmt.Errorf("send query failed: %w", err)
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return time.Since(start), "", fmt.Errorf("read response failed: %w", err)
	}
	if n < 12 {
		return time.Since(start), "", fmt.Errorf("dns response too short")
	}

	resp := buf[:n]
	respID := binary.BigEndian.Uint16(resp[0:2])
	if respID != queryID {
		return time.Since(start), "", fmt.Errorf("dns response id mismatch")
	}

	rcode := int(resp[3] & 0x0f)
	if rcode != 0 {
		return time.Since(start), "", fmt.Errorf("dns server returned rcode=%d", rcode)
	}

	if ip, ok := parseFirstARecord(resp); ok {
		return time.Since(start), ip, nil
	}
	return time.Since(start), "", nil
}

func probeWebOnce(client *http.Client, targetURL string, timeout time.Duration) (time.Duration, int, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return time.Since(start), 0, fmt.Errorf("build request failed: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return time.Since(start), 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	_, _ = io.CopyN(io.Discard, resp.Body, 1024)
	return time.Since(start), resp.StatusCode, nil
}

func buildDHCPDiscoverPacket(xid []byte, chaddr []byte) []byte {
	packet := make([]byte, 240)
	packet[0] = 1
	packet[1] = 1
	packet[2] = 6
	copy(packet[4:8], xid)
	binary.BigEndian.PutUint16(packet[10:12], 0x8000)
	copy(packet[28:28+len(chaddr)], chaddr)

	packet[236] = 99
	packet[237] = 130
	packet[238] = 83
	packet[239] = 99

	hostname := []byte("clawwrt-diag")
	clientID := append([]byte{1}, chaddr...)
	options := []byte{
		53, 1, 1,
		55, 3, 1, 3, 6,
	}
	options = append(options, 12, byte(len(hostname)))
	options = append(options, hostname...)
	options = append(options, 61, byte(len(clientID)))
	options = append(options, clientID...)
	options = append(options, 255)

	return append(packet, options...)
}

func buildDHCPRequestPacket(xid []byte, chaddr []byte, requestedIP net.IP, serverID net.IP) []byte {
	packet := make([]byte, 240)
	packet[0] = 1
	packet[1] = 1
	packet[2] = 6
	copy(packet[4:8], xid)
	binary.BigEndian.PutUint16(packet[10:12], 0x8000)
	copy(packet[28:28+len(chaddr)], chaddr)

	packet[236] = 99
	packet[237] = 130
	packet[238] = 83
	packet[239] = 99

	hostname := []byte("clawwrt-diag")
	clientID := append([]byte{1}, chaddr...)
	options := []byte{
		53, 1, 3, // DHCPREQUEST
		55, 3, 1, 3, 6,
	}

	if requested := requestedIP.To4(); requested != nil {
		options = append(options, 50, 4)
		options = append(options, requested...)
	}
	if sid := serverID.To4(); sid != nil {
		options = append(options, 54, 4)
		options = append(options, sid...)
	}

	options = append(options, 12, byte(len(hostname)))
	options = append(options, hostname...)
	options = append(options, 61, byte(len(clientID)))
	options = append(options, clientID...)
	options = append(options, 255)

	return append(packet, options...)
}

func parseDHCPResponseOptions(options []byte) (int, string) {
	msgType := 0
	serverID := ""
	for i := 0; i < len(options); {
		op := options[i]
		i++
		if op == 0 {
			continue
		}
		if op == 255 {
			break
		}
		if i >= len(options) {
			break
		}
		l := int(options[i])
		i++
		if i+l > len(options) {
			break
		}
		val := options[i : i+l]
		i += l
		switch op {
		case 53:
			if len(val) == 1 {
				msgType = int(val[0])
			}
		case 54:
			if len(val) == 4 {
				serverID = net.IPv4(val[0], val[1], val[2], val[3]).String()
			}
		}
	}
	return msgType, serverID
}

func dhcpMessageTypeName(t int) string {
	switch t {
	case 2:
		return "offer"
	case 5:
		return "ack"
	default:
		return strconv.Itoa(t)
	}
}

func setSocketBroadcast(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func bindSocketToInterface(conn *net.UDPConn, ifaceName string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var opErr error
	err = rawConn.Control(func(fd uintptr) {
		opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifaceName)
	})
	if err != nil {
		return err
	}
	return opErr
}

func buildDNSQuery(queryID uint16, domain string) ([]byte, error) {
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	if len(labels) == 0 {
		return nil, fmt.Errorf("empty domain")
	}

	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], queryID)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)

	for _, label := range labels {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label too long")
		}
		query = append(query, byte(len(label)))
		query = append(query, []byte(label)...)
	}
	query = append(query, 0)

	qTypeA := make([]byte, 2)
	qClassIN := make([]byte, 2)
	binary.BigEndian.PutUint16(qTypeA, 1)
	binary.BigEndian.PutUint16(qClassIN, 1)
	query = append(query, qTypeA...)
	query = append(query, qClassIN...)
	return query, nil
}

func parseFirstARecord(resp []byte) (string, bool) {
	if len(resp) < 12 {
		return "", false
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return "", false
	}

	offset := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(resp, offset)
		if !ok || next+4 > len(resp) {
			return "", false
		}
		offset = next + 4
	}

	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(resp, offset)
		if !ok || next+10 > len(resp) {
			return "", false
		}
		offset = next
		rType := binary.BigEndian.Uint16(resp[offset : offset+2])
		rClass := binary.BigEndian.Uint16(resp[offset+2 : offset+4])
		rdLen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10
		if offset+rdLen > len(resp) {
			return "", false
		}
		if rType == 1 && rClass == 1 && rdLen == 4 {
			ip := net.IPv4(resp[offset], resp[offset+1], resp[offset+2], resp[offset+3]).String()
			return ip, true
		}
		offset += rdLen
	}
	return "", false
}

func skipDNSName(resp []byte, offset int) (int, bool) {
	if offset >= len(resp) {
		return 0, false
	}
	for {
		if offset >= len(resp) {
			return 0, false
		}
		l := int(resp[offset])
		if l == 0 {
			return offset + 1, true
		}
		if l&0xc0 == 0xc0 {
			if offset+1 >= len(resp) {
				return 0, false
			}
			return offset + 2, true
		}
		offset++
		if offset+l > len(resp) {
			return 0, false
		}
		offset += l
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		now := uint64(time.Now().UnixNano())
		for i := range b {
			b[i] = byte(now >> (i * 8))
		}
	}
	return b
}
