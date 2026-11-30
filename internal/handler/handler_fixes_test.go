package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func newTestUCI(t *testing.T, files map[string]string) *sysutil.UCI {
	t.Helper()
	uciBin := strings.TrimSpace(os.Getenv("UCI_BIN"))
	if uciBin == "" {
		if lp, err := exec.LookPath("uci"); err == nil {
			uciBin = lp
		}
	}
	if uciBin == "" {
		t.Skip("uci binary not found in UCI_BIN or PATH")
	}
	if _, err := os.Stat(uciBin); err != nil {
		t.Skipf("uci binary not available at %s: %v", uciBin, err)
	}
	confDir := t.TempDir()
	saveDir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(confDir, name), []byte(content), 0600); err != nil {
			t.Fatalf("seed uci file %s: %v", name, err)
		}
	}
	return sysutil.NewUCIWithConfig(uciBin, "-c", confDir, "-P", saveDir)
}

type syncRecordingRunner struct {
	mu       sync.Mutex
	commands []string
	argsLog  [][]string
	runFn    func(ctx context.Context, binary string, args ...string) (string, error)
}

func (r *syncRecordingRunner) Run(command string, timeout time.Duration) (string, error) {
	r.mu.Lock()
	r.commands = append(r.commands, command)
	r.mu.Unlock()
	return "", nil
}

func (r *syncRecordingRunner) RunArgs(ctx context.Context, binary string, args ...string) (string, error) {
	r.mu.Lock()
	r.argsLog = append(r.argsLog, append([]string{binary}, args...))
	fn := r.runFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, binary, args...)
	}
	return "", nil
}

func (r *syncRecordingRunner) ArgsLog() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.argsLog))
	for i, item := range r.argsLog {
		out[i] = append([]string(nil), item...)
	}
	return out
}

func startMockWdctlxServer(t *testing.T, handler func(cmd string) string) (*sysutil.WdctlxClient, *[]string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cw-wd-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "wd.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var received []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 8192)
				n, _ := c.Read(buf)
				cmd := strings.TrimSpace(string(buf[:n]))
				mu.Lock()
				received = append(received, cmd)
				mu.Unlock()
				resp := handler(cmd)
				_, _ = c.Write([]byte(resp))
			}(conn)
		}
	}()

	return sysutil.NewWdctlxClientWithPath(sockPath), &received
}

func TestFirmwareUpgradeHTTPSValidationSHA256AndDeferReset(t *testing.T) {
	done := make(chan struct{}, 4)
	runner := &syncRecordingRunner{
		runFn: func(_ context.Context, binary string, args ...string) (string, error) {
			done <- struct{}{}
			return "", nil
		},
	}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())

	// Reject plain HTTP by default and injection strings
	if _, err := d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"http://example.com/fw.bin"}}`)); err == nil {
		t.Fatal("expected plain http URL without allow_http to be rejected")
	}
	if _, err := d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"https://example.com/fw.bin'; id #"}}`)); err == nil {
		t.Fatal("expected URL with whitespace/injection to be rejected")
	}
	if _, err := d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"https://example.com/fw.bin","sha256":"bad"}}`)); err == nil {
		t.Fatal("expected invalid sha256 to be rejected")
	}
	if _, err := d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"https://example.com/fw.bin"}}`)); err == nil {
		t.Fatal("expected missing sha256 without allow_unverified to be rejected")
	}

	// Verify firmwareUpgradeInFlight is false after validation rejections
	if _, err := d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"https://example.com/fw.bin","allow_unverified":true}}`)); err != nil {
		t.Fatalf("expected valid https URL upgrade with allow_unverified to start, got %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sysupgrade RunArgs")
	}

	// Wait briefly for defer cleanup then verify second upgrade is NOT locked out!
	deadline := time.Now().Add(2 * time.Second)
	var secondErr error
	for time.Now().Before(deadline) {
		_, secondErr = d.handleFirmwareUpgrade(json.RawMessage(`{"data":{"url":"https://example.com/fw2.bin","force":true,"allow_unverified":true}}`))
		if secondErr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if secondErr != nil {
		t.Fatalf("firmwareUpgradeInFlight remained locked after sysupgrade returned: %v", secondErr)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second sysupgrade RunArgs")
	}

	// Verify SHA-256 download + verification path with allow_http against local 127.0.0.1 server
	fwBody := []byte("openwrt-sysupgrade-image-bytes")
	sum := sha256.Sum256(fwBody)
	goodHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fwBody)
	}))
	defer srv.Close()

	// Wait for previous upgrade goroutine to clear
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.firmwareUpgradeMu.Lock()
		inFlight := d.firmwareUpgradeInFlight
		d.firmwareUpgradeMu.Unlock()
		if !inFlight {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	reqBody, _ := json.Marshal(map[string]interface{}{
		"data": map[string]interface{}{
			"url":        srv.URL + "/fw.bin",
			"allow_http": true,
			"sha256":     goodHex,
		},
	})
	if _, err := d.handleFirmwareUpgrade(reqBody); err != nil {
		t.Fatalf("expected allow_http + valid sha256 upgrade to succeed, got %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SHA-256 verified sysupgrade")
	}

	argsLog := runner.ArgsLog()
	if len(argsLog) != 3 {
		t.Fatalf("expected 3 RunArgs calls, got %#v", argsLog)
	}
	if !reflect.DeepEqual(argsLog[0], []string{"sysupgrade", "https://example.com/fw.bin"}) {
		t.Fatalf("unexpected first sysupgrade args: %#v", argsLog[0])
	}
	if !reflect.DeepEqual(argsLog[1], []string{"sysupgrade", "-F", "https://example.com/fw2.bin"}) {
		t.Fatalf("unexpected second sysupgrade args: %#v", argsLog[1])
	}
	if argsLog[2][0] != "sysupgrade" || !strings.Contains(argsLog[2][1], "clawwrt-firmware-") {
		t.Fatalf("expected temp file passed to sysupgrade, got %#v", argsLog[2])
	}
	if len(runner.commands) != 0 {
		t.Fatalf("expected zero sh -c calls, got %#v", runner.commands)
	}
}

func TestBpfHandlersValidationRunArgsAndJsonValid(t *testing.T) {
	runner := &syncRecordingRunner{
		runFn: func(_ context.Context, binary string, args ...string) (string, error) {
			if binary == "aw-bpfctl" && len(args) >= 2 && args[1] == "json" {
				if args[0] == "ipv4" {
					return "not valid json\n", nil
				}
				return `{"status":"ok","entries":[]}`, nil
			}
			return "ok", nil
		},
	}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())

	// Reject injections
	if _, err := d.handleBpfAdd(json.RawMessage(`{"data":{"table":"ipv4","address":"1.2.3.4; id"}}`)); err == nil {
		t.Fatal("expected invalid ipv4 address to fail")
	}
	if _, err := d.handleBpfDel(json.RawMessage(`{"data":{"table":"mac","address":"bad-mac"}}`)); err == nil {
		t.Fatal("expected invalid mac address to fail")
	}
	if _, err := d.handleBpfUpdate(json.RawMessage(`{"data":{"table":"sid","target":"123; id","downrate":100,"uprate":100}}`)); err == nil {
		t.Fatal("expected invalid sid target to fail")
	}
	if _, err := d.handleBpfUpdate(json.RawMessage(`{"data":{"table":"ipv4","target":"10.0.0.2","downrate":-1,"uprate":100}}`)); err == nil {
		t.Fatal("expected negative rate to fail")
	}

	// Valid calls use RunArgs
	if _, err := d.handleBpfAdd(json.RawMessage(`{"data":{"table":"mac","address":"AA-BB-CC-DD-EE-FF"}}`)); err != nil {
		t.Fatalf("handleBpfAdd failed: %v", err)
	}
	if _, err := d.handleBpfUpdate(json.RawMessage(`{"data":{"table":"sid","target":"42","downrate":1000,"uprate":500}}`)); err != nil {
		t.Fatalf("handleBpfUpdate failed: %v", err)
	}

	// invalid JSON output from aw-bpfctl json must not fail json.Marshal
	badJSONRes, err := d.handleBpfJson(json.RawMessage(`{"data":{"table":"ipv4"}}`))
	if err != nil {
		t.Fatalf("handleBpfJson returned error: %v", err)
	}
	if _, err := json.Marshal(badJSONRes); err != nil {
		t.Fatalf("json.Marshal failed on degraded bpf json result: %v", err)
	}
	goodJSONRes, err := d.handleBpfJson(json.RawMessage(`{"data":{"table":"l7"}}`))
	if err != nil {
		t.Fatalf("handleBpfJson l7 returned error: %v", err)
	}
	encoded, err := json.Marshal(goodJSONRes)
	if err != nil || string(encoded) != `{"status":"ok","entries":[]}` {
		t.Fatalf("unexpected valid json passthrough: %s (err=%v)", encoded, err)
	}

	argsLog := runner.ArgsLog()
	expectedFirst := []string{"aw-bpfctl", "mac", "add", "aa:bb:cc:dd:ee:ff"}
	if !reflect.DeepEqual(argsLog[0], expectedFirst) {
		t.Fatalf("unexpected RunArgs call: got %#v want %#v", argsLog[0], expectedFirst)
	}
}

func TestVpnValidationWGWhitelistAnd0600(t *testing.T) {
	oldWGDir := wireguardConfigDir
	wireguardConfigDir = t.TempDir()
	t.Cleanup(func() { wireguardConfigDir = oldWGDir })

	runner := &syncRecordingRunner{
		runFn: func(_ context.Context, binary string, args ...string) (string, error) {
			if binary == "iwinfo" {
				return "not valid json scan", nil
			}
			return "", nil
		},
	}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())
	d.distro = &sysutil.DistroInfo{ID: sysutil.DistroUbuntu}

	// Reject bad iface names across all VPN routes/reset handlers
	for _, bad := range []string{".", "..", "../etc/passwd", "wg0; id", "verylonginterfacename123"} {
		req, _ := json.Marshal(map[string]interface{}{"data": map[string]interface{}{"interface": bad, "routes": []string{"10.0.0.0/24"}, "domains": []string{"example.com"}}})
		if _, err := d.handleResetWireguardVpn(req); err == nil {
			t.Fatalf("handleResetWireguardVpn accepted invalid iface %q", bad)
		}
		if _, err := d.handleGetVpnRoutes(req); err == nil {
			t.Fatalf("handleGetVpnRoutes accepted invalid iface %q", bad)
		}
		if _, err := d.handleSetVpnRoutes(req); err == nil {
			t.Fatalf("handleSetVpnRoutes accepted invalid iface %q", bad)
		}
		if _, err := d.handleSetVpnDomainRoutes(req); err == nil {
			t.Fatalf("handleSetVpnDomainRoutes accepted invalid iface %q", bad)
		}
		if _, err := d.handleDeleteVpnRoutes(req); err == nil {
			t.Fatalf("handleDeleteVpnRoutes accepted invalid iface %q", bad)
		}
	}

	// Reject invalid CIDR
	if _, err := d.handleSetVpnRoutes(json.RawMessage(`{"data":{"interface":"wg0","routes":["10.0.0.1; id"]}}`)); err == nil {
		t.Fatal("expected invalid CIDR in set_vpn_routes to fail")
	}
	if _, err := d.handleDeleteVpnRoutes(json.RawMessage(`{"data":{"interface":"wg0","routes":["999.999.999.999/32"]}}`)); err == nil {
		t.Fatal("expected invalid CIDR in delete_vpn_routes to fail")
	}

	// Reject newline injection inside WireGuard field values
	if _, err := d.handleSetWireguardVpnGeneric(json.RawMessage(`{
		"data": {
			"interface": {
				"PrivateKey": "priv123\nPostUp = touch /tmp/pwned",
				"Address": "10.0.0.2/24"
			},
			"peers": []
		}
	}`)); err == nil {
		t.Fatal("expected newline inside PrivateKey value to be rejected")
	}

	// WG key whitelist strips PreUp/PostUp/PreDown/PostDown + 0600 file permissions
	_, err := d.handleSetWireguardVpnGeneric(json.RawMessage(`{
		"data": {
			"interface": {
				"PrivateKey": "priv123",
				"Address": "10.0.0.2/24",
				"PreUp": "id",
				"PostUp": "id",
				"PreDown": "id",
				"PostDown": "id"
			},
			"peers": [{
				"PublicKey": "pub123",
				"AllowedIPs": ["0.0.0.0/0"],
				"PostUp": "id"
			}]
		}
	}`))
	if err != nil {
		t.Fatalf("handleSetWireguardVpnGeneric failed: %v", err)
	}
	confPath := filepath.Join(wireguardConfigDir, "wg0.conf")
	info, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat wg0.conf failed: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected wg0.conf mode 0600, got %o", info.Mode().Perm())
	}
	confBytes, _ := os.ReadFile(confPath)
	conf := string(confBytes)
	for _, forbidden := range []string{"PreUp", "PostUp", "PreDown", "PostDown", "pwned"} {
		if strings.Contains(conf, forbidden) {
			t.Fatalf("wg0.conf retained forbidden directive %q:\n%s", forbidden, conf)
		}
	}

	// handleScanWifi rejects invalid device and wraps non-JSON scan output safely
	if _, err := d.handleScanWifi(json.RawMessage(`{"data":{"device":"radio0; id"}}`)); err == nil {
		t.Fatal("expected handleScanWifi to reject invalid device")
	}
	// Make ubus fail and iwinfo return invalid JSON starting with '{'
	runner.runFn = func(_ context.Context, binary string, args ...string) (string, error) {
		if binary == "ubus" {
			return "{broken json", nil
		}
		return "", nil
	}
	scanRes, err := d.handleScanWifi(json.RawMessage(`{"data":{"device":"radio0"}}`))
	if err != nil {
		t.Fatalf("handleScanWifi failed: %v", err)
	}
	if _, marshalErr := json.Marshal(scanRes); marshalErr != nil {
		t.Fatalf("json.Marshal failed on malformed scan_wifi output: %v", marshalErr)
	}
}

func TestDispatcherAliasLogRedactionAndRealUCIContracts(t *testing.T) {
	uci := newTestUCI(t, map[string]string{
		"clawwrt": `config server 'main'
	option auth_mode '2'
	option server_addr 'portal.local'
	option server_port '8443'
	option use_ssl '1'
`,
		"wifidogx": `config wifidogx 'common'
	option check_interval '45'
	option client_timeout '15'
	option selected_long_conn 'openclaw'

config gateway 'apfree'
	option gateway_name 'br-lan'
	option gateway_channel 'apfree-ch'
	option gateway_id '5CC7D742A336'
	option gateway_subnetv4 '192.168.8.1/24'

config auth 'local'
	option auth_server_hostname '127.0.0.1'
	option auth_server_port '8001'

config longconn 'openclaw'
	option long_conn_mode 'wss'
	option ws_server_hostname 'ws.example.com'
	option ws_server_port '443'
	option ws_server_path '/ws/wifidogx'
	option mqtt_server_hostname 'mqtt.example.com'
	option mqtt_server_port '8883'
	option mqtt_username 'u1'
	option mqtt_password 'p1'
`,
		"xfrpc": `config xfrpc 'common'
	option enabled '1'
	option server_addr 'frp.example.com'
	option server_port '7000'
	option token 'frp-secret-tok'

config http 'web01'
	option local_ip '127.0.0.1'

config tcp
	option local_ip '127.0.0.1'
config tcp
	option local_ip '127.0.0.2'
config tcp
	option local_ip '127.0.0.3'
config tcp
	option local_ip '127.0.0.4'
`,
		"network": `config interface 'wg0'
	option proto 'wireguard'
	list addresses '10.0.0.2/24'
	list addresses 'fd00::2/64'

config interface 'lan_static'
	option proto 'static'

config wireguard_wg0
	option public_key 'k0'
config wireguard_wg0
	option public_key 'k1'
config wireguard_wg0
	option public_key 'k2'
config wireguard_wg0
	option public_key 'k3'
`,
		"wireless": `config wifi-device 'radio0'
	option channel '6'

config wifi-iface
	option device 'radio0'
	option mode 'sta'
config wifi-iface
	option device 'radio0'
	option mode 'sta'
config wifi-iface
	option device 'radio0'
	option mode 'sta'
config wifi-iface
	option device 'radio0'
	option mode 'sta'
`,
	})

	runner := &syncRecordingRunner{}
	d := NewDispatcher(uci, runner, sysutil.NewWdctlxClient())
	d.distro = &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}

	// 1. get_xfrpc_config route works and Dispatch log redacts sensitive fields
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	respBytes, err := d.Dispatch("get_xfrpc_config", "req-1", json.RawMessage(`{"data":{"token":"super-secret-tok","password":"pw1","private_key":"pk1","key":"wifi-key"}}`))
	if err != nil {
		t.Fatalf("Dispatch get_xfrpc_config error: %v", err)
	}
	var respObj map[string]interface{}
	if err := json.Unmarshal(respBytes, &respObj); err != nil || respObj["response"] != "200" {
		t.Fatalf("unexpected get_xfrpc_config response: %s (err=%v)", respBytes, err)
	}
	logged := logBuf.String()
	for _, secret := range []string{"super-secret-tok", "pw1", "pk1", "wifi-key"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("Dispatch log leaked secret %q: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in dispatcher log: %s", logged)
	}

	// 2. trusted_macs alignment
	if _, err := d.handleSyncTrustedMac(json.RawMessage(`{"data":{"macs":["AA:BB:CC:DD:EE:01","aa-bb-cc-dd-ee-02"]}}`)); err != nil {
		t.Fatalf("handleSyncTrustedMac failed: %v", err)
	}
	macsRes, err := d.handleGetTrustedMac(json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("handleGetTrustedMac failed: %v", err)
	}
	macsList, _ := macsRes.(map[string]interface{})["macs"].([]string)
	if !reflect.DeepEqual(macsList, []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}) {
		t.Fatalf("unexpected trusted_macs list: %#v", macsList)
	}
	rawTrusted, _ := uci.GetList("wifidogx", "common", "trusted_macs")
	if len(rawTrusted) != 2 {
		t.Fatalf("expected wifidogx.common.trusted_macs in UCI, got %#v", rawTrusted)
	}

	// 3. getSelectedLongConn + gateway UCI keys (check_interval/client_timeout/gateway_*)
	wsRes, err := d.handleGetWebsocketServer(json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("handleGetWebsocketServer failed: %v", err)
	}
	wsMap := wsRes.(map[string]interface{})
	if wsMap["hostname"] != "ws.example.com" || wsMap["use_ssl"] != true {
		t.Fatalf("unexpected websocket server config: %#v", wsMap)
	}
	if _, err := d.handleSetMqttServer(json.RawMessage(`{"data":{"hostname":"mqtt2.example.com","port":"1883","use_ssl":false}}`)); err != nil {
		t.Fatalf("handleSetMqttServer failed: %v", err)
	}
	mqttHost, _ := uci.Get("wifidogx", "openclaw", "mqtt_server_hostname")
	if mqttHost != "mqtt2.example.com" {
		t.Fatalf("expected mqtt_server_hostname written to openclaw longconn section, got %q", mqttHost)
	}

	hb := d.GetHeartbeatPayload()
	gws, _ := hb["gateway"].([]map[string]interface{})
	if len(gws) != 1 || gws[0]["gw_id"] != "5CC7D742A336" || gws[0]["gw_channel"] != "apfree-ch" || gws[0]["gw_address_v4"] != "192.168.8.1/24" || gws[0]["gw_interface"] != "br-lan" {
		t.Fatalf("unexpected heartbeat gateway payload: %#v", gws)
	}

	statusRes, err := d.handleGetStatus(json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("handleGetStatus failed: %v", err)
	}
	statusMap := statusRes.(map[string]interface{})
	if statusMap["check_interval"] != 45 || statusMap["client_timeout"] != 15 {
		t.Fatalf("expected check_interval=45 client_timeout=15, got %#v", statusMap)
	}
	gwSettings := statusMap["gateway_settings"].([]map[string]interface{})
	if len(gwSettings) != 1 || gwSettings[0]["gateway_id"] != "5CC7D742A336" || gwSettings[0]["channel"] != "apfree-ch" || gwSettings[0]["ipv4"] != "192.168.8.1/24" || gwSettings[0]["interface"] != "br-lan" {
		t.Fatalf("unexpected status gateway_settings: %#v", gwSettings)
	}

	// 4. xfrpc forbids common & non-tcp overwrite + validates IP/port
	if _, err := d.handleAddXfrpcTcpService(json.RawMessage(`{"data":{"name":"common","local_ip":"127.0.0.1","local_port":"22","remote_port":"6022"}}`)); err == nil {
		t.Fatal("expected add_xfrpc_tcp_service to forbid 'common'")
	}
	if _, err := d.handleAddXfrpcTcpService(json.RawMessage(`{"data":{"name":"web01","local_ip":"127.0.0.1","local_port":"80","remote_port":"8080"}}`)); err == nil {
		t.Fatal("expected add_xfrpc_tcp_service to forbid overwriting 'http' section web01")
	}
	if _, err := d.handleAddXfrpcTcpService(json.RawMessage(`{"data":{"name":"ssh2","local_ip":"bad-ip","local_port":"22","remote_port":"6022"}}`)); err == nil {
		t.Fatal("expected invalid local_ip to fail")
	}
	if _, err := d.handleAddXfrpcTcpService(json.RawMessage(`{"data":{"name":"ssh2","local_ip":"127.0.0.1","local_port":"70000","remote_port":"6022"}}`)); err == nil {
		t.Fatal("expected out-of-range port to fail")
	}
	if _, err := d.handleSetXfrpcCommon(json.RawMessage(`{"data":{"server_addr":"frp.example.com","server_port":"0","token":"tok"}}`)); err == nil {
		t.Fatal("expected server_port=0 to fail")
	}

	// 5. reverse-iterate anonymous UCI section deletions leaves 0 leftover sections
	if _, err := d.handleDelXfrpcTcpService(json.RawMessage(`{"data":{}}`)); err != nil {
		t.Fatalf("handleDelXfrpcTcpService all failed: %v", err)
	}
	remTCP, _ := uci.GetSections("xfrpc", "tcp")
	if len(remTCP) != 0 {
		t.Fatalf("expected 0 remaining xfrpc tcp sections after delete all, got %#v", remTCP)
	}

	// parseUCIShowSection multi-value list & dotted section names in network/wifi
	wgInfo, err := d.handleGetWireguardVpnOpenWrt()
	if err != nil {
		t.Fatalf("handleGetWireguardVpnOpenWrt failed: %v", err)
	}
	wgIface := wgInfo.(map[string]interface{})["interface"].(map[string]interface{})
	addrs, ok := wgIface["addresses"].([]string)
	if !ok || !reflect.DeepEqual(addrs, []string{"10.0.0.2/24", "fd00::2/64"}) {
		t.Fatalf("expected multi-value list parsed as []string, got %#v", wgIface["addresses"])
	}

	wifiInfo, err := d.handleGetWifiInfo(json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("handleGetWifiInfo failed: %v", err)
	}
	availNets, _ := wifiInfo.(map[string]interface{})["available_networks"].([]string)
	if !reflect.DeepEqual(availNets, []string{"lan_static"}) {
		t.Fatalf("expected lan_static in available_networks, got %#v", availNets)
	}

	if err := d.removeExistingSTAInterfaces(); err != nil {
		t.Fatalf("removeExistingSTAInterfaces failed: %v", err)
	}
	_ = uci.Commit("wireless")
	remWifi, _ := uci.GetSections("wireless", "wifi-iface")
	if len(remWifi) != 0 {
		t.Fatalf("expected 0 remaining wifi-iface STA sections, got %#v", remWifi)
	}

	oldHotplug := openWrtHotplugIfaceDir
	openWrtHotplugIfaceDir = t.TempDir()
	t.Cleanup(func() { openWrtHotplugIfaceDir = oldHotplug })

	if _, err := d.handleResetWireguardVpn(json.RawMessage(`{"data":{"interface":"wg0","flush_routes":false}}`)); err != nil {
		t.Fatalf("handleResetWireguardVpn failed: %v", err)
	}
	remPeers, _ := uci.GetSections("network", "wireguard_wg0")
	if len(remPeers) != 0 {
		t.Fatalf("expected 0 remaining wireguard_wg0 peer sections, got %#v", remPeers)
	}
}

func TestWdctlxUnixSocketAuthClientInfoAndLocalPortal(t *testing.T) {
	wdClient, cmds := startMockWdctlxServer(t, func(cmd string) string {
		switch {
		case cmd == "status client":
			return `{"clients":[{"mac":"aa:bb:cc:dd:ee:01","ip":"192.168.8.50","status":1},{"mac":"aa:bb:cc:dd:ee:02","ip":"192.168.8.51","status":1}],"online_client_count":2}`
		case strings.HasPrefix(cmd, "add_auth_client "),
			strings.HasPrefix(cmd, "user_auth "),
			strings.HasPrefix(cmd, "reset "),
			strings.HasPrefix(cmd, "set_local_portal "):
			return "Yes"
		default:
			return "UNSUPPORTED"
		}
	})

	uci := newTestUCI(t, map[string]string{
		"clawwrt": `config server 'main'
	option server_addr '127.0.0.1'
	option server_port '8443'
	option use_ssl '1'
`,
	})
	d := NewDispatcher(uci, &syncRecordingRunner{}, wdClient)

	// handleGetClientInfo queries "status client" and filters by MAC
	if _, err := d.handleGetClientInfo(json.RawMessage(`{"data":{"mac":"invalid"}}`)); err == nil {
		t.Fatal("expected invalid MAC to fail in handleGetClientInfo")
	}
	cRes, err := d.handleGetClientInfo(json.RawMessage(`{"data":{"mac":"AA-BB-CC-DD-EE-02"}}`))
	if err != nil {
		t.Fatalf("handleGetClientInfo failed: %v", err)
	}
	cMap := cRes.(map[string]interface{})
	if cMap["ip"] != "192.168.8.51" {
		t.Fatalf("unexpected matched client: %#v", cMap)
	}
	if _, err := d.handleGetClientInfo(json.RawMessage(`{"data":{"mac":"aa:bb:cc:dd:ee:99"}}`)); err == nil {
		t.Fatal("expected missing client to return error")
	}

	// IP/MAC validation in auth_client, tmp_pass_client, kickoff
	if _, err := d.handleAuthClient(json.RawMessage(`{"data":{"client_ip":"bad","client_mac":"aa:bb:cc:dd:ee:01"}}`)); err == nil {
		t.Fatal("expected invalid IP in auth_client to fail")
	}
	if _, err := d.handleAuthClient(json.RawMessage(`{"data":{"client_ip":"192.168.8.50","client_mac":"bad"}}`)); err == nil {
		t.Fatal("expected invalid MAC in auth_client to fail")
	}
	if _, err := d.handleAuthClient(json.RawMessage(`{"data":{"client_ip":"192.168.8.50","client_mac":"AA-BB-CC-DD-EE-01"}}`)); err != nil {
		t.Fatalf("valid auth_client failed: %v", err)
	}

	if _, err := d.handleTmpPassClient(json.RawMessage(`{"data":{"client_mac":"bad"}}`)); err == nil {
		t.Fatal("expected invalid MAC in tmp_pass_client to fail")
	}
	if _, err := d.handleTmpPassClient(json.RawMessage(`{"data":{"client_mac":"AA:BB:CC:DD:EE:01","timeout":120}}`)); err != nil {
		t.Fatalf("valid tmp_pass_client failed: %v", err)
	}

	if _, err := d.handleKickoffClient(json.RawMessage(`{"data":{"target":"not_ip_or_mac"}}`)); err == nil {
		t.Fatal("expected invalid target in kickoff to fail")
	}
	if _, err := d.handleKickoffClient(json.RawMessage(`{"data":{"target":"192.168.8.50"}}`)); err != nil {
		t.Fatalf("valid kickoff failed: %v", err)
	}

	// handleSetLocalPortal rejects invalid JSON and unsafe paths, strips leading '/'
	beforeCount := len(*cmds)
	if _, err := d.handleSetLocalPortal(json.RawMessage(`{"data":{"portal":123}}`)); err == nil {
		t.Fatal("expected type mismatch JSON to return error without resetting portal")
	}
	if _, err := d.handleSetLocalPortal(json.RawMessage(`{bad json`)); err == nil {
		t.Fatal("expected malformed JSON to return error")
	}
	if len(*cmds) != beforeCount {
		t.Fatalf("expected zero wdctlx commands sent on invalid JSON, got %#v", (*cmds)[beforeCount:])
	}

	for _, badPath := range []string{"../secret", "https://evil.com/p", "page html", "page\nhtml", "/"} {
		req, _ := json.Marshal(map[string]interface{}{"data": map[string]string{"portal": badPath}})
		if _, err := d.handleSetLocalPortal(req); err == nil {
			t.Fatalf("expected portal path %q to be rejected", badPath)
		}
	}

	portalRes, err := d.handleSetLocalPortal(json.RawMessage(`{"data":{"portal":"/custom.html"}}`))
	if err != nil {
		t.Fatalf("valid set_local_portal failed: %v", err)
	}
	portalMap := portalRes.(map[string]string)
	if portalMap["portal"] != "https://127.0.0.1:8443/custom.html" {
		t.Fatalf("unexpected portal URL: %q", portalMap["portal"])
	}
}

func TestWebServiceDiagnoseHostValidationRedirectAndLoopbackTLS(t *testing.T) {
	var externalHit bool
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer extSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, extSrv.URL+"/ssrf", http.StatusFound)
	}))
	defer redirectSrv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(redirectSrv.URL, "http://"))
	d := NewDispatcher(sysutil.NewUCI(), &syncRecordingRunner{}, sysutil.NewWdctlxClient())

	// Reject malformed hosts (URL override / SSRF characters)
	for _, badHost := range []string{
		"127.0.0.1:80@evil.com",
		"127.0.0.1/admin",
		"127.0.0.1?q=1",
		"127.0.0.1#frag",
		"evil host",
		"bad_host.com",
	} {
		req, _ := json.Marshal(map[string]interface{}{"data": map[string]interface{}{"host": badHost, "port": 80, "probe_count": 1}})
		if _, err := d.handleHTTPServiceDiagnose(req); err == nil {
			t.Fatalf("expected invalid host %q to be rejected", badHost)
		}
	}

	// Valid IPv6 bracketed/unbracketed formatting check
	if h, err := validateWebDiagnoseHost("::1"); err != nil || h != "::1" {
		t.Fatalf("expected ::1 to validate, got %q err=%v", h, err)
	}
	if h, err := validateWebDiagnoseHost("[::1]"); err != nil || h != "::1" {
		t.Fatalf("expected [::1] to validate, got %q err=%v", h, err)
	}

	// Verify CheckRedirect stops at 302 and does not hit redirect target
	req, _ := json.Marshal(map[string]interface{}{
		"data": map[string]interface{}{
			"host":        "127.0.0.1",
			"port":        atoiDefault(portStr, 0),
			"path":        "/login",
			"probe_count": 1,
		},
	})
	res, err := d.handleHTTPServiceDiagnose(req)
	if err != nil {
		t.Fatalf("handleHTTPServiceDiagnose failed: %v", err)
	}
	if externalHit {
		t.Fatal("http client followed redirect to external server!")
	}
	results := res.(map[string]interface{})["results"].([]probeResult)
	if len(results) != 1 || results[0].StatusCode != http.StatusFound {
		t.Fatalf("expected 302 StatusFound without redirect follow, got %#v", results)
	}

	// Loopback HTTPS self-signed probe succeeds
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	_, tlsPortStr, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	tlsReq, _ := json.Marshal(map[string]interface{}{
		"data": map[string]interface{}{
			"host":        "127.0.0.1",
			"port":        atoiDefault(tlsPortStr, 0),
			"probe_count": 1,
		},
	})
	tlsRes, err := d.handleHTTPSServiceDiagnose(tlsReq)
	if err != nil {
		t.Fatalf("handleHTTPSServiceDiagnose failed: %v", err)
	}
	tlsResults := tlsRes.(map[string]interface{})["results"].([]probeResult)
	if len(tlsResults) != 1 || !tlsResults[0].OK || tlsResults[0].StatusCode != http.StatusOK {
		t.Fatalf("expected loopback TLS probe to succeed, got %#v", tlsResults)
	}
}

func TestLanStrictUnicastIPv4AndDNSSkippedDefaultCount(t *testing.T) {
	uci := newTestUCI(t, map[string]string{
		"network": `config interface 'lan'
	option proto 'static'
	option ipaddr '192.168.1.1'
	option netmask '255.255.255.0'
`,
	})
	d := NewDispatcher(uci, &syncRecordingRunner{}, sysutil.NewWdctlxClient())

	// reject non-unicast IPv4 and IPv6
	invalidLANIPs := []struct {
		ip        string
		prefixLen int
	}{
		{"::1", 24},
		{"::ffff:192.168.1.1", 24},
		{"0.0.0.0", 24},
		{"127.0.0.1", 24},
		{"224.0.0.1", 24},
		{"169.254.1.1", 24},
		{"255.255.255.255", 24},
		{"192.168.1.0", 24},
		{"192.168.1.255", 24},
		{"192.168.8.64", 26},  // subnet network addr
		{"192.168.8.127", 26}, // subnet broadcast addr
	}
	for _, tc := range invalidLANIPs {
		req, _ := json.Marshal(map[string]interface{}{
			"data": map[string]interface{}{
				"ipaddr":     tc.ip,
				"prefix_len": tc.prefixLen,
			},
		})
		if _, err := d.handleSetBrLan(req); err == nil {
			t.Fatalf("expected invalid LAN IP %s/%d to be rejected", tc.ip, tc.prefixLen)
		}
	}

	if _, err := d.handleSetBrLan(json.RawMessage(`{"data":{"ipaddr":"192.168.8.1","netmask":"255.255.255.0"}}`)); err != nil {
		t.Fatalf("expected valid LAN IP 192.168.8.1/24 to succeed: %v", err)
	}
	gotIP, _ := uci.Get("network", "lan", "ipaddr")
	if gotIP != "192.168.8.1" {
		t.Fatalf("expected network.lan.ipaddr=192.168.8.1, got %q", gotIP)
	}

	// DNS probeCount defaults to >= len(domains), and Count==0 is "skipped"
	if got := normalizeDNSProbeCount(0, len(defaultCaptiveDomains)); got < len(defaultCaptiveDomains) {
		t.Fatalf("expected default probeCount >= %d, got %d", len(defaultCaptiveDomains), got)
	}
	skippedDiag := buildDNSDiagnosis(latencySummary{Count: 0, Success: 0, Failure: 0}, nil)
	if skippedDiag["level"] != "skipped" {
		t.Fatalf("expected skipped diagnosis for unprobed domain, got %#v", skippedDiag)
	}

	// End-to-end check on handleDNSDiagnose with probe_count=1 and 3 domains
	dnsRes, err := d.handleDNSDiagnose(json.RawMessage(`{
		"data": {
			"dns_server": "127.0.0.1",
			"domains": ["a.invalid", "b.invalid", "c.invalid"],
			"probe_count": 1,
			"timeout_sec": 1
		}
	}`))
	if err != nil {
		t.Fatalf("handleDNSDiagnose failed: %v", err)
	}
	perDomain := dnsRes.(map[string]interface{})["per_domain"].(map[string]interface{})
	bDiag := perDomain["b.invalid"].(map[string]interface{})["diagnosis"].(map[string]interface{})
	cDiag := perDomain["c.invalid"].(map[string]interface{})["diagnosis"].(map[string]interface{})
	if bDiag["level"] != "skipped" || cDiag["level"] != "skipped" {
		t.Fatalf("expected unprobed domains to be skipped, got b=%#v c=%#v", bDiag, cDiag)
	}
}

func TestParseUCIShowSectionDottedAndMultiValue(t *testing.T) {
	raw := `
network.eth0.1=interface
network.eth0.1.proto='static'
network.wg0.addresses='10.0.0.2/24' 'fd00::2/64'
wireless.radio0.ssid='Claw WiFi'\''2'
`
	parsed := parseUCIShowSection(raw)
	if parsed["proto"] != "static" {
		t.Fatalf("expected dotted section option proto='static', got %#v", parsed["proto"])
	}
	if addrs, ok := parsed["addresses"].([]string); !ok || !reflect.DeepEqual(addrs, []string{"10.0.0.2/24", "fd00::2/64"}) {
		t.Fatalf("expected multi-value list parsed cleanly, got %#v", parsed["addresses"])
	}
	if parsed["ssid"] != "Claw WiFi'2" {
		t.Fatalf("expected escaped single quote unescaped, got %#v", parsed["ssid"])
	}
}
