package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liudf0716/clawwrt/internal/config"
)

type mockDispatcher struct {
	mu           sync.Mutex
	onWifiChange func()
	dispatchFn   func(op, reqID string, raw json.RawMessage) ([]byte, error)
}

func (m *mockDispatcher) SetOnWifiChanged(fn func()) {
	m.mu.Lock()
	m.onWifiChange = fn
	m.mu.Unlock()
}

func (m *mockDispatcher) Dispatch(op, reqID string, raw json.RawMessage) ([]byte, error) {
	if m.dispatchFn != nil {
		return m.dispatchFn(op, reqID, raw)
	}
	return json.Marshal(NewSuccessResponse(reqID, op+"_response", map[string]string{"op": op}))
}

func (m *mockDispatcher) GetHeartbeatPayload() map[string]interface{} {
	return map[string]interface{}{"mode": 1}
}

func newTestWSConfig(serverURL string, hbSec int) *config.Config {
	u, _ := url.Parse(serverURL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	cfg := config.New()
	cfg.ServerAddr = host
	cfg.ServerPort = port
	cfg.WSPath = "/ws/clawwrt"
	cfg.UseSSL = false
	cfg.Token = "test-token"
	cfg.DeviceID = "dev-test-1"
	cfg.HeartbeatInterval = hbSec
	return cfg
}

func TestWSClientReconnectNoHeartbeatLeakAndConcurrentOps(t *testing.T) {
	oldGlob := hostapdSocketGlobPattern
	oldGlobal := hostapdGlobalSocketPath
	oldLoader := hostapdWirelessLoader
	hostapdSocketGlobPattern = filepath.Join(t.TempDir(), "none-*")
	hostapdGlobalSocketPath = filepath.Join(t.TempDir(), "none-global")
	hostapdWirelessLoader = func(context.Context) (map[string]hostapdWirelessInfo, error) {
		return map[string]hostapdWirelessInfo{}, nil
	}
	t.Cleanup(func() {
		hostapdSocketGlobPattern = oldGlob
		hostapdGlobalSocketPath = oldGlobal
		hostapdWirelessLoader = oldLoader
	})

	var connCount atomic.Int32
	var hbCount atomic.Int32
	var opReplies atomic.Int32
	readyToCancel := make(chan struct{})
	var closeOnce sync.Once

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		num := connCount.Add(1)
		// Read connect frame
		if _, _, err := ws.ReadMessage(); err != nil {
			return
		}

		if num <= 2 {
			// Force immediate disconnect after connect to exercise rapid reconnects
			return
		}

		// On 3rd connection: send multiple concurrent ops and read heartbeats + responses
		var writeMu sync.Mutex
		sendOp := func(id int) {
			writeMu.Lock()
			defer writeMu.Unlock()
			_ = ws.WriteJSON(map[string]interface{}{
				"op":     "ping_test",
				"req_id": fmt.Sprintf("req-%d", id),
			})
		}
		for i := 0; i < 10; i++ {
			sendOp(i)
		}

		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg map[string]interface{}
			if json.Unmarshal(data, &msg) == nil {
				if msg["op"] == "heartbeat" {
					if hbCount.Add(1) >= 2 {
						closeOnce.Do(func() { close(readyToCancel) })
					}
				} else if msg["response"] == "200" {
					opReplies.Add(1)
				}
			}
		}
	}))
	defer srv.Close()

	cfg := newTestWSConfig(srv.URL, 1)
	var activeOps atomic.Int32
	var maxOps atomic.Int32
	disp := &mockDispatcher{
		dispatchFn: func(op, reqID string, raw json.RawMessage) ([]byte, error) {
			cur := activeOps.Add(1)
			for {
				prev := maxOps.Load()
				if cur <= prev || maxOps.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			activeOps.Add(-1)
			return json.Marshal(NewSuccessResponse(reqID, op+"_response", "ok"))
		},
	}

	client := NewWSClient(cfg, disp)
	if disp.onWifiChange == nil {
		t.Fatal("expected WSClient to register SetOnWifiChanged hook")
	}

	baseGoroutines := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- client.Run(ctx)
	}()

	select {
	case <-readyToCancel:
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for reconnect + heartbeats (connCount=%d hbCount=%d)", connCount.Load(), hbCount.Load())
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("WSClient.Run did not shut down cleanly")
	}

	if got := opReplies.Load(); got != 10 {
		t.Fatalf("expected 10 op replies, got %d", got)
	}
	if maxOps.Load() > wsMaxConcurrentOp {
		t.Fatalf("concurrent ops exceeded semaphore limit %d: got %d", wsMaxConcurrentOp, maxOps.Load())
	}

	// Give runtime a moment for detached goroutines to settle and verify no goroutine leak.
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+3 {
		t.Fatalf("goroutine leak detected: base=%d after=%d", baseGoroutines, after)
	}
}

func TestWSClientReadLimitAndInitialSendFailureCleanup(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		// Read connect message
		_, _, _ = ws.ReadMessage()
		// Send oversized frame > 1 MiB to trigger SetReadLimit failure
		oversized := make([]byte, (1<<20)+1024)
		for i := range oversized {
			oversized[i] = 'a'
		}
		_ = ws.WriteMessage(websocket.TextMessage, oversized)
		// Keep reading until client closes
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg := newTestWSConfig(srv.URL, 60)
	client := NewWSClient(cfg, &mockDispatcher{})

	conn, err := client.connect(context.Background())
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer client.closeConn(conn)

	readErr := client.readLoop(context.Background(), conn)
	if readErr == nil {
		t.Fatal("expected readLoop error on >1MiB frame, got nil")
	}
	if !strings.Contains(strings.ToLower(readErr.Error()), "read limit") && !strings.Contains(strings.ToLower(readErr.Error()), "close") {
		t.Logf("readLoop returned error: %v", readErr)
	}

	// Verify initial SendJSON failure closes conn and leaves c.conn == nil
	badCfg := newTestWSConfig(srv.URL, 60)
	badClient := NewWSClient(badCfg, &mockDispatcher{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled context -> DialContext or WriteJSON fails without leaking
	_, connErr := badClient.connect(ctx)
	if connErr == nil {
		t.Fatal("expected connect error with canceled ctx")
	}
	if badClient.getConn() != nil {
		t.Fatal("expected c.conn to be nil after failed connect")
	}
}

func TestHostapdParseAndDedupStateMachine(t *testing.T) {
	c := &WSClient{
		hostapdConnectStarted:     make(map[string]time.Time),
		hostapdConnectReported:    make(map[string]time.Time),
		hostapdDisconnectStarted:  make(map[string]time.Time),
		hostapdDisconnectReported: make(map[string]time.Time),
		hostapdWirelessByIface: map[string]hostapdWirelessInfo{
			"phy0-open": {SSID: "OpenWiFi", Band: "2g", Radio: "radio0", Encryption: "open"},
			"phy0-owe":  {SSID: "OweWiFi", Band: "5g", Radio: "radio1", Encryption: "owe"},
			"phy1-psk":  {SSID: "SecureWiFi", Band: "5g", Radio: "radio1", Encryption: "psk2"},
		},
	}

	// 1. IFNAME= parsed before stripping <level>; encryption='open' and 'owe' emit on AP-STA-CONNECTED
	ev, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:01")
	if !ok {
		t.Fatal("expected open Wi-Fi AP-STA-CONNECTED to emit client_connected")
	}
	if ev.op != "client_connected" || ev.data["interface"] != "phy0-open" || ev.data["ssid"] != "OpenWiFi" {
		t.Fatalf("unexpected open Wi-Fi event: %#v", ev)
	}

	evOwe, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-owe <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:09")
	if !ok || evOwe.op != "client_connected" || evOwe.data["ssid"] != "OweWiFi" {
		t.Fatalf("expected OWE AP-STA-CONNECTED to emit client_connected, got ok=%v ev=%#v", ok, evOwe)
	}

	// Duplicate 4-way handshake / AP-STA-CONNECTED should be deduped
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:01"); ok {
		t.Fatal("expected duplicate AP-STA-CONNECTED to be deduped")
	}

	// 2. Disconnect dedup inversion fix:
	// First AP-STA-DISCONNECTED emits once, duplicate AP-STA-DISCONNECTED is suppressed,
	// subsequent deauthenticated is also suppressed.
	d1, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>AP-STA-DISCONNECTED aa:bb:cc:dd:ee:01")
	if !ok || d1.op != "client_disconnected" {
		t.Fatalf("expected first AP-STA-DISCONNECTED to emit, got ok=%v ev=%#v", ok, d1)
	}
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>AP-STA-DISCONNECTED aa:bb:cc:dd:ee:01"); ok {
		t.Fatal("expected duplicate AP-STA-DISCONNECTED to be suppressed")
	}
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>STA aa:bb:cc:dd:ee:01 IEEE 802.11: deauthenticated due to local deauth request"); ok {
		t.Fatal("expected trailing deauthenticated after AP-STA-DISCONNECTED to be suppressed")
	}

	// 3. Reconnect clears disconnect reported, so a real second disconnect emits again
	ev2, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:01")
	if !ok || ev2.op != "client_connected" {
		t.Fatalf("expected reconnect to emit client_connected, got ok=%v ev=%#v", ok, ev2)
	}
	d2, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy0-open <3>STA aa:bb:cc:dd:ee:01 IEEE 802.11: deauthenticated due to inactivity")
	if !ok || d2.op != "client_disconnected" {
		t.Fatalf("expected second real disconnect after reconnect to emit, got ok=%v ev=%#v", ok, d2)
	}

	// 4. Encrypted SSID: wrong password (authenticated + associated without AP-STA-CONNECTED/4-way) does NOT emit;
	// 802.11r FT / PMKSA roam (AP-STA-CONNECTED only) emits once; trailing EAPOL-4WAY-HS-COMPLETED is deduped.
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>STA aa:bb:cc:dd:ee:08 IEEE 802.11: authenticated"); ok {
		t.Fatal("authenticated frame must not emit client_connected")
	}
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>STA aa:bb:cc:dd:ee:08 IEEE 802.11: associated"); ok {
		t.Fatal("associated frame must not emit client_connected before authorization")
	}
	ev3, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:02")
	if !ok || ev3.op != "client_connected" || ev3.data["interface"] != "phy1-psk" || ev3.data["ssid"] != "SecureWiFi" {
		t.Fatalf("expected authorized AP-STA-CONNECTED on encrypted SSID (FT/PMKSA/WPA) to emit client_connected, got ok=%v ev=%#v", ok, ev3)
	}
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>EAPOL-4WAY-HS-COMPLETED aa:bb:cc:dd:ee:02"); ok {
		t.Fatal("expected trailing EAPOL-4WAY-HS-COMPLETED for same connection to be deduped")
	}
	ev4, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>EAPOL-4WAY-HS-COMPLETED aa:bb:cc:dd:ee:03")
	if !ok || ev4.op != "client_connected" || ev4.data["ssid"] != "SecureWiFi" {
		t.Fatalf("expected EAPOL-4WAY-HS-COMPLETED first to emit client_connected, got ok=%v ev=%#v", ok, ev4)
	}
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:03"); ok {
		t.Fatal("expected trailing AP-STA-CONNECTED after 4-way handshake to be deduped")
	}

	// Silent client reboot/re-authentication within hostapdConnectTrackTTL without prior AP-STA-DISCONNECTED
	if _, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>STA aa:bb:cc:dd:ee:03 IEEE 802.11: authenticated"); ok {
		t.Fatal("re-authenticated frame must not emit client_connected directly")
	}
	evReconn, ok := c.parseHostapdEvent("/var/run/hostapd/global", "IFNAME=phy1-psk <3>AP-STA-CONNECTED aa:bb:cc:dd:ee:03")
	if !ok || evReconn.op != "client_connected" {
		t.Fatalf("expected silent re-authentication + AP-STA-CONNECTED within TTL to emit client_connected, got ok=%v ev=%#v", ok, evReconn)
	}

	// 5. stripHostapdEventPrefix must not chop messages containing '>' in SSID/log text
	if got := stripHostapdEventPrefix("daemon.info hostapd: phy0: STA aa:bb:cc:dd:ee:ff >test"); got != "daemon.info hostapd: phy0: STA aa:bb:cc:dd:ee:ff >test" {
		t.Fatalf("stripHostapdEventPrefix corrupted non-level message: %q", got)
	}
}

func TestHostapdUnixSocket0600RescanAndMockWSIntegration(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "cw-hapd-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	oldGlob := hostapdSocketGlobPattern
	oldGlobal := hostapdGlobalSocketPath
	oldRescan := hostapdRescanInterval
	oldTTL := hostapdWirelessCacheTTL
	oldLoader := hostapdWirelessLoader
	hostapdSocketGlobPattern = filepath.Join(sockDir, "phy*")
	hostapdGlobalSocketPath = filepath.Join(sockDir, "global")
	hostapdRescanInterval = 80 * time.Millisecond
	hostapdWirelessCacheTTL = 100 * time.Millisecond
	var loaderCalls atomic.Int32
	hostapdWirelessLoader = func(context.Context) (map[string]hostapdWirelessInfo, error) {
		n := loaderCalls.Add(1)
		return map[string]hostapdWirelessInfo{
			"phy1-ap0": {
				SSID:       fmt.Sprintf("ClawTest-%d", n),
				Band:       "5g",
				Radio:      "radio1",
				Encryption: "none",
			},
		}, nil
	}
	t.Cleanup(func() {
		hostapdSocketGlobPattern = oldGlob
		hostapdGlobalSocketPath = oldGlobal
		hostapdRescanInterval = oldRescan
		hostapdWirelessCacheTTL = oldTTL
		hostapdWirelessLoader = oldLoader
	})

	// Mock WS server receives forwarded client_connected event from hostapd Unix socket
	eventReceived := make(chan map[string]interface{}, 4)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg map[string]interface{}
			if json.Unmarshal(data, &msg) == nil && msg["op"] == "client_connected" {
				eventReceived <- msg
			}
		}
	}))
	defer srv.Close()

	cfg := newTestWSConfig(srv.URL, 60)
	client := NewWSClient(cfg, &mockDispatcher{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- client.Run(ctx)
	}()

	// Wait until initial Run() connects, then create a new VAP socket dynamically to verify rescan!
	deadline := time.Now().Add(5 * time.Second)
	for client.getConn() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if client.getConn() == nil {
		t.Fatal("WSClient did not connect to mock server")
	}

	vapSock := filepath.Join(sockDir, "phy1-ap0")
	hapdConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: vapSock, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram failed: %v", err)
	}
	defer hapdConn.Close()

	// Wait for ATTACH on the dynamically discovered phy1-ap0 socket
	buf := make([]byte, 1024)
	_ = hapdConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, peerAddr, err := hapdConn.ReadFromUnix(buf)
	if err != nil {
		t.Fatalf("expected ATTACH on newly discovered VAP socket: %v", err)
	}
	if strings.TrimSpace(string(buf[:n])) != "ATTACH" {
		t.Fatalf("expected ATTACH, got %q", string(buf[:n]))
	}

	// Verify local client socket has 0600 permissions (not 0666)
	info, err := os.Stat(peerAddr.Name)
	if err != nil {
		t.Fatalf("stat local wpa_ctrl socket %s failed: %v", peerAddr.Name, err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected local hostapd socket mode 0600, got %o", perm)
	}

	// Reply OK and send AP-STA-CONNECTED event
	if _, err := hapdConn.WriteToUnix([]byte("OK\n"), peerAddr); err != nil {
		t.Fatalf("write OK failed: %v", err)
	}
	if _, err := hapdConn.WriteToUnix([]byte("<3>AP-STA-CONNECTED 11:22:33:44:55:66\n"), peerAddr); err != nil {
		t.Fatalf("write hostapd event failed: %v", err)
	}

	select {
	case msg := <-eventReceived:
		data, _ := msg["data"].(map[string]interface{})
		if data["mac"] != "11:22:33:44:55:66" || data["interface"] != "phy1-ap0" {
			t.Fatalf("unexpected forwarded event payload: %#v", msg)
		}
		if ssid, _ := data["ssid"].(string); !strings.HasPrefix(ssid, "ClawTest-") {
			t.Fatalf("expected enriched SSID from wireless cache, got %#v", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for forwarded hostapd event over mock WS")
	}

	// Verify TTL causes subsequent cache refresh
	before := loaderCalls.Load()
	time.Sleep(150 * time.Millisecond)
	client.InvalidateHostapdWirelessCache()
	if !client.isHostapdWirelessCacheExpired() {
		t.Fatal("expected cache to report expired after InvalidateHostapdWirelessCache")
	}
	_ = client.getHostapdWirelessInfo
	client.refreshHostapdWirelessInfoCache(ctx)
	if loaderCalls.Load() <= before {
		t.Fatalf("expected wireless info loader to run again, before=%d after=%d", before, loaderCalls.Load())
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("WSClient.Run did not stop cleanly")
	}
}

func TestWSClientCloseOutsideWriteWaitNoDeadlock(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg := newTestWSConfig(srv.URL, 60)
	client := NewWSClient(cfg, &mockDispatcher{})
	conn, err := client.connect(context.Background())
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}

	// Simulate an in-flight blocked write holding writeMu
	releaseWrite := make(chan struct{})
	writeHeld := make(chan struct{})
	go func() {
		client.writeMu.Lock()
		close(writeHeld)
		<-releaseWrite
		client.writeMu.Unlock()
	}()
	<-writeHeld

	closedDone := make(chan struct{})
	start := time.Now()
	go func() {
		client.closeConn(conn)
		close(closedDone)
	}()

	select {
	case <-closedDone:
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("closeConn took too long while writeMu held: %v", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseWrite)
		t.Fatal("closeConn deadlocked waiting on writeMu")
	}
	close(releaseWrite)

	if client.getConn() != nil {
		t.Fatal("expected c.conn to be nil after closeConn")
	}
}
