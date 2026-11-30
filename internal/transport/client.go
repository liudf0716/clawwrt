package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liudf0716/clawwrt/internal/config"
	"github.com/liudf0716/clawwrt/internal/sysutil"
)

const (
	wsReadLimitBytes  = 1 << 20 // 1 MiB
	wsWriteTimeout    = 10 * time.Second
	wsMinReadTimeout  = 90 * time.Second
	wsMaxConcurrentOp = 32
)

type Dispatcher interface {
	Dispatch(op, reqID string, raw json.RawMessage) ([]byte, error)
	GetHeartbeatPayload() map[string]interface{}
}

type wifiChangeNotifier interface {
	SetOnWifiChanged(fn func())
}

type fatalAuthError struct {
	err error
}

func (e *fatalAuthError) Error() string {
	return fmt.Sprintf("auth failed (1008): %v", e.err)
}

func (e *fatalAuthError) Unwrap() error {
	return e.err
}

type WSClient struct {
	cfg                       *config.Config
	conn                      *websocket.Conn
	connMu                    sync.Mutex // guards c.conn pointer ONLY (never held across network I/O)
	writeMu                   sync.Mutex // serializes WebSocket writes without blocking close()
	opSem                     chan struct{}
	hostapdMu                 sync.Mutex
	hostapdWirelessMu         sync.RWMutex
	hostapdRefreshMu          sync.Mutex
	dispatcher                Dispatcher
	startTime                 time.Time
	stopCh                    chan struct{}
	hostapdConnectStarted     map[string]time.Time
	hostapdConnectReported    map[string]time.Time
	hostapdDisconnectStarted  map[string]time.Time
	hostapdDisconnectReported map[string]time.Time
	hostapdWirelessByIface    map[string]hostapdWirelessInfo
	hostapdWirelessCacheAt    time.Time
	hostapdWirelessDirty      bool
}

func NewWSClient(cfg *config.Config, d Dispatcher) *WSClient {
	c := &WSClient{
		cfg:                       cfg,
		dispatcher:                d,
		startTime:                 time.Now(),
		stopCh:                    make(chan struct{}),
		opSem:                     make(chan struct{}, wsMaxConcurrentOp),
		hostapdConnectStarted:     make(map[string]time.Time),
		hostapdConnectReported:    make(map[string]time.Time),
		hostapdDisconnectStarted:  make(map[string]time.Time),
		hostapdDisconnectReported: make(map[string]time.Time),
		hostapdWirelessByIface:    make(map[string]hostapdWirelessInfo),
	}
	if notifier, ok := d.(wifiChangeNotifier); ok && notifier != nil {
		notifier.SetOnWifiChanged(c.InvalidateHostapdWirelessCache)
	}
	return c
}

func (c *WSClient) getOpSem() chan struct{} {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.opSem == nil {
		c.opSem = make(chan struct{}, wsMaxConcurrentOp)
	}
	return c.opSem
}

func (c *WSClient) readTimeout() time.Duration {
	hb := 60
	if c.cfg != nil && c.cfg.HeartbeatInterval > 0 {
		hb = c.cfg.HeartbeatInterval
	}
	d := time.Duration(hb) * 3 * time.Second
	if d < wsMinReadTimeout {
		d = wsMinReadTimeout
	}
	return d
}

func (c *WSClient) getConn() *websocket.Conn {
	c.connMu.Lock()
	conn := c.conn
	c.connMu.Unlock()
	return conn
}

func (c *WSClient) setConn(conn *websocket.Conn) {
	c.connMu.Lock()
	c.conn = conn
	c.connMu.Unlock()
}

func (c *WSClient) closeConn(target *websocket.Conn) {
	c.connMu.Lock()
	conn := c.conn
	if target == nil || conn == target {
		c.conn = nil
	} else {
		conn = target
	}
	c.connMu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
}

func (c *WSClient) Run(ctx context.Context) error {
	backoff := 2 * time.Second
	var watcherWG sync.WaitGroup
	watcherWG.Add(1)
	go func() {
		defer watcherWG.Done()
		c.runHostapdEventWatchers(ctx)
	}()
	defer watcherWG.Wait()

	for {
		conn, err := c.connect(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("Connect error: %v, retrying in %v...", err, backoff)
			select {
			case <-time.After(backoff):
				backoff *= 2
				if backoff > 60*time.Second {
					backoff = 60 * time.Second
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		// Reset backoff on success
		backoff = 2 * time.Second

		// Per-connection lifecycle context ensures old heartbeat/read loops always terminate on reconnect
		connCtx, connCancel := context.WithCancel(ctx)
		errCh := make(chan error, 2)
		go func() { errCh <- c.readLoop(connCtx, conn) }()
		go func() { errCh <- c.heartbeatLoop(connCtx, conn) }()

		select {
		case loopErr := <-errCh:
			connCancel()
			c.closeConn(conn)
			secondErr := <-errCh

			var authErr *fatalAuthError
			if errors.As(loopErr, &authErr) || errors.As(secondErr, &authErr) {
				return loopErr
			}
			log.Printf("Connection lost: %v", loopErr)
		case <-ctx.Done():
			connCancel()
			c.closeConn(conn)
			<-errCh
			<-errCh
			return ctx.Err()
		}
	}
}

func (c *WSClient) connect(ctx context.Context) (*websocket.Conn, error) {
	scheme := "ws"
	if c.cfg.UseSSL {
		scheme = "wss"
	}

	u := url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(c.cfg.ServerAddr, strconv.Itoa(c.cfg.ServerPort)),
		Path:   c.cfg.WSPath,
	}

	log.Printf(
		"Connecting to %s (protocol=%s tls_skip_verify=%t tls_server_name=%q tls_ca_file_set=%t)...",
		u.String(),
		c.cfg.Protocol,
		c.cfg.TLSSkipVerify,
		c.cfg.TLSServerName,
		strings.TrimSpace(c.cfg.TLSCAFile) != "",
	)

	dialer, err := newWebSocketDialer(c.cfg)
	if err != nil {
		return nil, err
	}

	conn, resp, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("dial websocket %s failed: %w%s", u.String(), err, formatHandshakeResponse(resp))
	}

	readTimeout := c.readTimeout()
	conn.SetReadLimit(wsReadLimitBytes)
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(readTimeout))
	})
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		err := conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteTimeout))
		if err == websocket.ErrCloseSent {
			return nil
		}
		if ne, ok := err.(net.Error); ok && ne.Temporary() {
			return nil
		}
		return err
	})

	c.setConn(conn)

	// Send connect message
	msg := c.dispatcher.GetHeartbeatPayload()
	msg["op"] = "connect"
	msg["device_id"] = c.cfg.DeviceID
	msg["token"] = c.cfg.Token
	msg["req_id"] = fmt.Sprintf("%016x", time.Now().UnixNano())

	if err := c.writeJSON(conn, msg); err != nil {
		c.closeConn(conn)
		return nil, err
	}

	return conn, nil
}

func formatHandshakeResponse(resp *http.Response) string {
	if resp == nil {
		return ""
	}
	defer resp.Body.Close()

	bodySnippet := ""
	if resp.Body != nil {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		if err == nil {
			bodySnippet = strings.TrimSpace(string(body))
			if bodySnippet != "" {
				bodySnippet = strings.ReplaceAll(bodySnippet, "\n", " ")
			}
		}
	}

	if bodySnippet != "" {
		return fmt.Sprintf(" (http_status=%d body=%q)", resp.StatusCode, bodySnippet)
	}
	return fmt.Sprintf(" (http_status=%d)", resp.StatusCode)
}

func (c *WSClient) writeJSON(conn *websocket.Conn, v interface{}) error {
	if conn == nil {
		return fmt.Errorf("connection closed")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.getConn() != conn {
		return fmt.Errorf("connection closed")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return conn.WriteJSON(v)
}

func (c *WSClient) writeText(conn *websocket.Conn, data []byte) error {
	if conn == nil {
		return fmt.Errorf("connection closed")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.getConn() != conn {
		return fmt.Errorf("connection closed")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return conn.WriteMessage(websocket.TextMessage, data)
}

func (c *WSClient) SendJSON(v interface{}) error {
	return c.writeJSON(c.getConn(), v)
}

// SendEvent sends an unsolicited push event to the openclaw-wrt server.
// The server will emit it as a DeviceEvent so registered channel handlers
// (e.g. Feishu, WeChat) can be notified.
func (c *WSClient) SendEvent(op string, data interface{}) error {
	msg := map[string]interface{}{
		"op":        op,
		"device_id": c.cfg.DeviceID,
		"req_id":    fmt.Sprintf("ev_%016x", time.Now().UnixNano()),
		"data":      data,
	}
	return c.SendJSON(msg)
}

func (c *WSClient) readLoop(ctx context.Context, conn *websocket.Conn) error {
	if conn == nil {
		return fmt.Errorf("connection closed")
	}
	sem := c.getOpSem()
	readTimeout := c.readTimeout()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		_, message, err := conn.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, 1008) {
				log.Printf("FATAL: Auth failed (1008). Check token.")
				return &fatalAuthError{err: err}
			}
			return err
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(message, &raw); err != nil {
			log.Printf("Unmarshal error: %v", err)
			continue
		}

		// Check for op
		if opRaw, ok := raw["op"]; ok {
			var op string
			var reqID string
			_ = json.Unmarshal(opRaw, &op)
			if rid, ok := raw["req_id"]; ok {
				_ = json.Unmarshal(rid, &reqID)
			}

			msgCopy := append(json.RawMessage(nil), message...)
			select {
			case sem <- struct{}{}:
				go func(opName, id string, payload json.RawMessage) {
					defer func() { <-sem }()
					c.handleOp(ctx, conn, opName, id, payload)
				}(op, reqID, msgCopy)
			case <-ctx.Done():
				return ctx.Err()
			}
		} else if _, ok := raw["response"]; ok {
			// Ignore server responses to connect/heartbeat
			log.Printf("Received server response (bytes=%d)", len(message))
		}
	}
}

func (c *WSClient) handleOp(ctx context.Context, conn *websocket.Conn, op, reqID string, raw json.RawMessage) {
	if ctx.Err() != nil {
		return
	}
	resp, err := c.dispatcher.Dispatch(op, reqID, raw)
	if err != nil {
		log.Printf("Dispatch error: %v", err)
		fallback, marshalErr := json.Marshal(NewErrorResponse(reqID, 500, err.Error()))
		if marshalErr != nil {
			return
		}
		resp = fallback
	}
	if resp != nil {
		if err := c.writeText(conn, resp); err != nil {
			log.Printf("Write response failed for op=%s reqID=%s: %v", op, reqID, err)
		}
	}
}

func (c *WSClient) heartbeatLoop(ctx context.Context, conn *websocket.Conn) error {
	hb := 60
	if c.cfg != nil {
		hb = c.cfg.HeartbeatInterval
	}
	if hb <= 0 {
		return fmt.Errorf("invalid heartbeat interval: %d", hb)
	}

	ticker := time.NewTicker(time.Duration(hb) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Add sys_info and other reports
			msg := c.dispatcher.GetHeartbeatPayload()
			msg["op"] = "heartbeat"
			msg["device_id"] = c.cfg.DeviceID
			msg["req_id"] = fmt.Sprintf("%016x", time.Now().UnixNano())
			msg["sys_info"] = sysutil.CollectSysInfo(c.startTime)

			if err := c.writeJSON(conn, msg); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (c *WSClient) close() {
	c.closeConn(nil)
}
