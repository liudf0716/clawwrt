package sysutil

import (
	"bytes"
	"io"
	"net"
	"os"
	"time"
)

const WdctlxSock = "/tmp/wdctlx.sock"

type WdctlxClient struct {
	sockPath string
}

func NewWdctlxClient() *WdctlxClient {
	return &WdctlxClient{sockPath: WdctlxSock}
}

func NewWdctlxClientWithPath(sockPath string) *WdctlxClient {
	return &WdctlxClient{sockPath: sockPath}
}

func (w *WdctlxClient) SockPath() string {
	if w != nil && w.sockPath != "" {
		return w.sockPath
	}
	return WdctlxSock
}

func (w *WdctlxClient) IsAvailable() bool {
	info, err := os.Stat(w.SockPath())
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}

func (w *WdctlxClient) Send(command string) (string, error) {
	conn, err := net.Dial("unix", w.SockPath())
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte(command)); err != nil {
		return "", err
	}
	if unixConn, ok := conn.(*net.UnixConn); ok {
		if err := unixConn.CloseWrite(); err != nil {
			return "", err
		}
	}

	return readWdctlxResponse(conn)
}

func readWdctlxResponse(conn net.Conn) (string, error) {
	const firstByteTimeout = 5 * time.Second
	const idleTimeout = 200 * time.Millisecond

	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	deadline := time.Now().Add(firstByteTimeout)

	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return "", err
		}

		n, err := conn.Read(tmp)
		if n > 0 {
			if _, writeErr := buf.Write(tmp[:n]); writeErr != nil {
				return "", writeErr
			}
			deadline = time.Now().Add(idleTimeout)
		}
		if err == nil {
			continue
		}
		if err == io.EOF {
			return buf.String(), nil
		}
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() && buf.Len() > 0 {
			return buf.String(), nil
		}
		return "", err
	}
}
