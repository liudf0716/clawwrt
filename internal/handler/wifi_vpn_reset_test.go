package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func TestDispatcherRegistersResetWireguardRoute(t *testing.T) {
	d := NewDispatcher(sysutil.NewUCI(), &recordingRunner{}, sysutil.NewWdctlxClient())

	if d.routes["reset_wireguard_vpn"] == nil {
		t.Fatalf("reset_wireguard_vpn route was not registered")
	}
}

func TestEndpointHostToCIDRsIPv4AndHostPort(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		got := endpointHostToCIDRs("43.143.232.185")
		want := []string{"43.143.232.185/32"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected cidrs: got %#v want %#v", got, want)
		}
	})

	t.Run("host_with_port", func(t *testing.T) {
		oldLookup := lookupDomainIPs
		lookupDomainIPs = func(domain string) ([]net.IP, error) {
			if domain != "vpn.example.com" {
				t.Fatalf("unexpected domain %q", domain)
			}
			return []net.IP{net.ParseIP("1.2.3.4")}, nil
		}
		t.Cleanup(func() { lookupDomainIPs = oldLookup })

		got := endpointHostToCIDRs("vpn.example.com:51820")
		want := []string{"1.2.3.4/32"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected cidrs: got %#v want %#v", got, want)
		}
	})

	t.Run("lookup_fail", func(t *testing.T) {
		oldLookup := lookupDomainIPs
		lookupDomainIPs = func(domain string) ([]net.IP, error) {
			return nil, errors.New("lookup failed")
		}
		t.Cleanup(func() { lookupDomainIPs = oldLookup })

		got := endpointHostToCIDRs("unresolvable.example")
		if len(got) != 0 {
			t.Fatalf("expected no cidrs, got %#v", got)
		}
	})
}

func TestResetWireguardVpnGenericRunsExpectedCommands(t *testing.T) {
	oldWGDir := wireguardConfigDir
	wireguardConfigDir = t.TempDir()
	t.Cleanup(func() { wireguardConfigDir = oldWGDir })

	confPath := filepath.Join(wireguardConfigDir, "wg0.conf")
	if err := os.WriteFile(confPath, []byte("[Interface]\n"), 0600); err != nil {
		t.Fatalf("failed to seed wg0.conf: %v", err)
	}

	runner := &recordingRunner{}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())
	d.distro = &sysutil.DistroInfo{ID: sysutil.DistroUbuntu}

	response, err := d.handleResetWireguardVpn(json.RawMessage(`{"data":{"interface":"wg0","flush_routes":true}}`))
	if err != nil {
		t.Fatalf("handleResetWireguardVpn returned error: %v", err)
	}

	expectedArgs := [][]string{
		{"wg-quick", "down", "wg0"},
		{"ip", "route", "flush", "dev", "wg0", "proto", "static"},
	}
	if !reflect.DeepEqual(runner.argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", runner.argsLog, expectedArgs)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("expected no sh -c Run calls, got %#v", runner.commands)
	}
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, err=%v", confPath, err)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["interface"]; got != "wg0" {
		t.Fatalf("unexpected interface %v", got)
	}
	if got := result["flush_routes"]; got != true {
		t.Fatalf("unexpected flush_routes %v", got)
	}
}

func TestResetWireguardVpnOpenWrtDeletesHotplugScript(t *testing.T) {
	oldDir := openWrtHotplugIfaceDir
	openWrtHotplugIfaceDir = t.TempDir()
	t.Cleanup(func() { openWrtHotplugIfaceDir = oldDir })

	scriptPath, err := openWrtVpnRoutesHotplugScriptPath("wg0")
	if err != nil {
		t.Fatalf("openWrtVpnRoutesHotplugScriptPath failed: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("failed to seed script: %v", err)
	}

	runner := &recordingRunner{}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleResetWireguardVpn(json.RawMessage(`{"data":{"interface":"wg0","flush_routes":false}}`))
	if err != nil {
		t.Fatalf("handleResetWireguardVpn returned error: %v", err)
	}

	expectedArgs := [][]string{
		{"ifdown", "wg0"},
	}
	if !reflect.DeepEqual(runner.argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", runner.argsLog, expectedArgs)
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatalf("expected hotplug script %s to be deleted, err=%v", scriptPath, err)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["interface"]; got != "wg0" {
		t.Fatalf("unexpected interface %v", got)
	}
	if got := result["flush_routes"]; got != false {
		t.Fatalf("unexpected flush_routes %v", got)
	}
	if got := result["distro"]; got != "openwrt" {
		t.Fatalf("unexpected distro %v", got)
	}
}

type blockingRunner struct {
	mu       sync.Mutex
	commands []string
	argsLog  [][]string
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func newBlockingRunner() *blockingRunner {
	return &blockingRunner{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (r *blockingRunner) Run(command string, timeout time.Duration) (string, error) {
	r.mu.Lock()
	r.commands = append(r.commands, command)
	r.mu.Unlock()
	r.once.Do(func() {
		close(r.started)
	})
	<-r.release
	return "", nil
}

func (r *blockingRunner) RunArgs(_ context.Context, binary string, args ...string) (string, error) {
	r.mu.Lock()
	r.argsLog = append(r.argsLog, append([]string{binary}, args...))
	r.mu.Unlock()
	r.once.Do(func() {
		close(r.started)
	})
	<-r.release
	return "", nil
}

func (r *blockingRunner) ArgsLog() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.argsLog))
	copy(out, r.argsLog)
	return out
}

func TestReloadNetworkAsyncReturnsBeforeCommandCompletes(t *testing.T) {
	runner := newBlockingRunner()
	d := &Dispatcher{exec: runner}

	finished := make(chan struct{})
	var (
		response interface{}
		err      error
	)
	go func() {
		response, err = d.handleReloadNetworkAsync(json.RawMessage(`{}`))
		close(finished)
	}()

	select {
	case <-finished:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("handleReloadNetworkAsync blocked waiting for network reload")
	}

	if err != nil {
		t.Fatalf("handleReloadNetworkAsync returned error: %v", err)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["scheduled"]; got != true {
		t.Fatalf("unexpected scheduled flag %v", got)
	}
	if got := result["async"]; got != true {
		t.Fatalf("unexpected async flag %v", got)
	}

	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("background network reload command was not started")
	}

	close(runner.release)

	argsLog := runner.ArgsLog()
	expectedArgs := [][]string{{"/etc/init.d/network", "reload"}}
	if !reflect.DeepEqual(argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", argsLog, expectedArgs)
	}
}
