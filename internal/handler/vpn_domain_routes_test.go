package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

type recordingRunner struct {
	commands []string
	argsLog  [][]string
}

func (r *recordingRunner) Run(command string, timeout time.Duration) (string, error) {
	r.commands = append(r.commands, command)
	return "", nil
}

func (r *recordingRunner) RunArgs(_ context.Context, binary string, args ...string) (string, error) {
	entry := append([]string{binary}, args...)
	r.argsLog = append(r.argsLog, entry)
	return "", nil
}

func TestSetVpnDomainRoutesResolvesIPv4AndAddsRoutes(t *testing.T) {
	oldLookup := lookupDomainIPs
	lookupDomainIPs = func(domain string) ([]net.IP, error) {
		switch domain {
		case "example.com":
			return []net.IP{
				net.ParseIP("1.2.3.4"),
				net.ParseIP("2001:db8::1"),
				net.ParseIP("5.6.7.8"),
			}, nil
		case "login.example.net":
			return []net.IP{
				net.ParseIP("5.6.7.8"),
				net.ParseIP("9.9.9.9"),
			}, nil
		default:
			return nil, errors.New("lookup failed")
		}
	}
	t.Cleanup(func() {
		lookupDomainIPs = oldLookup
	})

	runner := &recordingRunner{}
	dispatcher := &Dispatcher{exec: runner}

	response, err := dispatcher.handleSetVpnDomainRoutes(json.RawMessage(`{"data":{"domains":["example.com","login.example.net"]}}`))
	if err != nil {
		t.Fatalf("handleSetVpnDomainRoutes returned error: %v", err)
	}

	expectedArgs := [][]string{
		{"ip", "route", "replace", "1.2.3.4/32", "dev", "wg0", "proto", "static"},
		{"ip", "route", "replace", "5.6.7.8/32", "dev", "wg0", "proto", "static"},
		{"ip", "route", "replace", "9.9.9.9/32", "dev", "wg0", "proto", "static"},
	}
	if !reflect.DeepEqual(runner.argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", runner.argsLog, expectedArgs)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("expected no sh -c Run calls, got %#v", runner.commands)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["interface"]; got != "wg0" {
		t.Fatalf("unexpected interface %v", got)
	}
	if got := result["added"]; got != 3 {
		t.Fatalf("unexpected added count %v", got)
	}
	if got := result["failed"]; got != 0 {
		t.Fatalf("unexpected failed count %v", got)
	}
	routes, ok := result["resolved_routes"].([]string)
	if !ok {
		t.Fatalf("unexpected resolved_routes type %T", result["resolved_routes"])
	}
	expectedRoutes := []string{"1.2.3.4/32", "5.6.7.8/32", "9.9.9.9/32"}
	if !reflect.DeepEqual(routes, expectedRoutes) {
		t.Fatalf("unexpected routes: got %#v want %#v", routes, expectedRoutes)
	}
}

func TestSetVpnRoutesOpenWrtWritesHotplugScript(t *testing.T) {
	oldDir := openWrtHotplugIfaceDir
	openWrtHotplugIfaceDir = t.TempDir()
	t.Cleanup(func() { openWrtHotplugIfaceDir = oldDir })

	runner := &recordingRunner{}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleSetVpnRoutes(json.RawMessage(`{"data":{"routes":["10.10.0.0/16","192.168.50.0/24"]}}`))
	if err != nil {
		t.Fatalf("handleSetVpnRoutes returned error: %v", err)
	}

	expectedArgs := [][]string{
		{"ip", "route", "flush", "dev", "wg0", "proto", "static"},
		{"ip", "route", "add", "10.10.0.0/16", "dev", "wg0", "proto", "static"},
		{"ip", "route", "add", "192.168.50.0/24", "dev", "wg0", "proto", "static"},
	}
	if !reflect.DeepEqual(runner.argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", runner.argsLog, expectedArgs)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("expected no sh -c Run calls, got %#v", runner.commands)
	}

	scriptPath, err := openWrtVpnRoutesHotplugScriptPath("wg0")
	if err != nil {
		t.Fatalf("openWrtVpnRoutesHotplugScriptPath failed: %v", err)
	}
	contentBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("expected hotplug script at %s: %v", scriptPath, err)
	}
	content := string(contentBytes)
	if !strings.Contains(content, "[ \"$ACTION\" = \"ifup\" ] || exit 0") {
		t.Fatalf("hotplug ifup guard missing from script: %q", content)
	}
	if !strings.Contains(content, "ip route replace 10.10.0.0/16 dev wg0 proto static") {
		t.Fatalf("first route missing from hotplug script: %q", content)
	}
	if !strings.Contains(content, "ip route replace 192.168.50.0/24 dev wg0 proto static") {
		t.Fatalf("second route missing from hotplug script: %q", content)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["interface"]; got != "wg0" {
		t.Fatalf("unexpected interface %v", got)
	}
	if got := result["added"]; got != 2 {
		t.Fatalf("unexpected added count %v", got)
	}
	if got := result["failed"]; got != 0 {
		t.Fatalf("unexpected failed count %v", got)
	}
}

func TestDeleteVpnRoutesOpenWrtDeletesHotplugScript(t *testing.T) {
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

	response, err := d.handleDeleteVpnRoutes(json.RawMessage(`{"data":{"flush_all":true}}`))
	if err != nil {
		t.Fatalf("handleDeleteVpnRoutes returned error: %v", err)
	}

	expectedArgs := [][]string{
		{"ip", "route", "flush", "dev", "wg0", "proto", "static"},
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
	if got := result["flush_all"]; got != true {
		t.Fatalf("unexpected flush_all %v", got)
	}
}
