package handler

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

type wireguardKeyRecordingRunner struct {
	argsLog [][]string
	stdin   string
	pubKey  string
}

func (r *wireguardKeyRecordingRunner) Run(command string, timeout time.Duration) (string, error) {
	return "", nil
}

func (r *wireguardKeyRecordingRunner) RunArgs(_ context.Context, binary string, args ...string) (string, error) {
	r.argsLog = append(r.argsLog, append([]string{binary}, args...))
	if binary == "wg" && len(args) == 1 && args[0] == "genkey" {
		return "generated-private-key\n", nil
	}
	return "", nil
}

func (r *wireguardKeyRecordingRunner) RunArgsWithInput(_ context.Context, input string, binary string, args ...string) (string, error) {
	r.argsLog = append(r.argsLog, append([]string{binary}, args...))
	r.stdin = input
	if binary == "wg" && len(args) == 1 && args[0] == "pubkey" {
		return r.pubKey + "\n", nil
	}
	return "", nil
}

func TestHandleGenerateWireguardKeysOpenWrtReusesExistingFiles(t *testing.T) {
	oldDir := wireguardConfigDir
	wireguardConfigDir = t.TempDir()
	t.Cleanup(func() { wireguardConfigDir = oldDir })

	privPath := filepath.Join(wireguardConfigDir, "wg0_private.key")
	pubPath := filepath.Join(wireguardConfigDir, "wg0_public.key")
	if err := os.WriteFile(privPath, []byte("existing-private-key\n"), 0644); err != nil {
		t.Fatalf("seed priv key: %v", err)
	}
	if err := os.WriteFile(pubPath, []byte("existing-public-key\n"), 0644); err != nil {
		t.Fatalf("seed pub key: %v", err)
	}

	runner := &wireguardKeyRecordingRunner{}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleGenerateWireguardKeysOpenWrt()
	if err != nil {
		t.Fatalf("handleGenerateWireguardKeysOpenWrt returned error: %v", err)
	}

	result, ok := response.(map[string]string)
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["public_key"]; got != "existing-public-key" {
		t.Fatalf("unexpected public key %q", got)
	}

	if len(runner.argsLog) != 0 {
		t.Fatalf("expected no wg commands when keys already exist, got %#v", runner.argsLog)
	}
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key failed: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected private key mode 0600, got %o", info.Mode().Perm())
	}
}

func TestHandleGenerateWireguardKeysOpenWrtCreatesAndStoresFiles(t *testing.T) {
	oldDir := wireguardConfigDir
	wireguardConfigDir = t.TempDir()
	t.Cleanup(func() { wireguardConfigDir = oldDir })

	runner := &wireguardKeyRecordingRunner{pubKey: "generated-public-key"}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleGenerateWireguardKeysOpenWrt()
	if err != nil {
		t.Fatalf("handleGenerateWireguardKeysOpenWrt returned error: %v", err)
	}

	result, ok := response.(map[string]string)
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["public_key"]; got != "generated-public-key" {
		t.Fatalf("unexpected public key %q", got)
	}

	expectedArgs := [][]string{
		{"wg", "genkey"},
		{"wg", "pubkey"},
	}
	if !reflect.DeepEqual(runner.argsLog, expectedArgs) {
		t.Fatalf("unexpected RunArgs calls: got %#v want %#v", runner.argsLog, expectedArgs)
	}
	if runner.stdin != "generated-private-key" {
		t.Fatalf("unexpected stdin to wg pubkey: %q", runner.stdin)
	}

	privPath := filepath.Join(wireguardConfigDir, "wg0_private.key")
	pubPath := filepath.Join(wireguardConfigDir, "wg0_public.key")

	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key failed: %v", err)
	}
	if strings.TrimSpace(string(privBytes)) != "generated-private-key" {
		t.Fatalf("unexpected private key file contents %q", string(privBytes))
	}
	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key failed: %v", err)
	}
	if privInfo.Mode().Perm() != 0600 {
		t.Fatalf("expected private key mode 0600, got %o", privInfo.Mode().Perm())
	}

	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public key failed: %v", err)
	}
	if strings.TrimSpace(string(pubBytes)) != "generated-public-key" {
		t.Fatalf("unexpected public key file contents %q", string(pubBytes))
	}
}
