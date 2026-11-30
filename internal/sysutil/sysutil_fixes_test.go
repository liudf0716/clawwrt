package sysutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExecutorRunArgsBypassesShell(t *testing.T) {
	e := NewExecutor()
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	arg := "hello; touch " + marker
	out, err := e.RunArgs(ctx, "echo", arg)
	if err != nil {
		t.Fatalf("RunArgs failed: %v (out=%q)", err, out)
	}
	if out != arg+"\n" {
		t.Fatalf("expected literal echo output %q, got %q", arg+"\n", out)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("shell injection executed; marker %s exists", marker)
	}
}

func TestExecutorKillsGrandchildOnTimeout(t *testing.T) {
	e := NewExecutor()
	start := time.Now()
	// Grandchild holds stdout FD open for 30s unless process group is killed.
	_, err := e.Run("sleep 30 & wait", 200*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from Run, got nil")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Run hung waiting on grandchild pipe for %v", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, err = e.RunArgs(ctx, "sh", "-c", "sleep 30 & wait")
	elapsed = time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from RunArgs, got nil")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("RunArgs hung waiting on grandchild pipe for %v", elapsed)
	}
}

func TestCollectSysInfoConcurrentRaceSafe(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				info := CollectSysInfo(time.Now().Add(-10 * time.Second))
				if info == nil {
					t.Errorf("CollectSysInfo returned nil")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestParseUCISectionsExactAndDotted(t *testing.T) {
	raw := `
xfrpc.common=xfrpc
xfrpc.common.server_addr='127.0.0.1'
xfrpc.ssh_mux=tcpmux
xfrpc.ssh_mux.plugin_param='foo=tcp'
xfrpc.ssh=tcp
xfrpc.@tcp[0]=tcp
network.eth0.1=interface
network.eth0.1.proto='static'
network.lan.type='interface'
`
	tcpSections := parseUCISections(raw, "xfrpc", "tcp")
	wantTCP := []string{"ssh", "@tcp[0]"}
	if !reflect.DeepEqual(tcpSections, wantTCP) {
		t.Fatalf("unexpected xfrpc tcp sections: got %#v want %#v", tcpSections, wantTCP)
	}

	ifSections := parseUCISections(raw, "network", "interface")
	wantIF := []string{"eth0.1"}
	if !reflect.DeepEqual(ifSections, wantIF) {
		t.Fatalf("unexpected network interface sections: got %#v want %#v", ifSections, wantIF)
	}
}

func TestUCIGetSectionsRealBinary(t *testing.T) {
	uciBin := strings.TrimSpace(os.Getenv("UCI_BIN"))
	if uciBin == "" {
		if lp, err := exec.LookPath("uci"); err == nil {
			uciBin = lp
		}
	}
	if uciBin == "" {
		t.Skip("real uci binary not found in UCI_BIN or PATH")
	}
	if _, err := os.Stat(uciBin); err != nil {
		t.Skipf("real uci binary not found at %s: %v", uciBin, err)
	}

	confDir := t.TempDir()
	saveDir := t.TempDir()
	xfrpcConf := `config xfrpc 'common'
	option server_addr '127.0.0.1'

config tcpmux 'ssh_mux'
	option plugin_param 'foo=tcp'

config tcp 'ssh'
	option local_ip '127.0.0.1'

config tcp
	option local_ip '127.0.0.2'
`
	if err := os.WriteFile(filepath.Join(confDir, "xfrpc"), []byte(xfrpcConf), 0600); err != nil {
		t.Fatalf("write xfrpc config: %v", err)
	}

	u := NewUCIWithConfig(uciBin, "-c", confDir, "-P", saveDir)
	sections, err := u.GetSections("xfrpc", "tcp")
	if err != nil {
		t.Fatalf("GetSections failed: %v", err)
	}
	want := []string{"ssh", "@tcp[1]"}
	if !reflect.DeepEqual(sections, want) {
		t.Fatalf("unexpected real uci tcp sections: got %#v want %#v", sections, want)
	}

	secType, err := u.Get("xfrpc", "ssh_mux", "")
	if err != nil {
		t.Fatalf("UCI.Get section type failed: %v", err)
	}
	if secType != "tcpmux" {
		t.Fatalf("unexpected section type: got %q want %q", secType, "tcpmux")
	}
}
