package config

import (
	"flag"
	"io"
	"os"
	"strings"
	"testing"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	cfg := New()
	if !cfg.UseSSL {
		t.Fatal("expected UseSSL to default to true")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected default config to validate, got: %v", err)
	}

	// Unconditional validation even when UseSSL == false
	cases := []struct {
		name   string
		mutate func(c *Config)
	}{
		{
			name:   "heartbeat_zero_no_ssl",
			mutate: func(c *Config) { c.UseSSL = false; c.HeartbeatInterval = 0 },
		},
		{
			name:   "heartbeat_negative_no_ssl",
			mutate: func(c *Config) { c.UseSSL = false; c.HeartbeatInterval = -10 },
		},
		{
			name:   "port_zero_no_ssl",
			mutate: func(c *Config) { c.UseSSL = false; c.ServerPort = 0 },
		},
		{
			name:   "port_over_65535_no_ssl",
			mutate: func(c *Config) { c.UseSSL = false; c.ServerPort = 70000 },
		},
		{
			name:   "empty_server_addr",
			mutate: func(c *Config) { c.UseSSL = false; c.ServerAddr = "  " },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestConfigEnvTokenAndDeprecatedFlagWarning(t *testing.T) {
	t.Setenv("CLAWWRT_TOKEN", "env-secret-token")
	cfg := New()
	cfg.loadFromEnv()
	if cfg.Token != "env-secret-token" {
		t.Fatalf("expected token from env, got %q", cfg.Token)
	}

	// Verify -t still works for CLI compat and prints deprecation warning without leaking secret
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	os.Stderr = w

	fs := flag.NewFlagSet("clawwrt-test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cliToken := "cli-super-secret-xyz"
	parseErr := cfg.parseFlags(fs, []string{"-t", cliToken, "-ssl=false"})

	_ = w.Close()
	os.Stderr = origStderr

	warnBytes, _ := io.ReadAll(r)
	_ = r.Close()
	warning := string(warnBytes)

	if parseErr != nil {
		t.Fatalf("parseFlags failed: %v", parseErr)
	}
	if cfg.Token != cliToken {
		t.Fatalf("expected CLI token override, got %q", cfg.Token)
	}
	if cfg.UseSSL {
		t.Fatal("expected -ssl=false to disable UseSSL")
	}
	if !strings.Contains(warning, "deprecated") {
		t.Fatalf("expected deprecation warning on stderr, got %q", warning)
	}
	if strings.Contains(warning, cliToken) {
		t.Fatalf("deprecation warning leaked token value: %q", warning)
	}
}
