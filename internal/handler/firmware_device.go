package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// --- firmware.go ---

var sha256HexPattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

const maxFirmwareImageBytes = 256 << 20 // 256 MiB

func (d *Dispatcher) handleGetFirmwareInfo(req json.RawMessage) (interface{}, error) {
	data, err := os.ReadFile("/etc/openwrt_release")
	if err != nil {
		return nil, err
	}
	return parseQuotedKVFile(string(data)), nil
}

func validateFirmwareURL(rawURL string, allowHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", fmt.Errorf("invalid URL")
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid URL")
		}
	}

	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid URL")
	}

	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
		return trimmed, nil
	case "http":
		if !allowHTTP {
			return "", fmt.Errorf("https URL is required unless allow_http is true")
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("unsupported URL scheme: %s", parsed.Scheme)
	}
}

func downloadAndVerifyFirmware(firmwareURL, expectedSHA256 string, allowHTTP bool) (string, error) {
	client := &http.Client{
		Timeout: 300 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if !allowHTTP && strings.ToLower(req.URL.Scheme) != "https" {
				return fmt.Errorf("redirect to non-https URL rejected")
			}
			return nil
		},
	}

	resp, err := client.Get(firmwareURL)
	if err != nil {
		return "", fmt.Errorf("download firmware failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("download firmware failed: unexpected HTTP status %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "clawwrt-firmware-*.bin")
	if err != nil {
		return "", fmt.Errorf("create temp firmware file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		_ = tmpFile.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxFirmwareImageBytes+1)
	n, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return "", fmt.Errorf("write firmware image: %w", err)
	}
	if n > maxFirmwareImageBytes {
		return "", fmt.Errorf("firmware image exceeds maximum size (%d bytes)", maxFirmwareImageBytes)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close firmware image: %w", err)
	}

	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, expectedSHA256) {
		return "", fmt.Errorf("firmware sha256 mismatch: got %s want %s", actual, strings.ToLower(expectedSHA256))
	}

	cleanup = false
	return tmpPath, nil
}

func (d *Dispatcher) handleFirmwareUpgrade(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			URL             string `json:"url"`
			Force           bool   `json:"force"`
			SHA256          string `json:"sha256"`
			AllowHTTP       bool   `json:"allow_http"`
			AllowUnverified bool   `json:"allow_unverified"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	cleanURL, err := validateFirmwareURL(p.URL, p.AllowHTTP)
	if err != nil {
		return nil, err
	}

	expectedSHA := strings.TrimSpace(p.SHA256)
	if expectedSHA == "" && !p.AllowUnverified {
		return nil, fmt.Errorf("sha256 checksum is required unless allow_unverified is true")
	}
	if expectedSHA != "" && !sha256HexPattern.MatchString(expectedSHA) {
		return nil, fmt.Errorf("invalid sha256 checksum")
	}

	d.firmwareUpgradeMu.Lock()
	if d.firmwareUpgradeInFlight {
		d.firmwareUpgradeMu.Unlock()
		return nil, fmt.Errorf("firmware upgrade is already in progress")
	}
	d.firmwareUpgradeInFlight = true
	d.firmwareUpgradeMu.Unlock()

	go func() {
		defer func() {
			d.firmwareUpgradeMu.Lock()
			d.firmwareUpgradeInFlight = false
			d.firmwareUpgradeMu.Unlock()
		}()

		target := cleanURL
		if expectedSHA != "" {
			tmpPath, dlErr := downloadAndVerifyFirmware(cleanURL, expectedSHA, p.AllowHTTP)
			if dlErr != nil {
				return
			}
			defer os.Remove(tmpPath)
			target = tmpPath
		}

		args := []string{target}
		if p.Force {
			args = []string{"-F", target}
		}
		_, _ = d.runArgs(600*time.Second, "sysupgrade", args...)
	}()
	return "upgrading...", nil
}

// --- device.go ---

func (d *Dispatcher) handleGetDeviceInfo(req json.RawMessage) (interface{}, error) {
	section := "common"
	info := make(map[string]string)
	keys := []string{"ap_device_id", "ap_mac_address", "ap_longitude", "ap_latitude", "location_id"}
	for _, k := range keys {
		val, _ := d.uci.Get("wifidogx", section, k)
		if val != "" {
			info[k] = val
		}
	}
	return info, nil
}

func (d *Dispatcher) handleUpdateDeviceInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			DeviceInfo map[string]string `json:"device_info"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.DeviceInfo == nil {
		return nil, fmt.Errorf("missing device_info")
	}
	section := "common"
	for k, v := range payload.Data.DeviceInfo {
		// Basic validation of keys for security
		if k == "ap_device_id" || k == "ap_mac_address" || k == "ap_longitude" || k == "ap_latitude" || k == "location_id" {
			if err := d.uci.Set("wifidogx", section, k, v); err != nil {
				return nil, err
			}
		}
	}
	if err := d.uci.Commit("wifidogx"); err != nil {
		return nil, err
	}
	return "ok", nil
}
