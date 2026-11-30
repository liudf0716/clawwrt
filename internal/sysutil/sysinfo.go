package sysutil

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SysInfo struct {
	SysUptime        int64   `json:"sys_uptime"`
	SysMemFree       int64   `json:"sys_memfree"`
	SysLoad          float64 `json:"sys_load"`
	NFConntrackCount int64   `json:"nf_conntrack_count"`
	CPUUsage         float64 `json:"cpu_usage"`
	CPUTemp          int     `json:"cpu_temp"`
	WifidogUptime    int64   `json:"wifidog_uptime"`
	OnlineClients    int     `json:"online_clients"`
	OfflineClients   int     `json:"offline_clients"`
}

var (
	cpuMu               sync.Mutex
	prevIdle, prevTotal uint64
)

func CollectSysInfo(startTime time.Time) *SysInfo {
	info := &SysInfo{
		SysUptime:        getUptime(),
		SysMemFree:       getMemFree(),
		SysLoad:          getLoad(),
		NFConntrackCount: getNFConntrackCount(),
		CPUUsage:         getCPUUsage(),
		CPUTemp:          getCPUTemp(),
		WifidogUptime:    int64(time.Since(startTime).Seconds()),
	}

	return info
}

func getUptime() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	parts := strings.Fields(string(data))
	if len(parts) > 0 {
		if u, err := strconv.ParseFloat(parts[0], 64); err == nil {
			return int64(u)
		}
	}
	return 0
}

func getMemFree() int64 {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemFree:") {
			parts := strings.Fields(line)
			if len(parts) > 1 {
				if m, err := strconv.ParseInt(parts[1], 10, 64); err == nil {
					return m // in KB
				}
			}
		}
	}
	return 0
}

func getLoad() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	parts := strings.Fields(string(data))
	if len(parts) > 0 {
		if l, err := strconv.ParseFloat(parts[0], 64); err == nil {
			return l
		}
	}
	return 0
}

func getNFConntrackCount() int64 {
	data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	if err != nil {
		return 0
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil {
		return n
	}
	return 0
}

func getCPUTemp() int {
	data, err := os.ReadFile("/sys/class/thermal/thermal_zone0/temp")
	if err != nil {
		return 0
	}
	if t, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
		return t / 1000
	}
	return 0
}

func getCPUUsage() float64 {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)[1:]
			if len(fields) < 4 {
				return 0
			}
			var total uint64
			for _, f := range fields {
				val, _ := strconv.ParseUint(f, 10, 64)
				total += val
			}
			idle, _ := strconv.ParseUint(fields[3], 10, 64)

			cpuMu.Lock()
			defer cpuMu.Unlock()

			if prevTotal == 0 {
				prevIdle = idle
				prevTotal = total
				return 0
			}

			if total <= prevTotal || idle < prevIdle {
				prevIdle = idle
				prevTotal = total
				return 0
			}

			diffIdle := idle - prevIdle
			diffTotal := total - prevTotal

			prevIdle = idle
			prevTotal = total

			if diffTotal == 0 || diffIdle > diffTotal {
				return 0
			}

			usage := float64(diffTotal-diffIdle) / float64(diffTotal) * 100
			return usage
		}
	}
	return 0
}
