package agent

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cpuTimes struct {
	idle  uint64
	total uint64
}

var cpuSampler = struct {
	mu       sync.Mutex
	havePrev bool
	prev     cpuTimes
	lastPct  float64
	lastAt   time.Time
}{}

func readProcStatCPU() (cpuTimes, bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	return parseProcStatCPU(string(raw))
}

func parseProcStatCPU(raw string) (cpuTimes, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuTimes{}, false
		}
		var total, idle uint64
		for i, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			total += v
			// fields[1..] indices: 0=user, 1=nice, 2=system, 3=idle, 4=iowait
			if i == 3 || i == 4 {
				idle += v
			}
		}
		return cpuTimes{idle: idle, total: total}, true
	}
	return cpuTimes{}, false
}

// SampleCPUPercent returns live host CPU usage percentage (0-100) from /proc/stat.
func SampleCPUPercent() float64 {
	cpuSampler.mu.Lock()
	defer cpuSampler.mu.Unlock()

	if cpuSampler.havePrev && time.Since(cpuSampler.lastAt) < 2*time.Second {
		return cpuSampler.lastPct
	}
	cur, ok := readProcStatCPU()
	if !ok {
		return 0
	}
	if !cpuSampler.havePrev {
		cpuSampler.prev = cur
		cpuSampler.havePrev = true
		time.Sleep(150 * time.Millisecond)
		if cur2, ok2 := readProcStatCPU(); ok2 {
			cur = cur2
		}
	}
	dTotal := cur.total - cpuSampler.prev.total
	dIdle := cur.idle - cpuSampler.prev.idle
	cpuSampler.prev = cur
	cpuSampler.lastAt = time.Now()
	if dTotal == 0 {
		return cpuSampler.lastPct
	}
	pct := float64(dTotal-dIdle) / float64(dTotal) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	cpuSampler.lastPct = pct
	return pct
}
