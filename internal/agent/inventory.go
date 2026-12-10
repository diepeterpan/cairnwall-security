package agent

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type HostInfo struct {
	Hostname           string
	OSName             string
	OSVersion          string
	OSID               string
	KernelVersion      string
	Arch               string
	CPUCores           uint32
	TotalRAMBytes      uint64
	AvailableRAMBytes  uint64
	RootDiskTotalBytes uint64
	RootDiskFreeBytes  uint64
	UptimeSeconds      uint64
	RAMProfile         string
}

func CollectHostInfo() HostInfo {
	hostname, _ := os.Hostname()
	osName, osVer, osID := readOSRelease("/etc/os-release")
	totalRAM, availRAM := readMemInfo("/proc/meminfo")
	uptime := readUptime("/proc/uptime")
	kernel := readKernelRelease()
	diskTotal, diskFree := readDiskUsage("/")

	profile := "standard_4gb"
	gb := totalRAM / (1024 * 1024 * 1024)
	switch {
	case gb <= 2:
		profile = "light_2gb"
	case gb >= 7:
		profile = "high_8gb_plus"
	}

	return HostInfo{
		Hostname:           hostname,
		OSName:             osName,
		OSVersion:          osVer,
		OSID:               osID,
		KernelVersion:      kernel,
		Arch:               runtime.GOARCH,
		CPUCores:           uint32(runtime.NumCPU()),
		TotalRAMBytes:      totalRAM,
		AvailableRAMBytes:  availRAM,
		RootDiskTotalBytes: diskTotal,
		RootDiskFreeBytes:  diskFree,
		UptimeSeconds:      uptime,
		RAMProfile:         profile,
	}
}

func readOSRelease(path string) (name, version, id string) {
	name, version, id = "Linux", "", "linux"
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			version = v
		case "ID":
			id = v
		}
	}
	return
}

func readMemInfo(path string) (total, avail uint64) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = kb * 1024
		case "MemAvailable:":
			avail = kb * 1024
		}
	}
	return
}

func readUptime(path string) uint64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return uint64(f)
}

func readKernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return ""
	}
	buf := make([]byte, 0, len(uts.Release))
	for _, b := range uts.Release {
		if b == 0 {
			break
		}
		buf = append(buf, byte(b))
	}
	return string(buf)
}

func readDiskUsage(path string) (total, free uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	return st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize)
}
