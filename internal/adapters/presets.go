package adapters

import "encoding/json"

type Fail2banConfig struct {
	Preset            string   `json:"preset"` // "quiet" | "balanced" | "strict" | "custom"
	SSHDEnabled       bool     `json:"sshd_enabled"`
	MaxRetry          int      `json:"max_retry"`
	FindTimeMinutes   int      `json:"find_time_minutes"`
	BanTimeMinutes    int      `json:"ban_time_minutes"`
	AutoAllowlistLAN  bool     `json:"auto_allowlist_lan"`
	ExtraAllowlistIPs []string `json:"extra_allowlist_ips"`
	LogRecentLines    int      `json:"log_recent_lines"`
}

var Fail2banPresets = map[string]Fail2banConfig{
	"quiet": {
		Preset:           "quiet",
		SSHDEnabled:      true,
		MaxRetry:         6,
		FindTimeMinutes:  10,
		BanTimeMinutes:   30,
		AutoAllowlistLAN: true,
		LogRecentLines:   30,
	},
	"balanced": {
		Preset:           "balanced",
		SSHDEnabled:      true,
		MaxRetry:         5,
		FindTimeMinutes:  10,
		BanTimeMinutes:   60,
		AutoAllowlistLAN: true,
		LogRecentLines:   50,
	},
	"strict": {
		Preset:           "strict",
		SSHDEnabled:      true,
		MaxRetry:         3,
		FindTimeMinutes:  15,
		BanTimeMinutes:   1440,
		AutoAllowlistLAN: true,
		LogRecentLines:   50,
	},
}

type YARAConfig struct {
	Preset         string   `json:"preset"` // "quiet" | "balanced" | "strict" | "custom"
	ScanPaths      []string `json:"scan_paths"`
	ExcludePaths   []string `json:"exclude_paths"`
	MaxFileSizeMB  int      `json:"max_file_size_mb"`
	EnableStarter  bool     `json:"enable_starter_pack"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

var YARAPresets = map[string]YARAConfig{
	"quiet": {
		Preset:         "quiet",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  25,
		EnableStarter:  true,
		TimeoutSeconds: 180,
	},
	"balanced": {
		Preset:         "balanced",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm", "/var/www", "/home"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  50,
		EnableStarter:  true,
		TimeoutSeconds: 300,
	},
	"strict": {
		Preset:         "strict",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm", "/var/www", "/home", "/etc/cron.d", "/usr/local/bin"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  100,
		EnableStarter:  true,
		TimeoutSeconds: 600,
	},
}

type RkhunterConfig struct {
	Preset             string `json:"preset"` // "quiet" | "balanced" | "strict" | "custom"
	SkipKeypress       bool   `json:"skip_keypress"`
	ReportWarningsOnly bool   `json:"report_warnings_only"`
	CheckDeletedFiles  bool   `json:"check_deleted_files"`
}

var RkhunterPresets = map[string]RkhunterConfig{
	"quiet": {
		Preset:             "quiet",
		SkipKeypress:       true,
		ReportWarningsOnly: true,
		CheckDeletedFiles:  false,
	},
	"balanced": {
		Preset:             "balanced",
		SkipKeypress:       true,
		ReportWarningsOnly: true,
		CheckDeletedFiles:  true,
	},
	"strict": {
		Preset:             "strict",
		SkipKeypress:       true,
		ReportWarningsOnly: false,
		CheckDeletedFiles:  true,
	},
}

func ParseFail2banConfig(raw string) Fail2banConfig {
	if raw == "" {
		return Fail2banPresets["balanced"]
	}
	var cfg Fail2banConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return Fail2banPresets["balanced"]
	}
	if cfg.MaxRetry <= 0 {
		cfg.MaxRetry = 5
	}
	if cfg.FindTimeMinutes <= 0 {
		cfg.FindTimeMinutes = 10
	}
	if cfg.BanTimeMinutes <= 0 {
		cfg.BanTimeMinutes = 60
	}
	return cfg
}

func ParseYARAConfig(raw string) YARAConfig {
	if raw == "" {
		return YARAPresets["balanced"]
	}
	var cfg YARAConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return YARAPresets["balanced"]
	}
	if len(cfg.ScanPaths) == 0 {
		cfg.ScanPaths = YARAPresets["balanced"].ScanPaths
	}
	if cfg.MaxFileSizeMB <= 0 {
		cfg.MaxFileSizeMB = 50
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 300
	}
	return cfg
}

func ParseRkhunterConfig(raw string) RkhunterConfig {
	if raw == "" {
		return RkhunterPresets["balanced"]
	}
	var cfg RkhunterConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return RkhunterPresets["balanced"]
	}
	return cfg
}

type ClamAVConfig struct {
	Preset         string   `json:"preset"` // "quiet" | "balanced" | "strict" | "custom"
	ScanPaths      []string `json:"scan_paths"`
	ExcludePaths   []string `json:"exclude_paths"`
	MaxFileSizeMB  int      `json:"max_file_size_mb"`
	ScanArchives   bool     `json:"scan_archives"`
	DetectPUA      bool     `json:"detect_pua"`
	WakeScanSleep  bool     `json:"wake_scan_sleep"`
	AutoQuarantine bool     `json:"auto_quarantine"`
}

var ClamAVPresets = map[string]ClamAVConfig{
	"quiet": {
		Preset:         "quiet",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  25,
		ScanArchives:   false,
		DetectPUA:      false,
		WakeScanSleep:  true,
		AutoQuarantine: false,
	},
	"balanced": {
		Preset:         "balanced",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/var/www"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  50,
		ScanArchives:   true,
		DetectPUA:      false,
		WakeScanSleep:  true,
		AutoQuarantine: false,
	},
	"strict": {
		Preset:         "strict",
		ScanPaths:      []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/var/www", "/opt", "/srv", "/usr/local/bin"},
		ExcludePaths:   []string{"/proc", "/sys", "/dev", "/var/lib/docker", "/run"},
		MaxFileSizeMB:  100,
		ScanArchives:   true,
		DetectPUA:      true,
		WakeScanSleep:  true,
		AutoQuarantine: false,
	},
}

func ParseClamAVConfig(raw string) ClamAVConfig {
	if raw == "" {
		return ClamAVPresets["balanced"]
	}
	var cfg ClamAVConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return ClamAVPresets["balanced"]
	}
	if cfg.Preset == "" {
		cfg.Preset = "balanced"
	}
	if len(cfg.ScanPaths) == 0 {
		cfg.ScanPaths = ClamAVPresets["balanced"].ScanPaths
	}
	if cfg.MaxFileSizeMB <= 0 {
		cfg.MaxFileSizeMB = 50
	}
	return cfg
}

type AIDEConfig struct {
	Preset       string   `json:"preset"` // "quiet" | "balanced" | "strict" | "custom"
	WatchPaths   []string `json:"watch_paths"`
	ExcludePaths []string `json:"exclude_paths"`
	CheckProfile string   `json:"check_profile"` // "fast" | "standard" | "deep"
}

var AIDEPresets = map[string]AIDEConfig{
	"quiet": {
		Preset:       "quiet",
		WatchPaths:   []string{"/root/.ssh", "/home/[^/]+/.ssh", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/ssh"},
		ExcludePaths: []string{"/etc/mtab", "/etc/ld.so.cache", "/etc/resolv.conf", "/etc/adjtime"},
		CheckProfile: "standard",
	},
	"balanced": {
		Preset:       "balanced",
		WatchPaths:   []string{"/etc", "/usr/local/bin", "/root/.ssh", "/home/[^/]+/.ssh"},
		ExcludePaths: []string{"/etc/mtab", "/etc/ld.so.cache", "/etc/resolv.conf", "/etc/adjtime"},
		CheckProfile: "standard",
	},
	"strict": {
		Preset:       "strict",
		WatchPaths:   []string{"/etc", "/usr/local/bin", "/root/.ssh", "/home/[^/]+/.ssh", "/bin", "/sbin", "/usr/bin", "/boot", "/var/www"},
		ExcludePaths: []string{"/etc/mtab", "/etc/ld.so.cache", "/etc/resolv.conf", "/etc/adjtime"},
		CheckProfile: "deep",
	},
}

func ParseAIDEConfig(raw string) AIDEConfig {
	if raw == "" {
		return AIDEPresets["balanced"]
	}
	var cfg AIDEConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return AIDEPresets["balanced"]
	}
	if cfg.Preset == "" {
		cfg.Preset = "balanced"
	}
	if len(cfg.WatchPaths) == 0 {
		cfg.WatchPaths = AIDEPresets["balanced"].WatchPaths
	}
	if cfg.CheckProfile == "" {
		cfg.CheckProfile = "standard"
	}
	return cfg
}

func AIDEAttributeProfile(profile string) string {
	switch profile {
	case "fast":
		return "p+u+g+s"
	case "deep":
		return "p+i+n+u+g+s+sha512+acl+xattrs"
	default:
		return "p+i+n+u+g+s+sha256"
	}
}

func RenderAIDERules(cfg AIDEConfig) string {
	attrs := AIDEAttributeProfile(cfg.CheckProfile)
	out := "# Managed by Cairnwall — AIDE FIM scope (" + cfg.Preset + ")\n"
	for _, ex := range cfg.ExcludePaths {
		if ex != "" {
			out += "!" + ex + "\n"
		}
	}
	for _, wp := range cfg.WatchPaths {
		if wp != "" {
			out += wp + " " + attrs + "\n"
		}
	}
	return out
}

// TrivyConfig controls batch container CVE scanning.
type TrivyConfig struct {
	Preset           string   `json:"preset"`
	BatchSize        int      `json:"batch_size"`
	Severities       []string `json:"severities"`
	PrioritizeCustom bool     `json:"prioritize_custom"`
	IgnoreUnfixed    bool     `json:"ignore_unfixed"`
}

var TrivyPresets = map[string]TrivyConfig{
	"quiet": {
		Preset:           "quiet",
		BatchSize:        2,
		Severities:       []string{"CRITICAL"},
		PrioritizeCustom: true,
		IgnoreUnfixed:    true,
	},
	"balanced": {
		Preset:           "balanced",
		BatchSize:        3,
		Severities:       []string{"CRITICAL", "HIGH"},
		PrioritizeCustom: true,
		IgnoreUnfixed:    false,
	},
	"strict": {
		Preset:           "strict",
		BatchSize:        5,
		Severities:       []string{"CRITICAL", "HIGH"},
		PrioritizeCustom: true,
		IgnoreUnfixed:    false,
	},
}

func ParseTrivyConfig(raw string) TrivyConfig {
	if raw == "" {
		return TrivyPresets["balanced"]
	}
	var cfg TrivyConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return TrivyPresets["balanced"]
	}
	if cfg.Preset == "" {
		cfg.Preset = "balanced"
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = TrivyPresets["balanced"].BatchSize
	}
	if len(cfg.Severities) == 0 {
		cfg.Severities = TrivyPresets["balanced"].Severities
	}
	return cfg
}
