package adapters

import "fmt"

// ResourcePriority defines the 5-tier Linux CPU, Disk I/O, and Network throttling profile.
type ResourcePriority struct {
	Key            string `json:"key"` // "high" | "normal" | "medium" | "low" | "ultra_low"
	Label          string `json:"label"`
	Percent        int    `json:"percent"`
	CPUQuota       string `json:"cpu_quota"`
	IOWeight       int    `json:"io_weight"`
	Nice           int    `json:"nice"`
	IoniceClass    string `json:"ionice_class"` // "2" (best-effort) | "3" (idle)
	AptDlLimitKBps int    `json:"apt_dl_limit_kbps"`
}

var PriorityTiers = map[string]ResourcePriority{
	"high": {
		Key:            "high",
		Label:          "High (100%)",
		Percent:        100,
		CPUQuota:       "100%",
		IOWeight:       500,
		Nice:           0,
		IoniceClass:    "2",
		AptDlLimitKBps: 0, // unlimited
	},
	"normal": {
		Key:            "normal",
		Label:          "Normal (80%)",
		Percent:        80,
		CPUQuota:       "80%",
		IOWeight:       200,
		Nice:           5,
		IoniceClass:    "2",
		AptDlLimitKBps: 8192,
	},
	"medium": {
		Key:            "medium",
		Label:          "Medium (60% · Default)",
		Percent:        60,
		CPUQuota:       "60%",
		IOWeight:       100,
		Nice:           10,
		IoniceClass:    "2",
		AptDlLimitKBps: 4096,
	},
	"low": {
		Key:            "low",
		Label:          "Low (40%)",
		Percent:        40,
		CPUQuota:       "40%",
		IOWeight:       50,
		Nice:           15,
		IoniceClass:    "3",
		AptDlLimitKBps: 2048,
	},
	"ultra_low": {
		Key:            "ultra_low",
		Label:          "Ultra Low (20%)",
		Percent:        20,
		CPUQuota:       "20%",
		IOWeight:       20,
		Nice:           19,
		IoniceClass:    "3",
		AptDlLimitKBps: 512,
	},
}

func ResolvePriority(key string) ResourcePriority {
	if p, ok := PriorityTiers[key]; ok {
		return p
	}
	return PriorityTiers["medium"]
}

func FormatNiceArg(p ResourcePriority) string {
	return fmt.Sprintf("%d", p.Nice)
}
