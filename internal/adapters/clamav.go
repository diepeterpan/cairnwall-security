package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/google/uuid"
)

const (
	QuarantineDir     = "/var/lib/cairnwall/quarantine"
	ClamAVMinFreeRAM  = 1200 * 1024 * 1024 // 1.2 GB safety floor
)

// ParseClamAVOutput parses `clamdscan --infected` lines.
func ParseClamAVOutput(output string) []*pb.ScanFinding {
	var findings []*pb.ScanFinding
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasSuffix(line, " FOUND") {
			continue
		}
		target, sig, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		sig = strings.TrimSpace(strings.TrimSuffix(sig, "FOUND"))
		findings = append(findings, &pb.ScanFinding{
			RuleId:   sig,
			Severity: "critical",
			Title:    "ClamAV Malware Detected: " + sig,
			Target:   strings.TrimSpace(target),
			Detail:   "Signature matched by ClamAV: " + sig,
		})
	}
	return findings
}

// ConfigureClamAVLowMemory writes low-RAM defaults into /etc/clamav/clamd.conf.
func ConfigureClamAVLowMemory() {
	ConfigureClamAV(ClamAVPresets["balanced"])
}

// ConfigureClamAV applies Cairnwall's low-RAM and scan-policy settings to /etc/clamav/clamd.conf.
func ConfigureClamAV(cfg ClamAVConfig) {
	const conf = "/etc/clamav/clamd.conf"
	raw, err := os.ReadFile(conf)
	if err != nil {
		return
	}
	s := string(raw)
	const beginMarker = "# BEGIN CAIRNWALL"
	const endMarker = "# END CAIRNWALL"
	if bi := strings.Index(s, beginMarker); bi >= 0 {
		if ei := strings.Index(s[bi:], endMarker); ei >= 0 {
			s = strings.TrimSpace(s[:bi]) + "\n" + strings.TrimSpace(s[bi+ei+len(endMarker):])
		}
	}

	boolYN := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	maxFile := cfg.MaxFileSizeMB
	if maxFile <= 0 {
		maxFile = 50
	}
	var block strings.Builder
	block.WriteString("\n" + beginMarker + "\n")
	block.WriteString("MaxThreads 1\n")
	block.WriteString("ConcurrentDatabaseReload no\n")
	block.WriteString("ExitOnOOM yes\n")
	block.WriteString("ScanOnAccess no\n")
	block.WriteString(fmt.Sprintf("MaxFileSize %dM\n", maxFile))
	block.WriteString(fmt.Sprintf("MaxScanSize %dM\n", maxFile*2))
	block.WriteString("ScanArchive " + boolYN(cfg.ScanArchives) + "\n")
	block.WriteString("DetectPUA " + boolYN(cfg.DetectPUA) + "\n")
	for _, ex := range cfg.ExcludePaths {
		if strings.TrimSpace(ex) != "" {
			block.WriteString("ExcludePath " + strings.TrimSpace(ex) + "\n")
		}
	}
	block.WriteString(endMarker + "\n")
	_ = os.WriteFile(conf, []byte(strings.TrimSpace(s)+block.String()), 0o644)
}

func StartClamDaemon(cfgs ...ClamAVConfig) error {
	if len(cfgs) > 0 {
		ConfigureClamAV(cfgs[0])
	} else {
		ConfigureClamAVLowMemory()
	}
	return exec.Command("systemctl", "start", "clamav-daemon").Run()
}

func StopClamDaemon() {
	_ = exec.Command("systemctl", "stop", "clamav-daemon").Run()
}

const ClamAVDBStaleMaxAge = 48 * time.Hour

// ParseClamAVDBAge parses the 3rd slash-delimited field from `clamdscan --version`
// (e.g. "ClamAV 1.4.3/27895/Tue Dec  8 08:30:00 2026") and reports if >48h old.
func ParseClamAVDBAge(versionStr string) (time.Time, bool, string) {
	parts := strings.Split(versionStr, "/")
	if len(parts) < 3 {
		return time.Time{}, false, ""
	}
	rawDate := strings.TrimSpace(parts[2])
	if rawDate == "" {
		return time.Time{}, false, ""
	}
	var parsed time.Time
	var err error
	for _, layout := range []string{time.ANSIC, "Mon Jan 2 15:04:05 2006", time.RFC1123} {
		parsed, err = time.ParseInLocation(layout, rawDate, time.Local)
		if err == nil {
			break
		}
	}
	if err != nil {
		return time.Time{}, false, ""
	}
	age := time.Since(parsed)
	if age <= ClamAVDBStaleMaxAge {
		return parsed, false, ""
	}
	hours := int(age.Hours())
	if hours >= 48 {
		return parsed, true, fmt.Sprintf("%dd old", hours/24)
	}
	return parsed, true, fmt.Sprintf("%dh old", hours)
}

// UpdateClamAVSignatures triggers a ClamAV signature database update.
func UpdateClamAVSignatures() (string, error) {
	return UpdateClamAVSignaturesStream(context.Background(), nil)
}

// UpdateClamAVSignaturesStream triggers a ClamAV signature database update with live streaming.
func UpdateClamAVSignaturesStream(ctx context.Context, onLine func(string)) (string, error) {
	if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "clamav-freshclam").Run() == nil {
		out, err := StreamCommand(ctx, nil, onLine, "systemctl", "restart", "clamav-freshclam")
		if err != nil {
			return out, err
		}
		time.Sleep(2 * time.Second)
		if verOut, vErr := exec.CommandContext(ctx, "clamdscan", "--version").CombinedOutput(); vErr == nil {
			msg := "Triggered clamav-freshclam service: " + strings.TrimSpace(string(verOut))
			if onLine != nil {
				onLine(msg)
			}
			return msg, nil
		}
		msg := "Triggered clamav-freshclam service."
		if onLine != nil {
			onLine(msg)
		}
		return msg, nil
	}
	return StreamCommand(ctx, nil, onLine, "freshclam", "--stdout")
}

// QuarantineFile moves a suspicious file into /var/lib/cairnwall/quarantine with 0600 permissions.
func QuarantineFile(srcPath, reason string) (*pb.QuarantineItem, error) {
	clean := filepath.Clean(srcPath)
	st, err := os.Stat(clean)
	if err != nil || st.IsDir() {
		return nil, fmt.Errorf("cannot quarantine %q: %v", clean, err)
	}
	if err := os.MkdirAll(QuarantineDir, 0o700); err != nil {
		return nil, err
	}

	sum, err := fileSHA256(clean)
	if err != nil {
		return nil, err
	}
	id := uuid.NewString()
	vaultPath := filepath.Join(QuarantineDir, id+".quar")
	if err := moveFile(clean, vaultPath); err != nil {
		return nil, err
	}
	_ = os.Chmod(vaultPath, 0o600)

	item := &pb.QuarantineItem{
		Id:            id,
		OriginalPath:  clean,
		VaultPath:     vaultPath,
		Sha256:        sum,
		SizeBytes:     uint64(st.Size()),
		Reason:        reason,
		QuarantinedAt: time.Now().UTC().Format(time.RFC3339),
	}
	metaBytes, _ := json.MarshalIndent(item, "", "  ")
	_ = os.WriteFile(filepath.Join(QuarantineDir, id+".json"), metaBytes, 0o600)
	return item, nil
}

func ListQuarantineItems() ([]*pb.QuarantineItem, error) {
	entries, err := os.ReadDir(QuarantineDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var items []*pb.QuarantineItem
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(QuarantineDir, e.Name()))
		if err != nil {
			continue
		}
		var item pb.QuarantineItem
		if json.Unmarshal(raw, &item) == nil {
			items = append(items, &item)
		}
	}
	return items, nil
}

func RestoreQuarantineItem(id string) error {
	metaPath := filepath.Join(QuarantineDir, filepath.Base(id)+".json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return err
	}
	var item pb.QuarantineItem
	if err := json.Unmarshal(raw, &item); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(item.OriginalPath), 0o755); err != nil {
		return err
	}
	if err := moveFile(item.VaultPath, item.OriginalPath); err != nil {
		return err
	}
	_ = os.Remove(metaPath)
	return nil
}

func DeleteQuarantineItem(id string) error {
	base := filepath.Base(id)
	_ = os.Remove(filepath.Join(QuarantineDir, base+".quar"))
	return os.Remove(filepath.Join(QuarantineDir, base+".json"))
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(src)
}
