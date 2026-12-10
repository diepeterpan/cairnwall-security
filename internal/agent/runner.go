package agent

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/google/uuid"
)

const (
	LogsBaseDir        = "/var/lib/cairnwall/logs"
	MaxLogsPerModule   = 20
	MinAvailRAMBytes   = 250 * 1024 * 1024 // 250 MB safety floor
)

type JobRecord struct {
	ID             string
	Module         string
	Status         string // "queued" | "running" | "done" | "cancelled" | "failed"
	StartedAt      time.Time
	FinishedAt     time.Time
	ErrorMessage   string
	LogArchivePath string
	LogSizeBytes   uint64
	LogSHA256      string
	Findings       []*pb.ScanFinding
	Force          bool

	mu          sync.Mutex
	lines       []string
	subscribers []chan string
	cancelFn    context.CancelFunc
	pgid        int
	scopeUnit   string
}

func (j *JobRecord) LogPeek(n int) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.lines) == 0 {
		return nil
	}
	if len(j.lines) <= n {
		return append([]string(nil), j.lines...)
	}
	return append([]string(nil), j.lines[len(j.lines)-n:]...)
}

func (j *JobRecord) appendLine(line string) {
	j.mu.Lock()
	j.lines = append(j.lines, line)
	subs := append([]chan string(nil), j.subscribers...)
	j.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- line:
		default:
		}
	}
}

func (j *JobRecord) finishSubs() {
	j.mu.Lock()
	for _, ch := range j.subscribers {
		close(ch)
	}
	j.subscribers = nil
	j.mu.Unlock()
}

type JobRunner struct {
	mu      sync.Mutex
	scanSem chan struct{} // global single heavy-scan lock
	jobs    map[string]*JobRecord
}

func NewJobRunner() *JobRunner {
	return &JobRunner{
		scanSem: make(chan struct{}, 1),
		jobs:    make(map[string]*JobRecord),
	}
}

func (r *JobRunner) ActiveJobs() []*pb.ActiveJobInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*pb.ActiveJobInfo
	now := time.Now().UTC()
	for _, j := range r.jobs {
		j.mu.Lock()
		st := j.Status
		mod := j.Module
		id := j.ID
		started := j.StartedAt
		j.mu.Unlock()
		if st == "queued" || st == "running" || st == "cancelling" {
			out = append(out, &pb.ActiveJobInfo{
				JobId:          id,
				Module:         mod,
				Status:         st,
				ElapsedSeconds: int64(now.Sub(started).Seconds()),
				LogPeek:        j.LogPeek(5),
			})
		}
	}
	return out
}

func (r *JobRunner) Start(module, configJSON, resourcePriority string) (string, error) {
	return r.StartWithOptions(module, configJSON, resourcePriority, false)
}

func (r *JobRunner) StartWithOptions(module, configJSON, resourcePriority string, force bool) (string, error) {
	switch module {
	case "yara", "rkhunter", "clamav", "lynis", "aide", "rkhunter_propupd", "docker_audit", "trivy", "trivy_update_db", "clamav_freshclam", "crowdsec_hub_update", "os_upgrade", "containers_check_updates":
	default:
		return "", fmt.Errorf("unsupported scan module: %s", module)
	}
	if active := r.ActiveJobs(); len(active) > 0 {
		return "", fmt.Errorf("another operation is already running (%s)", active[0].GetModule())
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &JobRecord{
		ID:        uuid.NewString(),
		Module:    module,
		Status:    "queued",
		StartedAt: time.Now().UTC(),
		Force:     force,
		cancelFn:  cancel,
	}
	r.mu.Lock()
	r.jobs[job.ID] = job
	r.mu.Unlock()

	go r.execute(ctx, job, configJSON, adapters.ResolvePriority(resourcePriority))
	return job.ID, nil
}

func (r *JobRunner) Get(jobID string) (*JobRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[jobID]
	return j, ok
}

func (r *JobRunner) Cancel(jobID string) bool {
	j, ok := r.Get(jobID)
	if !ok {
		return false
	}
	j.mu.Lock()
	if j.Status == "queued" || j.Status == "running" {
		j.Status = "cancelling"
	}
	cancel := j.cancelFn
	pgid := j.pgid
	scope := j.scopeUnit
	j.mu.Unlock()
	j.appendLine("Terminating scan (SIGTERM)...")

	if cancel != nil {
		cancel()
	}
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		go func(p int, sc string) {
			if sc != "" {
				_ = exec.Command("systemctl", "stop", sc).Run()
			}
			time.Sleep(3 * time.Second)
			_ = syscall.Kill(-p, syscall.SIGKILL)
		}(pgid, scope)
	}
	return true
}

func (r *JobRunner) execute(ctx context.Context, job *JobRecord, configJSON string, prio adapters.ResourcePriority) {
	defer job.finishSubs()

	// Global heavy-scan lock
	select {
	case r.scanSem <- struct{}{}:
		defer func() { <-r.scanSem }()
	case <-ctx.Done():
		job.Status = "cancelled"
		job.FinishedAt = time.Now().UTC()
		return
	}

	job.Status = "running"

	// Pre-flight RAM check
	_, avail := readMemInfo("/proc/meminfo")
	minRAM := uint64(MinAvailRAMBytes)
	switch job.Module {
	case "trivy_update_db":
		r.runMaintenanceJob(ctx, job, "Updating Trivy CVE database...", "Trivy CVE database updated.", 5*time.Minute, adapters.UpdateTrivyDBStream)
		return
	case "clamav_freshclam":
		r.runMaintenanceJob(ctx, job, "Updating ClamAV virus signatures (freshclam)...", "ClamAV virus signatures updated.", 5*time.Minute, adapters.UpdateClamAVSignaturesStream)
		return
	case "crowdsec_hub_update":
		r.runMaintenanceJob(ctx, job, "Updating CrowdSec Hub...", "CrowdSec Hub updated.", 3*time.Minute, adapters.UpdateCrowdSecHubStream)
		return
	case "os_upgrade":
		r.runMaintenanceJob(ctx, job, "Applying OS package updates (apt upgrade)...", "OS package updates applied.", 15*time.Minute, adapters.ApplyOSUpdatesStream)
		return
	case "containers_check_updates":
		r.runMaintenanceJob(ctx, job, "Checking container registry updates...", "Container registry check complete.", 8*time.Minute, adapters.CheckAllContainerRegistryUpdatesStream)
		return
	}

	if job.Module == "docker_audit" {
		job.appendLine(fmt.Sprintf("Applying resource priority: %s (CPU %s, nice %d)", prio.Label, prio.CPUQuota, prio.Nice))
		findings, rawSummary, dErr := adapters.RunDockerAudit()
		job.appendLine(rawSummary)
		if dErr != nil {
			job.Status = "failed"
			job.ErrorMessage = dErr.Error()
			job.FinishedAt = time.Now().UTC()
			return
		}
		job.Findings = findings
		if zipPath, size, sum, zErr := ArchiveJobLog(job.Module, job.ID, rawSummary); zErr == nil {
			job.LogArchivePath = zipPath
			job.LogSizeBytes = size
			job.LogSHA256 = sum
		}
		job.Status = "done"
		job.FinishedAt = time.Now().UTC()
		return
	}

	if job.Module == "trivy" {
		r.runTrivyBatchJob(ctx, job, configJSON, prio)
		return
	}

	if job.Module == "clamav" {
		minRAM = adapters.ClamAVMinFreeRAM
	}
	if avail > 0 && avail < minRAM {
		job.Status = "failed"
		job.ErrorMessage = fmt.Sprintf("Aborted safely: only %d MB RAM available (minimum %d MB required)", avail/(1024*1024), minRAM/(1024*1024))
		job.appendLine(job.ErrorMessage)
		job.FinishedAt = time.Now().UTC()
		return
	}

	if job.Module == "docker_audit" {
		job.appendLine(fmt.Sprintf("Applying resource priority: %s (CPU %s, nice %d)", prio.Label, prio.CPUQuota, prio.Nice))
		findings, rawSummary, dErr := adapters.RunDockerAudit()
		job.appendLine(rawSummary)
		if dErr != nil {
			job.Status = "failed"
			job.ErrorMessage = dErr.Error()
			job.FinishedAt = time.Now().UTC()
			return
		}
		job.Findings = findings
		if zipPath, size, sum, zErr := ArchiveJobLog(job.Module, job.ID, rawSummary); zErr == nil {
			job.LogArchivePath = zipPath
			job.LogSizeBytes = size
			job.LogSHA256 = sum
		}
		job.Status = "done"
		job.FinishedAt = time.Now().UTC()
		return
	}

	if job.Module == "trivy" {
		r.runTrivyBatchJob(ctx, job, configJSON, prio)
		return
	}

	if job.Module == "clamav" {
		_, dscanErr := exec.LookPath("clamdscan")
		_, scanErr := exec.LookPath("clamscan")
		if dscanErr != nil && scanErr != nil {
			job.Status = "failed"
			job.ErrorMessage = "ClamAV is not installed on this host — install it from Modules & Agent first"
			job.appendLine(job.ErrorMessage)
			job.FinishedAt = time.Now().UTC()
			return
		}
		clamCfg := adapters.ParseClamAVConfig(configJSON)
		if dscanErr == nil {
			job.appendLine(fmt.Sprintf("Waking clamav-daemon (MaxThreads=1, preset=%s, max=%dMB)...", clamCfg.Preset, clamCfg.MaxFileSizeMB))
			if err := adapters.StartClamDaemon(clamCfg); err != nil {
				job.Status = "failed"
				job.ErrorMessage = "Failed to start clamav-daemon: " + err.Error()
				job.appendLine(job.ErrorMessage)
				job.FinishedAt = time.Now().UTC()
				return
			}
			if clamCfg.WakeScanSleep {
				defer func() {
					job.appendLine("Stopping clamav-daemon to reclaim ~1 GB RAM (Wake-Scan-Sleep)...")
					adapters.StopClamDaemon()
				}()
			}
		} else {
			job.appendLine(fmt.Sprintf("Using standalone clamscan (preset=%s, max=%dMB)...", clamCfg.Preset, clamCfg.MaxFileSizeMB))
		}
		var activePaths []string
		for _, p := range clamCfg.ScanPaths {
			if _, err := os.Stat(p); err == nil {
				activePaths = append(activePaths, p)
			}
		}
		if len(activePaths) > 0 {
			job.appendLine("Scanning paths: " + strings.Join(activePaths, ", "))
		}
	}

	var rkLogPath string
	if job.Module == "rkhunter" || job.Module == "rkhunter_propupd" {
		rkLogPath = filepath.Join(os.TempDir(), fmt.Sprintf("cairnwall-rkhunter-%s.log", job.ID))
		defer os.Remove(rkLogPath)
	}

	cmdName, cmdArgs, err := buildScanCommand(job.Module, configJSON, rkLogPath)
	if err != nil {
		job.Status = "failed"
		job.ErrorMessage = err.Error()
		job.appendLine("ERROR: " + err.Error())
		job.FinishedAt = time.Now().UTC()
		return
	}

	job.appendLine(fmt.Sprintf("Applying resource priority: %s (CPU %s, nice %d)", prio.Label, prio.CPUQuota, prio.Nice))
	scopeUnit := "cairnwall-job-" + job.ID[:8] + ".scope"
	finalName, finalArgs, usedScope := wrapWithResourceGuardrails(cmdName, cmdArgs, prio, scopeUnit)
	cmd := exec.CommandContext(ctx, finalName, finalArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		job.Status = "failed"
		job.ErrorMessage = err.Error()
		job.appendLine("ERROR: " + err.Error())
		job.FinishedAt = time.Now().UTC()
		return
	}
	job.mu.Lock()
	if cmd.Process != nil {
		job.pgid = cmd.Process.Pid
	}
	if usedScope {
		job.scopeUnit = scopeUnit
	}
	job.mu.Unlock()

	var outBuf bytes.Buffer
	var bufMu sync.Mutex
	var wg sync.WaitGroup
	readPipe := func(rd io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(rd)
		for sc.Scan() {
			line := sc.Text()
			bufMu.Lock()
			outBuf.WriteString(line)
			outBuf.WriteByte('\n')
			bufMu.Unlock()
			job.appendLine(line)
		}
	}
	wg.Add(2)
	go readPipe(stdout)
	go readPipe(stderr)

	// Heartbeat / rkhunter.log tail so silent scans never look frozen in Live Log Peek.
	stopBeat := make(chan struct{})
	go func(mod string, started time.Time) {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		var lastRKLine string
		for {
			select {
			case <-stopBeat:
				return
			case <-ticker.C:
				elapsed := int(time.Since(started).Seconds())
				if mod == "rkhunter" || mod == "rkhunter_propupd" {
					tailPath := rkLogPath
					if tailPath == "" {
						tailPath = "/var/log/rkhunter.log"
					}
					if raw, rErr := os.ReadFile(tailPath); rErr == nil {
						lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
						if len(lines) > 0 {
							latest := strings.TrimSpace(lines[len(lines)-1])
							if latest != "" && latest != lastRKLine {
								lastRKLine = latest
								job.appendLine(fmt.Sprintf("[%ds] %s", elapsed, latest))
								continue
							}
						}
					}
				}
				job.appendLine(fmt.Sprintf("Still running %s (%ds elapsed)...", mod, elapsed))
			}
		}
	}(job.Module, job.StartedAt)

	wg.Wait()

	runErr := cmd.Wait()
	close(stopBeat)
	job.FinishedAt = time.Now().UTC()

	rawOutput := outBuf.String()
	var rkLogContent string
	if rkLogPath != "" {
		if rkRaw, rErr := os.ReadFile(rkLogPath); rErr == nil && len(bytes.TrimSpace(rkRaw)) > 0 {
			rkLogContent = string(rkRaw)
		}
	}

	switch job.Module {
	case "yara":
		job.Findings = adapters.ParseYARAOutput(rawOutput)
	case "rkhunter":
		combined := rawOutput
		if rkLogContent != "" {
			combined += "\n" + rkLogContent
		}
		parsed := adapters.ParseRkhunterOutput(combined)
		seenTarget := make(map[string]bool, len(parsed))
		for _, f := range parsed {
			if !seenTarget[f.Target] {
				seenTarget[f.Target] = true
				job.Findings = append(job.Findings, f)
			}
		}
	case "clamav":
		job.Findings = adapters.ParseClamAVOutput(rawOutput)
		if clamCfg := adapters.ParseClamAVConfig(configJSON); clamCfg.AutoQuarantine && len(job.Findings) > 0 {
			for _, f := range job.Findings {
				if item, qErr := adapters.QuarantineFile(f.Target, "[clamav] "+f.Title); qErr == nil {
					job.appendLine("Auto-quarantined infected file: " + f.Target + " -> " + item.VaultPath)
				} else {
					job.appendLine("Auto-quarantine failed for " + f.Target + ": " + qErr.Error())
				}
			}
		}
	case "lynis":
		if rep, rErr := os.ReadFile("/var/log/lynis-report.dat"); rErr == nil {
			_, job.Findings = adapters.ParseLynisReport(string(rep))
		}
	case "aide":
		job.Findings = adapters.ParseAIDEOutput(rawOutput)
	}

	archiveContent := rawOutput
	if rkLogContent != "" {
		if strings.TrimSpace(archiveContent) != "" {
			archiveContent += "\n--- Detailed rkhunter log ---\n"
		}
		archiveContent += rkLogContent
	}

	if zipPath, size, sum, zErr := ArchiveJobLog(job.Module, job.ID, archiveContent); zErr == nil {
		job.LogArchivePath = zipPath
		job.LogSizeBytes = size
		job.LogSHA256 = sum
	}

	if ctx.Err() != nil {
		job.Status = "cancelled"
		job.ErrorMessage = "Cancelled by operator"
		return
	}
	// Note: rkhunter exits 1 on warnings, aide exits 1-7 on file changes (bitmask: 1=added, 2=removed, 4=changed),
	// clamav exits 1 when malware is found (and 2 when skipping unsupported sockets/vanished files in /tmp);
	// treat those as done rather than scan failures.
	aideChangesExit := false
	rkhunterWarningsExit := false
	clamavBenignExit2 := false
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			if job.Module == "aide" && exitErr.ExitCode() >= 1 && exitErr.ExitCode() <= 7 {
				aideChangesExit = true
			} else if job.Module == "rkhunter" && exitErr.ExitCode() == 1 {
				rkhunterWarningsExit = true
			} else if job.Module == "clamav" && exitErr.ExitCode() == 2 &&
				strings.Contains(rawOutput, "SCAN SUMMARY") &&
				!strings.Contains(rawOutput, "ERROR: Can't connect to clamd") &&
				(strings.Contains(rawOutput, "Not supported file type") || strings.Contains(rawOutput, "No such file or directory")) {
				clamavBenignExit2 = true
			}
		}
	}
	findingsExitOK := aideChangesExit || rkhunterWarningsExit || clamavBenignExit2 || (len(job.Findings) > 0 && (job.Module == "rkhunter" || job.Module == "aide" || job.Module == "clamav"))
	if runErr != nil && !findingsExitOK {
		job.Status = "failed"
		job.ErrorMessage = runErr.Error()
		return
	}
	job.Status = "done"
}

func (r *JobRunner) runMaintenanceJob(ctx context.Context, job *JobRecord, startMsg, doneMsg string, timeout time.Duration, fn func(context.Context, func(string)) (string, error)) {
	job.appendLine(startMsg)
	upCtx, upCancel := context.WithTimeout(ctx, timeout)
	out, err := fn(upCtx, job.appendLine)
	upCancel()
	if zipPath, size, sum, zErr := ArchiveJobLog(job.Module, job.ID, out); zErr == nil {
		job.LogArchivePath = zipPath
		job.LogSizeBytes = size
		job.LogSHA256 = sum
	}
	if err != nil {
		if ctx.Err() != nil {
			job.Status = "cancelled"
			job.ErrorMessage = "Cancelled by operator"
		} else {
			job.Status = "failed"
			job.ErrorMessage = err.Error()
		}
		job.FinishedAt = time.Now().UTC()
		return
	}
	job.appendLine(doneMsg)
	job.Status = "done"
	job.FinishedAt = time.Now().UTC()
}

func (r *JobRunner) runTrivyBatchJob(ctx context.Context, job *JobRecord, configJSON string, prio adapters.ResourcePriority) {

	if _, err := exec.LookPath("trivy"); err != nil {
		job.Status = "failed"
		job.ErrorMessage = "Trivy is not installed on this host — install it from Modules & Agent first"
		job.appendLine(job.ErrorMessage)
		job.FinishedAt = time.Now().UTC()
		return
	}

	installed, items, err := adapters.InspectRunningDockerContainers()
	if !installed || err != nil {
		job.Status = "failed"
		if err != nil {
			job.ErrorMessage = err.Error()
		} else {
			job.ErrorMessage = "Docker CLI not installed on this host"
		}
		job.appendLine(job.ErrorMessage)
		job.FinishedAt = time.Now().UTC()
		return
	}

	cfg := adapters.ParseTrivyConfig(configJSON)
	st := adapters.LoadTrivyState(adapters.TrivyStatePath)
	dbUpdatedAt, _, _ := adapters.CheckTrivyDBAge()
	batch := adapters.SelectTrivyBatch(items, st, cfg, dbUpdatedAt, job.Force)
	job.appendLine(fmt.Sprintf("Applying resource priority: %s (CPU %s, nice %d)", prio.Label, prio.CPUQuota, prio.Nice))
	job.appendLine(fmt.Sprintf("Trivy batch (%s preset%s): %d of %d running container(s) selected", cfg.Preset, func() string {
		if job.Force {
			return ", forced"
		}
		return ""
	}(), len(batch), len(items)))

	if len(batch) == 0 {
		if len(items) == 0 {
			job.appendLine("No running containers to scan.")
		} else {
			job.appendLine("All running container images are unchanged since last scan and CVE DB update (0 selected). Use Force Rescan to override.")
		}
		job.Status = "done"
		job.FinishedAt = time.Now().UTC()
		return
	}

	_ = os.MkdirAll(adapters.TrivyCacheDir, 0o755)
	sevs := strings.Join(cfg.Severities, ",")
	if sevs == "" {
		sevs = "CRITICAL,HIGH"
	}

	var archiveBuf strings.Builder
	for idx, c := range batch {
		if ctx.Err() != nil {
			job.Status = "cancelled"
			job.ErrorMessage = "Cancelled by operator"
			job.FinishedAt = time.Now().UTC()
			return
		}
		img := c.GetImage()
		job.appendLine(fmt.Sprintf("[%d/%d] Scanning %s (%s)...", idx+1, len(batch), c.GetName(), img))
		args := []string{"--cache-dir", adapters.TrivyCacheDir, "image", "--format", "json", "--severity", sevs, "--quiet"}
		if cfg.IgnoreUnfixed {
			args = append(args, "--ignore-unfixed")
		}
		args = append(args, img)
		scopeUnit := fmt.Sprintf("cairnwall-trivy-%s-%d.scope", job.ID[:8], idx)
		finalName, finalArgs, _ := wrapWithResourceGuardrails("trivy", args, prio, scopeUnit)
		cmd := exec.CommandContext(ctx, finalName, finalArgs...)
		out, cErr := cmd.CombinedOutput()
		if cErr != nil && ctx.Err() != nil {
			job.Status = "cancelled"
			job.ErrorMessage = "Cancelled by operator"
			job.FinishedAt = time.Now().UTC()
			return
		}
		finding, summary, pErr := adapters.ParseTrivyJSON(img, out)
		if pErr != nil {
			msg := fmt.Sprintf("Trivy failed on %s: %v (%s)", img, cErr, strings.TrimSpace(string(out)))
			job.appendLine(msg)
			archiveBuf.WriteString(msg + "\n")
			continue
		}
		archiveBuf.WriteString(summary + "\n\n")
		now := time.Now().UTC().Format(time.RFC3339Nano)
		st.LastScanned[img] = now
		st.Images[img] = adapters.TrivyImageScanRecord{
			ImageID:     c.GetImageId(),
			DBUpdatedAt: dbUpdatedAt,
			ScannedAt:   now,
		}
		if finding != nil {
			if !c.GetCustomImage() {
				chkCtx, chkCancel := context.WithTimeout(ctx, 10*time.Second)
				avail, ok := adapters.CheckRemoteImageUpdate(chkCtx, img)
				chkCancel()
				if ok {
					st.RemoteUpdates[img] = adapters.RemoteUpdateStatus{
						UpdateAvailable: avail,
						CheckedAt:       time.Now().UTC().Format(time.RFC3339),
					}
					if avail {
						finding.Detail += fmt.Sprintf("\nUpdate Available Upstream: A newer image digest is published for %s — pull & recreate container.", img)
						job.appendLine("  -> Update available upstream")
					} else {
						finding.Detail += fmt.Sprintf("\nAwaiting Upstream Rebuild: No newer image digest published for %s yet.", img)
					}
				}
			}
			job.Findings = append(job.Findings, finding)
			job.appendLine("  -> " + finding.Title)
		} else {
			job.Findings = append(job.Findings, &pb.ScanFinding{
				RuleId: "trivy_batch_clean",
				Target: img,
			})
			job.appendLine("  -> 0 Critical/High CVEs")
		}
	}
	_ = adapters.SaveTrivyState(adapters.TrivyStatePath, st)
	if zipPath, size, sum, zErr := ArchiveJobLog(job.Module, job.ID, archiveBuf.String()); zErr == nil {
		job.LogArchivePath = zipPath
		job.LogSizeBytes = size
		job.LogSHA256 = sum
	}
	job.Status = "done"
	job.FinishedAt = time.Now().UTC()
}

func buildScanCommand(module, configJSON, rkLogPath string) (string, []string, error) {
	switch module {
	case "yara":
		cfg := adapters.ParseYARAConfig(configJSON)
		rulePath, err := adapters.EnsureStarterYARARules()
		if err != nil {
			return "", nil, err
		}
		maxBytes := int64(cfg.MaxFileSizeMB) * 1024 * 1024
		var paths []string
		for _, p := range cfg.ScanPaths {
			if _, err := os.Stat(p); err == nil {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 {
			return "", nil, fmt.Errorf("no configured YARA scan paths exist on host")
		}
		script := `rules="$1"; skip="$2"; tout="$3"; shift 3; rc=0; for p in "$@"; do echo "Scanning $p..."; yara -r "--skip-larger=$skip" "--timeout=$tout" "$rules" "$p" || rc=$?; done; echo "YARA scan complete (exit code $rc)."; exit $rc`
		args := append([]string{"-c", script, "_", rulePath, fmt.Sprintf("%d", maxBytes), fmt.Sprintf("%d", cfg.TimeoutSeconds)}, paths...)
		return "sh", args, nil

	case "rkhunter":
		cfg := adapters.ParseRkhunterConfig(configJSON)
		args := []string{"--check", "--nocolors"}
		if rkLogPath != "" {
			args = append(args, "--logfile", rkLogPath)
		}
		if cfg.SkipKeypress {
			args = append(args, "--sk")
		}
		if cfg.ReportWarningsOnly {
			args = append(args, "--rwo")
		}
		return "rkhunter", args, nil

	case "clamav":
		cfg := adapters.ParseClamAVConfig(configJSON)
		if _, err := exec.LookPath("clamdscan"); err == nil {
			args := []string{"--infected", "--multiscan", "--fdpass"}
			for _, p := range cfg.ScanPaths {
				if _, err := os.Stat(p); err == nil {
					args = append(args, p)
				}
			}
			return "clamdscan", args, nil
		}
		args := []string{"-r", "--infected", fmt.Sprintf("--max-filesize=%dM", cfg.MaxFileSizeMB), fmt.Sprintf("--max-scansize=%dM", cfg.MaxFileSizeMB*2)}
		for _, p := range cfg.ScanPaths {
			if _, err := os.Stat(p); err == nil {
				args = append(args, p)
			}
		}
		return "clamscan", args, nil

	case "lynis":
		return "lynis", []string{"audit", "system", "--quick", "--no-colors"}, nil

	case "aide":
		cfg := adapters.ParseAIDEConfig(configJSON)
		_ = adapters.EnsureAIDEConfig(cfg)
		return "aide", []string{"--check", "-c", "/etc/aide/aide.conf"}, nil

	case "rkhunter_propupd":
		args := []string{"--propupd", "--sk", "--nocolors"}
		if rkLogPath != "" {
			args = append(args, "--logfile", rkLogPath)
		}
		return "rkhunter", args, nil
	}
	return "", nil, fmt.Errorf("unknown module %s", module)
}

func wrapWithResourceGuardrails(name string, args []string, prio adapters.ResourcePriority, scopeUnit string) (string, []string, bool) {
	if _, err := exec.LookPath("systemd-run"); err == nil {
		wrapped := []string{
			"--scope", "--quiet",
			"--unit=" + scopeUnit,
			"-p", "MemoryMax=512M",
			"-p", "CPUQuota=" + prio.CPUQuota,
			"-p", fmt.Sprintf("IOWeight=%d", prio.IOWeight),
			"nice", "-n", adapters.FormatNiceArg(prio),
			"ionice", "-c", prio.IoniceClass,
			name,
		}
		return "systemd-run", append(wrapped, args...), true
	}
	if _, err := exec.LookPath("nice"); err == nil {
		return "nice", append([]string{"-n", adapters.FormatNiceArg(prio), name}, args...), false
	}
	return name, args, false
}

func ArchiveJobLog(module, jobID, content string) (string, uint64, string, error) {
	dir := filepath.Join(LogsBaseDir, module)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", 0, "", err
	}
	ts := time.Now().UTC().Format("20060102-150405")
	zipPath := filepath.Join(dir, fmt.Sprintf("%s-%s.zip", ts, jobID[:8]))

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create(fmt.Sprintf("%s-%s.log", module, jobID))
	if err != nil {
		return "", 0, "", err
	}
	_, _ = fw.Write([]byte(content))
	if err := zw.Close(); err != nil {
		return "", 0, "", err
	}

	zipBytes := buf.Bytes()
	if err := os.WriteFile(zipPath, zipBytes, 0o640); err != nil {
		return "", 0, "", err
	}
	sum := sha256.Sum256(zipBytes)
	pruneOldArchives(dir, MaxLogsPerModule)
	return zipPath, uint64(len(zipBytes)), hex.EncodeToString(sum[:]), nil
}

func pruneOldArchives(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".zip") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for i := 0; i < len(files)-keep; i++ {
		_ = os.Remove(filepath.Join(dir, files[i]))
	}
}
