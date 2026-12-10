package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const (
	TrivyCacheDir   = "/var/lib/cairnwall/trivy-cache"
	TrivyStatePath  = "/var/lib/cairnwall/trivy_state.json"
	TrivyDBMaxAge   = 48 * time.Hour
	trivyMetaSubdir = "db/metadata.json"
)

type TrivyImageScanRecord struct {
	ImageID     string `json:"image_id"`
	DBUpdatedAt string `json:"db_updated_at"`
	ScannedAt   string `json:"scanned_at"`
}

type RemoteUpdateStatus struct {
	UpdateAvailable bool   `json:"update_available"`
	CheckedAt       string `json:"checked_at"`
}

type TrivyState struct {
	LastScanned   map[string]string               `json:"last_scanned,omitempty"` // legacy imageName -> RFC3339
	Images        map[string]TrivyImageScanRecord `json:"images"`                 // imageName -> detailed record
	RemoteUpdates map[string]RemoteUpdateStatus   `json:"remote_updates,omitempty"`
}

func LoadTrivyState(path string) TrivyState {
	st := TrivyState{
		LastScanned:   map[string]string{},
		Images:        map[string]TrivyImageScanRecord{},
		RemoteUpdates: map[string]RemoteUpdateStatus{},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	if st.LastScanned == nil {
		st.LastScanned = map[string]string{}
	}
	if st.Images == nil {
		st.Images = map[string]TrivyImageScanRecord{}
	}
	if st.RemoteUpdates == nil {
		st.RemoteUpdates = map[string]RemoteUpdateStatus{}
	}
	return st
}

// LastRecordForImage returns the latest scan record for an image, falling back to legacy LastScanned.
func LastRecordForImage(st TrivyState, img string) (TrivyImageScanRecord, bool) {
	if rec, ok := st.Images[img]; ok && rec.ScannedAt != "" {
		return rec, true
	}
	if ts := st.LastScanned[img]; ts != "" {
		return TrivyImageScanRecord{ScannedAt: ts}, true
	}
	return TrivyImageScanRecord{}, false
}

// IsImageUnchanged returns true when both the running container's ImageId and the Trivy CVE DB
// timestamp match the last scan record for that image.
func IsImageUnchanged(c *pb.ContainerPostureItem, st TrivyState, dbUpdatedAt string) bool {
	rec, ok := LastRecordForImage(st, c.GetImage())
	if !ok {
		return false
	}
	if rec.ImageID == "" || c.GetImageId() == "" || rec.ImageID != c.GetImageId() {
		return false
	}
	if dbUpdatedAt == "" || rec.DBUpdatedAt == "" || rec.DBUpdatedAt != dbUpdatedAt {
		return false
	}
	return true
}

func SaveTrivyState(path string, st TrivyState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// CheckTrivyDBAge checks Trivy's metadata.json UpdatedAt timestamp (>48h or missing).
func CheckTrivyDBAge() (string, bool, string) {
	if _, err := exec.LookPath("trivy"); err != nil {
		return "", false, ""
	}
	metaPath := filepath.Join(TrivyCacheDir, trivyMetaSubdir)
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return "", true, "never downloaded"
	}
	var meta struct {
		UpdatedAt string `json:"UpdatedAt"`
	}
	if json.Unmarshal(raw, &meta) != nil || meta.UpdatedAt == "" {
		return "", true, "unknown age"
	}
	parsed, pErr := time.Parse(time.RFC3339Nano, meta.UpdatedAt)
	if pErr != nil {
		parsed, pErr = time.Parse(time.RFC3339, meta.UpdatedAt)
	}
	if pErr != nil {
		return meta.UpdatedAt, true, "unknown age"
	}
	age := time.Since(parsed)
	if age <= TrivyDBMaxAge {
		return parsed.UTC().Format(time.RFC3339), false, ""
	}
	hours := int(age.Hours())
	if hours >= 48 {
		return parsed.UTC().Format(time.RFC3339), true, fmt.Sprintf("%dd old", hours/24)
	}
	return parsed.UTC().Format(time.RFC3339), true, fmt.Sprintf("%dh old", hours)
}

// UpdateTrivyDB downloads the latest Trivy vulnerability DB into TrivyCacheDir.
func UpdateTrivyDB(ctx context.Context) (string, error) {
	return UpdateTrivyDBStream(ctx, nil)
}

// UpdateTrivyDBStream downloads the latest Trivy vulnerability DB with live line streaming and --no-progress.
func UpdateTrivyDBStream(ctx context.Context, onLine func(string)) (string, error) {
	if err := os.MkdirAll(TrivyCacheDir, 0o755); err != nil {
		return "", err
	}
	return StreamCommand(ctx, nil, onLine, "trivy", "--cache-dir", TrivyCacheDir, "image", "--download-db-only", "--no-progress")
}

// SelectTrivyBatch orders running containers by custom/local first, then never-scanned /
// image-changed / least-recently-scanned, then oldest-created, deduplicating identical images
// up to batchSize. Unless force is true, images whose ImageId and Trivy DB timestamp are
// unchanged since their last scan are excluded.
func SelectTrivyBatch(items []*pb.ContainerPostureItem, st TrivyState, cfg TrivyConfig, dbUpdatedAt string, force bool) []*pb.ContainerPostureItem {
	if len(items) == 0 {
		return nil
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 3
	}
	candidates := make([]*pb.ContainerPostureItem, 0, len(items))
	for _, item := range items {
		if !force && IsImageUnchanged(item, st, dbUpdatedAt) {
			continue
		}
		candidates = append(candidates, item)
	}
	if len(candidates) == 0 {
		return nil
	}

	lastTime := func(img string) time.Time {
		rec, ok := LastRecordForImage(st, img)
		if !ok || rec.ScannedAt == "" {
			return time.Time{}
		}
		if t, err := time.Parse(time.RFC3339Nano, rec.ScannedAt); err == nil {
			return t
		}
		if t, err := time.Parse(time.RFC3339, rec.ScannedAt); err == nil {
			return t
		}
		return time.Time{}
	}

	isChanged := func(c *pb.ContainerPostureItem) bool {
		rec, ok := LastRecordForImage(st, c.GetImage())
		if !ok {
			return true
		}
		return rec.ImageID != "" && c.GetImageId() != "" && rec.ImageID != c.GetImageId()
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if cfg.PrioritizeCustom && a.GetCustomImage() != b.GetCustomImage() {
			return a.GetCustomImage()
		}
		ca, cb := isChanged(a), isChanged(b)
		if ca != cb {
			return ca // never-scanned or image-changed first
		}
		ta, tb := lastTime(a.GetImage()), lastTime(b.GetImage())
		if !ta.Equal(tb) {
			return ta.Before(tb) // zero (never scanned) comes first, then oldest scanned
		}
		return a.GetCreatedAt() < b.GetCreatedAt() // oldest container first
	})

	seenImg := map[string]bool{}
	var batch []*pb.ContainerPostureItem
	for _, c := range candidates {
		key := c.GetImageId()
		if key == "" {
			key = c.GetImage()
		}
		if seenImg[key] {
			continue
		}
		seenImg[key] = true
		batch = append(batch, c)
		if len(batch) >= batchSize {
			break
		}
	}
	return batch
}

// LocalTagImageIDs returns a map of "repo:tag" -> full image ID for local Docker images.
func LocalTagImageIDs(ctx context.Context) map[string]string {
	outMap := map[string]string{}
	out, err := exec.CommandContext(ctx, "docker", "images", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}").Output()
	if err != nil {
		return outMap
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
		if len(parts) != 2 {
			continue
		}
		tag, id := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if tag != "" && !strings.Contains(tag, "<none>") && id != "" {
			outMap[tag] = id
		}
	}
	return outMap
}

// parseImageRef splits an image reference into (registry, repo, tag).
func parseImageRef(image string) (string, string, string) {
	ref := image
	if idx := strings.Index(ref, "@"); idx >= 0 {
		ref = ref[:idx]
	}
	tag := "latest"
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		tag = ref[lastColon+1:]
		ref = ref[:lastColon]
	}
	parts := strings.SplitN(ref, "/", 2)
	registry := "registry-1.docker.io"
	repo := ref
	if len(parts) == 2 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || parts[0] == "localhost") {
		registry = parts[0]
		if registry == "docker.io" {
			registry = "registry-1.docker.io"
		}
		repo = parts[1]
	}
	if registry == "registry-1.docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return registry, repo, tag
}

func parseBearerChallenge(hdr string) (string, string, string) {
	if !strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return "", "", ""
	}
	rest := hdr[7:]
	var realm, service, scope string
	for _, part := range strings.Split(rest, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
		switch k {
		case "realm":
			realm = v
		case "service":
			service = v
		case "scope":
			scope = v
		}
	}
	return realm, service, scope
}

// checkRegistryDigestHTTP fetches the remote Docker-Content-Digest via a single Registry v2 HEAD request.
func checkRegistryDigestHTTP(ctx context.Context, image string) (string, bool) {
	registry, repo, tag := parseImageRef(image)
	manifestURL := fmt.Sprintf("https://%s/v2/%s/manifests/%s", registry, repo, tag)
	accept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")

	client := &http.Client{Timeout: 8 * time.Second}
	doHead := func(token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, manifestURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return client.Do(req)
	}

	resp, err := doHead("")
	if err != nil {
		return "", false
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		realm, service, scope := parseBearerChallenge(resp.Header.Get("WWW-Authenticate"))
		if realm == "" {
			return "", false
		}
		tokReq, err := http.NewRequestWithContext(ctx, http.MethodGet, realm, nil)
		if err != nil {
			return "", false
		}
		q := tokReq.URL.Query()
		if service != "" {
			q.Set("service", service)
		}
		if scope != "" {
			q.Set("scope", scope)
		}
		tokReq.URL.RawQuery = q.Encode()
		tokResp, err := client.Do(tokReq)
		if err != nil {
			return "", false
		}
		var tokBody struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(tokResp.Body).Decode(&tokBody)
		_ = tokResp.Body.Close()
		tok := tokBody.Token
		if tok == "" {
			tok = tokBody.AccessToken
		}
		if tok == "" {
			return "", false
		}
		resp, err = doHead(tok)
		if err != nil {
			return "", false
		}
		_ = resp.Body.Close()
	}

	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	digest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
	return digest, digest != ""
}

// CheckRemoteImageUpdate compares local RepoDigests against the remote registry digest
// (fast Registry v2 HEAD first, falling back to `docker manifest inspect -v`).
func CheckRemoteImageUpdate(ctx context.Context, image string) (bool, bool) {
	if image == "" || strings.HasPrefix(image, "sha256:") {
		return false, false
	}
	// 1. Read local RepoDigests
	localOut, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image).Output()
	if err != nil {
		return false, false
	}
	var repoDigests []string
	if json.Unmarshal(localOut, &repoDigests) != nil || len(repoDigests) == 0 {
		return false, false
	}
	localDigests := map[string]bool{}
	for _, rd := range repoDigests {
		if idx := strings.LastIndex(rd, "@"); idx >= 0 {
			localDigests[rd[idx+1:]] = true
		}
	}
	if len(localDigests) == 0 {
		return false, false
	}

	// 2. Fast Registry v2 HEAD check (returns top-level index digest matching RepoDigests)
	if remoteDigest, ok := checkRegistryDigestHTTP(ctx, image); ok {
		return !localDigests[remoteDigest], true
	}

	// 3. Fallback: `docker manifest inspect -v` (for private/authenticated registries)
	manOut, err := exec.CommandContext(ctx, "docker", "manifest", "inspect", "-v", image).Output()
	if err != nil {
		return false, false
	}
	// Output can be a JSON object or JSON array of platform descriptors
	var single struct {
		Descriptor struct {
			Digest string `json:"digest"`
		} `json:"Descriptor"`
	}
	if json.Unmarshal(manOut, &single) == nil && single.Descriptor.Digest != "" {
		return !localDigests[single.Descriptor.Digest], true
	}
	var multi []struct {
		Descriptor struct {
			Digest string `json:"digest"`
		} `json:"Descriptor"`
	}
	if json.Unmarshal(manOut, &multi) == nil && len(multi) > 0 {
		for _, m := range multi {
			if m.Descriptor.Digest != "" && localDigests[m.Descriptor.Digest] {
				return false, true
			}
		}
		return true, true
	}
	return false, false
}

// CheckAllContainerRegistryUpdates checks remote registry digests for all running
// non-custom Docker containers and persists the result into TrivyStatePath.
func CheckAllContainerRegistryUpdates(ctx context.Context) (string, error) {
	return CheckAllContainerRegistryUpdatesStream(ctx, nil)
}

// CheckAllContainerRegistryUpdatesStream checks remote registry digests with live
// line-by-line progress reporting via onLine.
func CheckAllContainerRegistryUpdatesStream(ctx context.Context, onLine func(string)) (string, error) {
	emit := func(lines *[]string, msg string) {
		*lines = append(*lines, msg)
		if onLine != nil {
			onLine(msg)
		}
	}
	installed, items, err := InspectRunningDockerContainers()
	if err != nil {
		return "", err
	}
	if !installed {
		msg := "Docker CLI not installed on this host."
		if onLine != nil {
			onLine(msg)
		}
		return msg, nil
	}

	var uniqueImgs []string
	seen := map[string]bool{}
	for _, c := range items {
		img := c.GetImage()
		if c.GetCustomImage() || img == "" || seen[img] {
			continue
		}
		seen[img] = true
		uniqueImgs = append(uniqueImgs, img)
	}

	var lines []string
	if len(uniqueImgs) == 0 {
		emit(&lines, "No public container images to check.")
		return strings.Join(lines, "\n"), nil
	}

	emit(&lines, fmt.Sprintf("Found %d unique public image(s) to check...", len(uniqueImgs)))
	st := LoadTrivyState(TrivyStatePath)
	now := time.Now().UTC().Format(time.RFC3339)
	updatesFound := 0

	for idx, img := range uniqueImgs {
		if ctx.Err() != nil {
			return strings.Join(lines, "\n"), ctx.Err()
		}
		emit(&lines, fmt.Sprintf("[%d/%d] Checking %s...", idx+1, len(uniqueImgs), img))
		imgCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		avail, ok := CheckRemoteImageUpdate(imgCtx, img)
		cancel()
		if ok {
			st.RemoteUpdates[img] = RemoteUpdateStatus{
				UpdateAvailable: avail,
				CheckedAt:       now,
			}
			if avail {
				updatesFound++
				emit(&lines, fmt.Sprintf("[%d/%d] %s: update available", idx+1, len(uniqueImgs), img))
			} else {
				emit(&lines, fmt.Sprintf("[%d/%d] %s: up to date", idx+1, len(uniqueImgs), img))
			}
		} else {
			emit(&lines, fmt.Sprintf("[%d/%d] %s: registry check skipped/unavailable", idx+1, len(uniqueImgs), img))
		}
	}
	_ = SaveTrivyState(TrivyStatePath, st)
	emit(&lines, fmt.Sprintf("Checked %d image(s); %d update(s) available.", len(uniqueImgs), updatesFound))
	return strings.Join(lines, "\n"), nil
}

// ParseTrivyJSON parses `trivy image --format json` output for one image into
// a single grouped ScanFinding (when 1+ matching CVEs exist) + detailed text log.
func ParseTrivyJSON(imageName string, raw []byte) (*pb.ScanFinding, string, error) {
	var rep struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, "", err
	}

	var critCnt, highCnt int
	var samples []string
	var logLines []string
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			sev := strings.ToUpper(v.Severity)
			if sev == "CRITICAL" {
				critCnt++
			} else if sev == "HIGH" {
				highCnt++
			} else {
				continue
			}
			fix := v.FixedVersion
			if fix == "" {
				fix = "no fix yet"
			}
			line := fmt.Sprintf("[%s] %s (%s %s -> %s)", sev, v.VulnerabilityID, v.PkgName, v.InstalledVersion, fix)
			logLines = append(logLines, line)
			if len(samples) < 5 {
				if v.FixedVersion != "" {
					samples = append(samples, fmt.Sprintf("%s (%s -> %s)", v.VulnerabilityID, v.PkgName, v.FixedVersion))
				} else {
					samples = append(samples, fmt.Sprintf("%s (%s)", v.VulnerabilityID, v.PkgName))
				}
			}
		}
	}
	total := critCnt + highCnt
	if total == 0 {
		return nil, fmt.Sprintf("Image %s: 0 Critical/High CVEs.", imageName), nil
	}
	highest := "high"
	if critCnt > 0 {
		highest = "critical"
	}
	finding := &pb.ScanFinding{
		RuleId:   "trivy_image_cves",
		Severity: highest,
		Title:    fmt.Sprintf("Container Image CVEs: %s (%d Critical, %d High)", imageName, critCnt, highCnt),
		Target:   imageName,
		Detail:   fmt.Sprintf("Top CVEs: %s. Pull updated image or recreate container.", strings.Join(samples, ", ")),
	}
	summary := fmt.Sprintf("Image %s: %d Critical, %d High CVEs\n%s", imageName, critCnt, highCnt, strings.Join(logLines, "\n"))
	return finding, summary, nil
}
