package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type ParsedAuthEvent struct {
	Timestamp time.Time
	Source    string
	EventType string
	Username  string
	SourceIP  string
	Summary   string
}

var (
	reSSHAccepted = regexp.MustCompile(`Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)`)
	reSSHFailed   = regexp.MustCompile(`Failed\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)`)
	reSudoCmd     = regexp.MustCompile(`^\s*(\S+)\s*:\s*.*COMMAND=(.+)$`)
	reSudoFail    = regexp.MustCompile(`authentication failure.*user=(\S+)`)
)

// ReadAuthTimeline reads recent SSH and sudo events from journalctl (preferred)
// and falls back to /var/log/auth.log if journald is unavailable.
func ReadAuthTimeline(limit int) ([]ParsedAuthEvent, string) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if events, ok := readFromJournald(limit); ok {
		return events, "journald"
	}
	return readFromAuthLog("/var/log/auth.log", limit), "auth.log"
}

func readFromJournald(limit int) ([]ParsedAuthEvent, bool) {
	cmd := exec.Command("journalctl", "-n", "300", "--no-pager", "-o", "json", "-t", "sshd", "-t", "sudo")
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	var events []ParsedAuthEvent
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		var row struct {
			Msg       string `json:"MESSAGE"`
			SyslogID  string `json:"SYSLOG_IDENTIFIER"`
			Timestamp string `json:"__REALTIME_TIMESTAMP"`
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			continue
		}
		ts := time.Now().UTC()
		if row.Timestamp != "" {
			// microseconds since epoch
			if us, err := parseUint64(row.Timestamp); err == nil {
				ts = time.UnixMicro(int64(us)).UTC()
			}
		}
		if ev, ok := ClassifyAuthLine(ts, row.SyslogID, row.Msg); ok {
			events = append(events, ev)
		}
	}
	// reverse to newest-first and cap
	reverseEvents(events)
	if len(events) > limit {
		events = events[:limit]
	}
	return events, true
}

func readFromAuthLog(path string, limit int) []ParsedAuthEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var events []ParsedAuthEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		src := "auth"
		if strings.Contains(line, "sshd") {
			src = "sshd"
		} else if strings.Contains(line, "sudo") {
			src = "sudo"
		} else {
			continue
		}
		if ev, ok := ClassifyAuthLine(time.Now().UTC(), src, line); ok {
			events = append(events, ev)
		}
	}
	reverseEvents(events)
	if len(events) > limit {
		events = events[:limit]
	}
	return events
}

// ClassifyAuthLine parses a single sshd or sudo log message into a structured AuthEvent.
func ClassifyAuthLine(ts time.Time, source, msg string) (ParsedAuthEvent, bool) {
	if m := reSSHAccepted.FindStringSubmatch(msg); len(m) == 3 {
		return ParsedAuthEvent{
			Timestamp: ts,
			Source:    "sshd",
			EventType: "ssh_accepted",
			Username:  m[1],
			SourceIP:  m[2],
			Summary:   "SSH login accepted",
		}, true
	}
	if m := reSSHFailed.FindStringSubmatch(msg); len(m) == 3 {
		return ParsedAuthEvent{
			Timestamp: ts,
			Source:    "sshd",
			EventType: "ssh_failed",
			Username:  m[1],
			SourceIP:  m[2],
			Summary:   "SSH authentication failed",
		}, true
	}
	if source == "sudo" {
		if m := reSudoCmd.FindStringSubmatch(msg); len(m) == 3 {
			return ParsedAuthEvent{
				Timestamp: ts,
				Source:    "sudo",
				EventType: "sudo_command",
				Username:  m[1],
				Summary:   strings.TrimSpace(m[2]),
			}, true
		}
		if m := reSudoFail.FindStringSubmatch(msg); len(m) == 2 {
			return ParsedAuthEvent{
				Timestamp: ts,
				Source:    "sudo",
				EventType: "sudo_failed",
				Username:  m[1],
				Summary:   "sudo authentication failure",
			}, true
		}
	}
	return ParsedAuthEvent{}, false
}

func reverseEvents(s []ParsedAuthEvent) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

func parseUint64(s string) (uint64, error) {
	var n uint64
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, os.ErrInvalid
		}
		n = n*10 + uint64(r-'0')
	}
	return n, nil
}
