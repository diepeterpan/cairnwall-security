package agent_test

import (
	"testing"
	"time"

	"github.com/diepeterpan/cairnwall/internal/agent"
)

func TestClassifyAuthLine(t *testing.T) {
	ts := time.Date(2026, 12, 6, 7, 0, 0, 0, time.UTC)

	ev, ok := agent.ClassifyAuthLine(ts, "sshd", "Accepted publickey for alice from 192.168.1.50 port 51234 ssh2")
	if !ok || ev.EventType != "ssh_accepted" || ev.Username != "alice" || ev.SourceIP != "192.168.1.50" {
		t.Fatalf("unexpected ssh_accepted parse: ok=%v ev=%+v", ok, ev)
	}

	ev, ok = agent.ClassifyAuthLine(ts, "sshd", "Failed password for invalid user admin from 203.0.113.10 port 44123 ssh2")
	if !ok || ev.EventType != "ssh_failed" || ev.Username != "admin" || ev.SourceIP != "203.0.113.10" {
		t.Fatalf("unexpected ssh_failed parse: ok=%v ev=%+v", ok, ev)
	}

	ev, ok = agent.ClassifyAuthLine(ts, "sudo", "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")
	if !ok || ev.EventType != "sudo_command" || ev.Username != "alice" {
		t.Fatalf("unexpected sudo_command parse: ok=%v ev=%+v", ok, ev)
	}
}
