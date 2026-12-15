package main

import (
	"os"
	"strings"
	"testing"
)

// install.sh embeds the systemd unit (so a curl|sh install never fetches an
// unverified unit file); this keeps that copy identical to
// deploy/gateshell-agent.service, which is the one people read and review.
func TestInstallerEmbedsCurrentSystemdUnit(t *testing.T) {
	unit, err := os.ReadFile("../../deploy/gateshell-agent.service")
	if err != nil {
		t.Fatalf("reading unit: %v", err)
	}
	script, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatalf("reading install.sh: %v", err)
	}
	const start = "cat >\"$SERVICE_FILE\" <<'GATESHELL_UNIT'\n"
	const end = "GATESHELL_UNIT\n"
	s := string(script)
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("install.sh no longer embeds the unit via the GATESHELL_UNIT heredoc")
	}
	body := s[i+len(start):]
	j := strings.Index(body, "\n"+end)
	if j < 0 {
		t.Fatal("unterminated GATESHELL_UNIT heredoc in install.sh")
	}
	if embedded := body[:j+1]; embedded != string(unit) {
		t.Fatal("install.sh's embedded unit differs from deploy/gateshell-agent.service; update both together")
	}
}
