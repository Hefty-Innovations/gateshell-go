package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTOML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFileTOML(t *testing.T) {
	cfg, err := loadFile(writeTOML(t, "server_name = \"web-1\"\npoll_interval = \"45s\"\nlisten_addr = \"127.0.0.1:9000\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "web-1" || cfg.PollInterval != 45*time.Second || cfg.ListenAddr != "127.0.0.1:9000" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadFileTOMLRejectsUnknownKeys(t *testing.T) {
	// A typo, or alert rules (JSON only), must not be silently ignored.
	if _, err := loadFile(writeTOML(t, "pol_interval = \"45s\"\n")); err == nil {
		t.Fatal("expected an error")
	}
}
