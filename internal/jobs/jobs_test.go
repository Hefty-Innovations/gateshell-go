package jobs

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func run(t *testing.T, dir, name string, argv ...string) int {
	t.Helper()
	code, err := Run(dir, name, argv, nil, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestRunKeepsTheExitStatusAndRecordsTheLatestRun(t *testing.T) {
	dir := t.TempDir()
	if code := run(t, dir, "backup", "sh", "-c", "exit 3"); code != 3 {
		t.Fatalf("code = %d", code)
	}
	reports, err := Read(dir)
	if err != nil || len(reports) != 1 || reports[0].ExitCode != 3 {
		t.Fatalf("%v %v", reports, err)
	}
	run(t, dir, "backup", "true")
	reports, _ = Read(dir)
	if len(reports) != 1 || reports[0].ExitCode != 0 {
		t.Fatalf("%v", reports)
	}
}

func TestAMissingDirectoryNeverFailsTheJob(t *testing.T) {
	if code := run(t, filepath.Join(t.TempDir(), "absent"), "j", "true"); code != 0 {
		t.Fatalf("code = %d", code)
	}
}

func TestSignalsAndMissingCommands(t *testing.T) {
	dir := t.TempDir()
	if code := run(t, dir, "killed", "sh", "-c", "kill -TERM $$"); code != 143 {
		t.Fatalf("signal: %d", code)
	}
	if code := run(t, dir, "gone", "/no/such/program"); code != 127 {
		t.Fatalf("missing: %d", code)
	}
}

func TestNamesCannotEscapeTheDirectory(t *testing.T) {
	for _, name := range []string{"", "../x", "a/b", ".hidden", "a b"} {
		if _, err := Run(t.TempDir(), name, []string{"true"}, nil, io.Discard, io.Discard); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestReadIgnoresPlantedFiles(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret.json")
	os.WriteFile(secret, []byte(`{"name":"stolen","finished":"2026-01-01T00:00:00Z"}`), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "junk.json"), []byte("not json"), 0o644)
	os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"name":"../x","finished":"2026-01-01T00:00:00Z"}`), 0o644)
	if reports, err := Read(dir); err != nil || len(reports) != 0 {
		t.Fatalf("%v %v", reports, err)
	}
}
