package collector

import (
	"testing"
	"time"
)

func TestCommandOutputStopsAHungTool(t *testing.T) {
	old := commandTimeout
	commandTimeout = 100 * time.Millisecond
	defer func() { commandTimeout = old }()

	start := time.Now()
	// The shell's child holds the output pipe open after the shell is killed.
	if _, err := commandOutput("sh", "-c", "sleep 30; echo late"); err == nil {
		t.Fatal("expected an error from the deadline")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}
