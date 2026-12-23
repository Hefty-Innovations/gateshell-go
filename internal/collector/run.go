package collector

import (
	"context"
	"os/exec"
	"time"
)

// commandTimeout bounds each status tool. Collection runs them one after
// another, so one hung daemon (a wedged Docker socket is the usual one) would
// otherwise stop every later sample and alert.
var commandTimeout = 10 * time.Second

// commandOutput is exec.Command(...).Output() with that bound.
func commandOutput(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// A child that keeps the pipe open must not outlive the deadline either.
	cmd.WaitDelay = time.Second
	return cmd.Output()
}
