// Package proc runs the tools stele starts (git, cargo, npm, the
// scanner), so that each ends when the run that started it is
// interrupted (stele#592).
package proc

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

// grace is how long a process asked to end is given before it is
// killed, and how long one that ended is waited on for output a child
// of its own still holds open.
const grace = 5 * time.Second

// Run runs cmd, which exec.CommandContext built from this ctx. When ctx
// ends first the process is asked to terminate, not killed: git removes
// its lock files only when asked.
// The error is then the context's, since how a process died of being
// told to says nothing about its work; otherwise it is cmd's own.
func Run(ctx context.Context, cmd *exec.Cmd) error {
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = grace

	err := cmd.Run()
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("interrupted: %w", context.Cause(ctx))
	}

	return err //nolint:wrapcheck // the caller names the command
}
