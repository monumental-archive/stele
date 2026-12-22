// Command stele is the org's evidence engine and its public verifier:
// derive, assert, emit, verify. Workflows orchestrate, GitHub signs,
// stele computes and checks. main only listens for the interrupt —
// everything else with behaviour lives in internal/cli where it is
// table-tested.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/monumental-archive/stele/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	// The first interrupt ends the run; the next one, the process, as if
	// nothing had been listening for it.
	context.AfterFunc(ctx, stop)

	os.Exit(cli.RunContext(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
