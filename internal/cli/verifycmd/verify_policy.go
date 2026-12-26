// The policy load-check (stele#210): the one entry point that runs a
// committed document through the engine's own loader and answers with
// nothing but that loader's verdict.
//
// Every other policy-taking invocation loads the document and then
// does its verb's work, so "does this committed policy load against
// the engine I pin?" could only be asked by running a real verb and
// dragging in that verb's network, repository and evidence reads.
// This asks it alone: a file is read, the loader runs, and the process
// exits. Nothing is fetched, cloned, or written.
//
// The command adds no opinion of its own and never reformats what the
// loader said: the exit status IS the verdict, and the message IS the
// engine's, which names what it refused.

package verifycmd

import (
	"context"
	"errors"
	"flag"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// modePolicy is the dispatch name for the load-check.
const modePolicy = "policy"

// loadPolicyDoc runs `stele verify policy`. It takes no trust
// material, no repository and no store: the document under test is the
// whole input, and the answer is whether the engine accepts it.
func loadPolicyDoc(_ context.Context, e *verifyEnv, args []string) error {
	var policyAt command.PolicyFlag

	fs := flag.NewFlagSet("stele verify policy", flag.ContinueOnError)
	policyAt.Register(fs, " to load (required)")

	if err := e.Parse(fs, args); err != nil {
		return err
	}

	if policyAt.Path == "" {
		return command.UsageOf(fs.Name(), errors.New("--policy is required"))
	}

	// A path that will not READ is the operator's error, not the
	// document's verdict: the loader never ran, so this is a usage
	// refusal and not the refusal that means "your committed policy has
	// drifted". A lint demanding exit 0 fails either way; a human
	// reading the two needs them to be different answers.
	raw, err := policyAt.Read()
	if err != nil {
		return command.UsageOf(fs.Name(), err)
	}

	if _, err := policyfile.Load(raw); err != nil {
		// Verbatim, unwrapped and unimproved. This IS the engine's
		// opinion; a prefix of our own would make it ours. The verbs
		// print the same loader message behind their own name, because
		// there the policy is an input to some other question; here it
		// is the whole question.
		//
		// Refused, where the verbs answer a usage error on the very same
		// document. Deliberate, and the codes' own definitions decide
		// it: 2 is "you invoked me wrong", which is false — the
		// invocation was right and found exactly what it looked for —
		// and 1 is "a judgment that found divergence", which is what a
		// drifted policy is. It also keeps the two failures a
		// consumer's lint must tell apart on separate codes: 1 means
		// bump the document, 2 means fix the lint's own path.
		return command.AsRefused(err)
	}

	return nil
}
