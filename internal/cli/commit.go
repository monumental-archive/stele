// `derive commit`: how the release engine reads one commit message,
// before the commit exists (stele#668). Whoever has to know what a
// message will declare asks the reader itself, so no caller keeps a
// second one. It reads a file, and neither a history nor a forge: what
// the message becomes in a changelog is `derive notes`' to say.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/monumental-archive/stele/internal/convcommit"
	"github.com/monumental-archive/stele/internal/derive"
)

// deriveCommit is the mode's name in the dispatch vocabulary.
const deriveCommit = "commit"

// commitArgs is everything the mode reads.
type commitArgs struct {
	messageFile string
	votes       voteFlags
}

// deriveCommitCmd runs `stele derive commit`: it reads one message, not
// a history, and reports key=value lines.
func deriveCommitCmd(_ context.Context, e *env, args []string) error {
	ca, err := parseCommitArgs(e, args)
	if err != nil {
		return err
	}

	return e.lines(func(out *latch) error { return runDeriveCommit(ca, out) })
}

// parseCommitArgs reads the flag surface.
func parseCommitArgs(e *env, args []string) (*commitArgs, error) {
	ca := &commitArgs{}

	flags := flag.NewFlagSet("stele derive "+deriveCommit, flag.ContinueOnError)
	flags.StringVar(&ca.messageFile, "message-file", "",
		"file holding the commit message, read whole and as it is: cleaning it as git would is the caller's (required)")
	ca.votes.register(flags)

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if ca.messageFile == "" {
		return nil, usageOf(flags.Name(), errors.New("--message-file is required"))
	}

	return ca, nil
}

// runDeriveCommit prints the reading. A message that is not a
// conventional commit is an answer and not a failure: it says nothing
// about versioning, and the caller asked what it says.
func runDeriveCommit(ca *commitArgs, out *latch) error {
	// The 0.x rule belongs to the version a range is measured from. One
	// message has none, and the vote reported is the one before it.
	rules, err := ca.votes.rules(false)
	if err != nil {
		return err
	}

	message, err := os.ReadFile(ca.messageFile)
	if err != nil {
		return fmt.Errorf("derive %s: reading the message (--message-file): %w", deriveCommit, err)
	}

	// Parse refuses for one reason, a header that is not conventional,
	// and says what is wrong with it.
	commit, err := convcommit.Parse(string(message))
	if err != nil {
		out.logf("conventional=false")
		out.logf("reason=%s", err)

		return nil
	}

	decision, err := rules.Decide(derive.Unreleased(), []convcommit.Commit{commit}, nil)
	//mutants:unreachable branch_condition 2 err\s!=\snil false Decide cannot fail on built rules and a release base
	if err != nil {
		return err
	}

	out.logf("conventional=true")
	out.logf("type=%s", commit.Type())
	out.logf("scope=%s", commit.Scope())
	out.logf("breaking=%t", commit.IsBreaking())
	out.logf("bump=%s", decision.Requested())

	return nil
}
