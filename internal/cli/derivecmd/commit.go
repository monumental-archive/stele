// `derive commit`: how the release engine reads one commit message,
// before the commit exists (stele#668). Whoever has to know what a
// message will declare asks the reader itself, so no caller keeps a
// second one. It reads a file, and neither a history nor a forge: what
// the message becomes in a changelog is `derive notes`' to say.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"

	"github.com/monumental-archive/stele/internal/cli/command"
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
func deriveCommitCmd(_ context.Context, e *deriveEnv, args []string) error {
	ca, err := parseCommitArgs(e, args)
	if err != nil {
		return err
	}

	return e.Lines(func(out *command.Latch) error { return runDeriveCommit(ca, out) })
}

// parseCommitArgs reads the flag surface.
func parseCommitArgs(e *deriveEnv, args []string) (*commitArgs, error) {
	ca := &commitArgs{}

	flags := flag.NewFlagSet("stele derive "+deriveCommit, flag.ContinueOnError)
	flags.StringVar(&ca.messageFile, "message-file", "",
		"file holding the commit message, read whole and as it is: cleaning it as git would is the caller's (required)")
	ca.votes.register(flags)

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if ca.messageFile == "" {
		return nil, command.UsageOf(flags.Name(), errors.New("--message-file is required"))
	}

	return ca, nil
}

// runDeriveCommit prints the reading. A message that is not a
// conventional commit is an answer and not a failure: it says nothing
// about versioning, and the caller asked what it says.
func runDeriveCommit(ca *commitArgs, out *command.Latch) error {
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
		out.Logf("conventional=false")
		out.Logf("reason=%s", err)

		return nil
	}

	decision, err := rules.Decide(derive.Base{Version: derive.Unreleased()}, []convcommit.Commit{commit}, nil)
	//mutants:unreachable empty_block 16 {...} {} Decide cannot fail on built rules and a release base
	if err != nil {
		return err
	}

	out.Logf("conventional=true")
	out.Logf("type=%s", commit.Type())
	out.Logf("scope=%s", commit.Scope())
	out.Logf("breaking=%t", commit.IsBreaking())
	out.Logf("bump=%s", decision.Requested())

	// A footer's value ends at the next footer (§10), so one under a footer
	// the notes print may have cut an entry short: a wrapped line of prose
	// that starts with a word and a colon is a footer too. The reading
	// stands, and what to do about it is the caller's to decide.
	for _, footer := range commit.Footers() {
		if slices.ContainsFunc(footer.Follows(), derive.Prints) {
			out.Logf("cut=%s", footer.Token())
		}
	}

	return nil
}
