// A source ledger for the measuring walk to read, written by the emitter
// that writes the real ones.

package levelcmd

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// ledgerSigner is the identity clitest.Policy declares for the links of
// acme/widget.
const ledgerSigner = "https://github.com/acme/widget/.github/workflows/source-attest.yml@refs/heads/main"

// ledgerGit is a repository the emitter founds a ledger in. It is the
// repository the walk then fetches, so nothing is pushed.
type ledgerGit struct {
	*gitrepo.Repo

	ledger *gitrepo.Ledger
	author gitrepo.Author
}

func (g *ledgerGit) HistoryAt(ctx context.Context, b *policy.ProtectedBranch, start string) (*chain.History, error) {
	return g.Snapshot(ctx, start, *b.NotesRef)
}

func (g *ledgerGit) Note(ctx context.Context, rev string) ([]byte, error) {
	return g.ledger.Note(ctx, rev)
}

func (g *ledgerGit) AddNote(ctx context.Context, rev string, note []byte) error {
	return g.ledger.AddNote(ctx, g.author, rev, note)
}

func (g *ledgerGit) CommitterIdent(ctx context.Context) error {
	return g.Repo.CommitterIdent(ctx, g.author)
}

func (*ledgerGit) FetchNotes(context.Context) error { return nil }

func (*ledgerGit) PushNotes(context.Context) error { return nil }

func (*ledgerGit) DryRunPushNotes(context.Context, string) error { return nil }

// emptySigner signs with a bundle that says nothing: what a link proves
// is the scripted verifier's to say.
type emptySigner struct{}

func (emptySigner) Check(context.Context) error { return nil }

func (emptySigner) Sign(context.Context, []byte) ([]byte, error) { return []byte(`{}`), nil }

// foundLedger links rev as the founding revision of acme/widget's main,
// recording the control given.
func foundLedger(t *testing.T, r *gittest.Repo, rev, control string) {
	t.Helper()

	doc, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	repo, err := gitrepo.Open(t.Context(), r.Dir)
	if err != nil {
		t.Fatal(err)
	}

	ledger, err := repo.Ledger(defaultNotesRef)
	if err != nil {
		t.Fatal(err)
	}

	readAt := "2026-08-15T00:00:00Z"
	in := &emit.ChainInputs{
		Owner: "acme", Repo: "widget", Ref: defaultBranch, Rev: rev, Genesis: true,
		WorkflowRef:  strings.TrimPrefix(ledgerSigner, "https://github.com/"),
		ActorLogin:   "octocat",
		ActorID:      "583231",
		MachineryRef: strings.Repeat("b", 40),
		PolicyURI:    "https://github.com/acme/canon/blob/x/slsa/policy.json",
		Claims: &claims.Payload{
			RulesReadAt: &readAt, RulesetsUpdatedAt: &[]int64{1000000},
			Controls: &[]chain.Control{{Property: &control, Evidence: jsonx.Raw(`[{"rule":"live"}]`)}},
		},
	}
	git := &ledgerGit{Repo: repo, ledger: ledger, author: gitrepo.Author{Name: "t", Email: "t@example.com"}}
	now := func() time.Time { return time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC) }

	err = emit.Chain(t.Context(), doc.Verify(), in, git, emptySigner{}, clitest.ScriptedBV{}, now, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
}
