// `stele verify source-vsa` (stele#391): the single-release read of a
// published source verdict. The verdict is a release asset — its
// subject is a commit, which the attestation store's sha256-keyed
// lookup cannot address — so it is fetched from the release named by
// --repo/--tag through the forge's asset read, and held against the
// tag's commit and that commit's chain link in the clone, as they
// stand now. Whether a release OWES one is the corpus
// walk's question (`assert evidence`).

package verifycmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/verify"
)

// registerSourceVSAFlags adds the source-vsa mode's inputs.
func registerSourceVSAFlags(fs *flag.FlagSet, va *verifyArgs) {
	fs.StringVar(&va.tag, "tag", "", "release tag (required)")
	fs.StringVar(&va.gitDir, "git-dir", "",
		"local clone with the protected branches, their notes refs and the tag fetched (required)")
	fs.StringVar(&va.machineryPin, "machinery-digest", "",
		"commit digest the verdict identity is pinned at (required)")
}

// loadSourceVSA reads the mode's file inputs.
func (va *verifyArgs) loadSourceVSA() error {
	switch {
	case va.tag == "":
		return errors.New("--tag is required")
	case va.gitDir == "":
		return errors.New("--git-dir is required")
	case va.evidence == nil || va.evidence.SourceVerdictBundle == nil:
		return errors.New("the policy declares no evidence.sourceVerdictBundle — " +
			"there is no asset a source verdict is published as")
	}

	va.sourceAsset = *va.evidence.SourceVerdictBundle

	return nil
}

// runSourceVSA fetches the verdict asset and runs the one read.
func runSourceVSA(ctx context.Context, e *verifyEnv, va *verifyArgs, out *command.Latch) (*verifyOutcome, error) {
	if va.p.Source == nil {
		return nil, errors.New("verify: the policy declares no source section — " +
			"a source verdict names its resource")
	}

	envelope, err := e.NewForge().Asset(ctx, va.coords.Owner, va.coords.Repo, va.tag, va.sourceAsset)
	if err != nil {
		return nil, fmt.Errorf("verify: source verdict asset %s of %s@%s: %w",
			va.sourceAsset, va.coords.Slug(), va.tag, err)
	}

	g, err := e.openSourceGit(ctx, va.gitDir)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}

	pins := verify.Pins{Machinery: va.machineryPin}

	history := sourcechain.NewHistory(va.p, va.coords.Repository(), g, va.bv, out.Logf)

	verdict, err := sourcechain.ReadVerdict(ctx, va.p, va.coords, pins, history, envelope, va.bv)
	if err != nil {
		return nil, err
	}

	out.Logf("verify: source verdict %s@%s: commit %s, levels %v",
		va.coords.Slug(), va.tag, verdict.Commit(), verdict.Levels())

	return &verifyOutcome{
		pop: report.PopulationFromEvidence(1, "release tag"),
		facts: []report.Fact{
			{Name: factSourceRevision, Value: verdict.Commit()},
			{Name: "verifiedLevels", Value: strings.Join(verdict.Levels(), " ")},
		},
	}, nil
}

// factSourceRevision names the commit a verify mode proved — one
// spelling for every mode that reports it.
const factSourceRevision = "sourceRevision"
