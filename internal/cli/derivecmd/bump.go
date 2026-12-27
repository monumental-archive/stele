// `derive bump`: the release's version mirrors rewritten from the same
// derivation that decided the version. The version never passes through
// a shell between being derived and being written — the mirrors are set
// by the code that derived the number, and the caller learns what
// happened from the outputs, never the other way round.

package derivecmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/manifest"
)

// deriveBump is the fourth derivation mode.
const deriveBump = "bump"

// bumpArgs is everything `derive bump` reads beyond the version flags.
type bumpArgs struct {
	check       bool
	date        string
	expect      string
	manifestDir string
}

// refusal is the flags' own contradictions, nil when they stand.
func (b *bumpArgs) refusal() error {
	switch {
	case (b.expect != "" || b.manifestDir != "") && !b.check:
		return errors.New("--expect and --manifest-dir judge, so they need --check; a rewrite takes its version" +
			" from history")
	case b.expect != "":
		// Strict: a mirror carries 1.2.3, never v1.2.3, so a stated
		// version spelled with the tag's prefix could never agree.
		if _, err := semver.StrictNewVersion(b.expect); err != nil {
			return fmt.Errorf("--expect %q is not a version (MAJOR.MINOR.PATCH, no prefix): %w", b.expect, err)
		}
	}

	return nil
}

// runDeriveBump derives the release and either rewrites the tree's
// version mirrors to it, or — in check mode — holds them against the
// version already released.
func runDeriveBump(ctx context.Context, e *deriveEnv, da *deriveArgs, out *command.Latch) error {
	bump := &da.bump

	// A stated version needs no history: it is the whole question, so
	// the tree is read and git is not.
	if bump.expect != "" {
		set, err := judgedMirrors(da.gitDir, bump.manifestDir, out)
		if err != nil {
			return err
		}

		return runBumpExpect(bump.expect, set, out)
	}

	d, err := deriveRelease(ctx, e, da, out)
	if err != nil {
		return err
	}

	if bump.check {
		set, jerr := judgedMirrors(da.gitDir, bump.manifestDir, out)
		if jerr != nil {
			return jerr
		}

		return runBumpCheck(d, set, out)
	}

	set, err := rootMirrors(da.gitDir, out)
	if err != nil {
		return err
	}

	next, releases := d.decision.Next()
	if !releases {
		out.Logf("release=false")
		out.Logf("nothing to release: no version-bumping commits since %s", d.decision.Base())

		return nil
	}

	files := []string{}

	if len(set.Sites) > 0 {
		// Each mirror must carry the last release, or the release being
		// cut, which is that release's own write (a re-run, or a run that
		// finishes an interrupted one). Before a first release, the
		// mirrors not yet at the one being cut must agree with each
		// other. Anything else is surfaced, never overwritten.
		if perr := set.Pending(d.base.Version, next); perr != nil {
			return perr
		}

		date := bump.date
		if date == "" {
			if date, err = d.date(ctx); err != nil {
				return err
			}
		}

		files, err = set.Rewrite(next.String(), date)
		if err != nil {
			return err
		}
	} else {
		out.Logf("no version mirrors in this tree; tags are the only version source")
	}

	out.Logf("release=true")
	out.Logf("version=%s", next)
	out.Logf("tag=%s", derive.Tag(da.prefix, next))
	out.Logf("files=%s", strings.Join(files, " "))

	return nil
}

// judgedMirrors is the set a check holds against a version: the tree's
// mirrors, or — with a manifest directory — that package's version
// alone, the root's mirrors held only to agree with each other.
func judgedMirrors(root, manifestDir string, out *command.Latch) (*manifest.Set, error) {
	if manifestDir == "" {
		return rootMirrors(root, out)
	}

	set, err := manifest.Detect(root)
	if err != nil {
		return nil, err
	}

	out.Logf("kind=%s", set.Kind)

	if aerr := set.Agree(); aerr != nil {
		return nil, aerr
	}

	member, err := manifest.MemberVersion(root, manifestDir)
	if err != nil {
		return nil, err
	}

	out.Logf("judging %s", member)

	return &manifest.Set{Kind: set.Kind, Sites: []manifest.Site{member}}, nil
}

// rootMirrors is the mirrors of the tree's one root version, for a
// rewrite and for a check that names no member. A virtual workspace is
// refused with the one judgement bump has for it.
func rootMirrors(root string, out *command.Latch) (*manifest.Set, error) {
	set, err := manifest.DetectRoot(root)
	if errors.Is(err, manifest.ErrVirtualWorkspace) {
		return nil, fmt.Errorf("%w; judge one member with --manifest-dir", err)
	}

	if err != nil {
		return nil, err
	}

	out.Logf("kind=%s", set.Kind)

	return set, nil
}

// runBumpExpect holds the judged mirrors against a stated version. An
// expectation with nothing in the tree to hold it against is refused:
// passing it would be the silent green this check exists to end.
func runBumpExpect(expect string, set *manifest.Set, out *command.Latch) error {
	if len(set.Sites) == 0 {
		return fmt.Errorf("derive bump: --expect %s, but nothing in this tree states a version to hold it against",
			expect)
	}

	if err := set.Check(expect); err != nil {
		return err
	}

	out.Logf("check=ok")
	out.Logf("every judged mirror carries %s", expect)

	return nil
}

// runBumpCheck is the drift gate: a hand-edited mirror fails the pull
// request that edits it instead of surfacing at the next release. Each
// standing is said as its own outcome, never folded into a pass: a
// reader of the log must not conclude a check ran that did not.
func runBumpCheck(d *derived, set *manifest.Set, out *command.Latch) error {
	base := d.base.Version
	next, _ := d.decision.Next()

	standing, err := set.Standing(base, next)
	if err != nil {
		return err
	}

	out.Logf("check=%s", standing)

	switch standing {
	case manifest.StandingNoMirrors:
		out.Logf("no version mirrors in this tree; nothing to drift")
	case manifest.StandingAgreement:
		out.Logf("no release in this namespace yet; mirrors agree with each other, which is all there is to check")
	case manifest.StandingPending:
		out.Logf("mirrors carry %s, the release this range calls for; its tag follows", next)
	case manifest.StandingReleased:
		out.Logf("every mirror carries %s", base)
	}

	return nil
}
