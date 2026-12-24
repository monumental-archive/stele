// `derive bump`: the release's version mirrors rewritten from the same
// derivation that decided the version. The version never passes through
// a shell between being derived and being written — the mirrors are set
// by the code that derived the number, and the caller learns what
// happened from the outputs, never the other way round.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"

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
	//mutants:equivalent conditional_binary 8 != > no string sorts before the empty one
	//mutants:equivalent conditional_binary 26 != > no string sorts before the empty one
	case (b.expect != "" || b.manifestDir != "") && !b.check:
		return errors.New("--expect and --manifest-dir judge, so they need --check; a rewrite takes its version" +
			" from history")
	//mutants:equivalent conditional_binary 7 != > no string sorts before the empty one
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
func runDeriveBump(ctx context.Context, e *env, da *deriveArgs, out *latch) error {
	bump := &da.bump

	// A stated version needs no history: it is the whole question, so
	// the tree is read and git is not.
	//mutants:equivalent conditional_binary 19 != > no string sorts before the empty one
	if bump.check && bump.expect != "" {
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

	set, err := manifest.Detect(da.gitDir)
	if err != nil {
		return err
	}

	out.logf("kind=%s", set.Kind)

	next, releases := d.decision.Next()
	if !releases {
		out.logf("release=false")
		out.logf("nothing to release: no version-bumping commits since %s", d.decision.Base())

		return nil
	}

	files := []string{}

	//mutants:equivalent conditional_binary 5 > != a length is never negative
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
		//mutants:equivalent conditional_binary 6 == <= no string sorts before the empty one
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
		out.logf("no version mirrors in this tree; tags are the only version source")
	}

	out.logf("release=true")
	out.logf("version=%s", next)
	out.logf("tag=%s", derive.Tag(da.prefix, next))
	out.logf("files=%s", strings.Join(files, " "))

	return nil
}

// judgedMirrors is the set a check holds against a version: the tree's
// mirrors, or — with a manifest directory — that package's version
// alone, the root's mirrors held only to agree with each other.
func judgedMirrors(root, manifestDir string, out *latch) (*manifest.Set, error) {
	set, err := manifest.Detect(root)
	if err != nil {
		return nil, err
	}

	out.logf("kind=%s", set.Kind)

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if manifestDir == "" {
		return set, nil
	}

	if aerr := set.Agree(); aerr != nil {
		return nil, aerr
	}

	member, err := manifest.MemberVersion(root, manifestDir)
	if err != nil {
		return nil, err
	}

	out.logf("judging %s", member)

	return &manifest.Set{Kind: set.Kind, Sites: []manifest.Site{member}}, nil
}

// runBumpExpect holds the judged mirrors against a stated version. An
// expectation with nothing in the tree to hold it against is refused:
// passing it would be the silent green this check exists to end.
func runBumpExpect(expect string, set *manifest.Set, out *latch) error {
	//mutants:equivalent conditional_binary 5 == <= a length is never negative
	if len(set.Sites) == 0 {
		return fmt.Errorf("derive bump: --expect %s, but nothing in this tree states a version to hold it against",
			expect)
	}

	if err := set.Check(expect); err != nil {
		return err
	}

	out.logf("check=ok")
	out.logf("every judged mirror carries %s", expect)

	return nil
}

// runBumpCheck is the drift gate: a hand-edited mirror fails the pull
// request that edits it instead of surfacing at the next release. Each
// standing is said as its own outcome, never folded into a pass: a
// reader of the log must not conclude a check ran that did not.
func runBumpCheck(d *derived, set *manifest.Set, out *latch) error {
	base := d.base.Version
	next, _ := d.decision.Next()

	standing, err := set.Standing(base, next)
	if err != nil {
		return err
	}

	out.logf("check=%s", standing)

	switch standing {
	case manifest.StandingNoMirrors:
		out.logf("no version mirrors in this tree; nothing to drift")
	case manifest.StandingAgreement:
		out.logf("no release in this namespace yet; mirrors agree with each other, which is all there is to check")
	case manifest.StandingPending:
		out.logf("mirrors carry %s, the release this range calls for; its tag follows", next)
	case manifest.StandingReleased:
		out.logf("every mirror carries %s", base)
	}

	return nil
}
