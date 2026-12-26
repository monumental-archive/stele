// The full-depth engine's read of a source verdict (stele#391), over the
// history the walk's own session fetches from a real repository.

package assertcmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// sourcePins are the pins a source verdict is signed under.
func sourcePins() verify.Pins {
	return verify.Pins{Signer: strings.Repeat("a", 40), Machinery: clitest.MachineryPin}
}

// linkedRelease is a repository whose main is two linked commits, the
// later one released.
type linkedRelease struct {
	*clitest.SourceRepo

	genesis, release string
}

// newLinkedRelease builds that repository, its release tagged under each
// tag given.
func newLinkedRelease(t *testing.T, tags ...string) linkedRelease {
	t.Helper()

	r := linkedRelease{SourceRepo: clitest.NewSourceRepo(t)}
	r.genesis = r.Commit("feat: the genesis")
	r.Link(clitest.Policy, r.genesis)

	r.release = r.Commit("feat: the release")
	r.Link(clitest.Policy, r.release)

	for _, tag := range tags {
		r.Annotated(tag, r.release, "release-mint[bot]", true)
	}

	return r
}

// deepSource builds the engine verifier a source-verdict walk gets,
// through the same loader the walk uses: its history is a real git
// session over the repositories given.
func deepSource(t *testing.T, bv verify.BundleVerifier, repos map[string]*gittest.Repo) *engineVerifier {
	t.Helper()

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(bv)
	e.fetches(t, repos)

	var ev *engineVerifier

	e.newDeepVerifier = func(
		vp *policy.Policy, tags assert.TagResolver, bv verify.BundleVerifier, history sourcechain.Histories,
	) (*assert.FullDepth, error) {
		ev = &engineVerifier{vp: vp, bv: bv, history: history}

		return engineFullDepth(vp, tags, bv, history)
	}

	_, session, err := loadFullDepth(
		e, enginePolicy(t), []byte(`{"any": "bytes"}`), clitest.NoPins{}, true, t.Logf,
	)
	if err != nil {
		t.Fatalf("loadFullDepth = %v", err)
	}

	t.Cleanup(func() {
		if cerr := session.Close(); cerr != nil {
			t.Errorf("closing the history session: %v", cerr)
		}
	})

	return ev
}

// TestEngineVerifierSourceVSA: the full-depth engine reads a source
// verdict over the history session, and says so when no history was
// fetched.
func TestEngineVerifierSourceVSA(t *testing.T) {
	t.Parallel()

	repo := newLinkedRelease(t, clitest.ReleaseTag)
	envelope := repo.SourceVerdict(clitest.Policy, clitest.ReleaseTag)

	for _, tt := range []struct {
		name string
		ev   *engineVerifier
		want string
	}{
		{
			"the read passes over the fetched clone",
			deepSource(t, repo.BV, map[string]*gittest.Repo{"acme/widget": repo.Repo}), "",
		},
		{
			"no history was fetched",
			&engineVerifier{vp: enginePolicy(t), bv: repo.BV},
			"no history was fetched for source verdicts — the walk owes none",
		},
		{"the fetch failed", deepSource(t, repo.BV, nil), "could not be fetched"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.ev.SourceVSA(
				t.Context(), verify.Coords{Owner: "acme", Repo: "widget", Tag: clitest.ReleaseTag}, envelope, sourcePins(),
			)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("SourceVSA = %v", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("SourceVSA = %v, want %q", err, tt.want)
			}
		})
	}
}

// linkCountingBV counts the signature checks made under the source
// identity: a chain walk's own, apart from the one each source
// verdict's envelope costs under the verdict identity.
type linkCountingBV struct {
	verify.BundleVerifier

	san   string
	links *int
}

func (c linkCountingBV) Blob(raw []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	if id.SAN == c.san {
		*c.links++
	}

	return c.BundleVerifier.Blob(raw, id, sha256Hex)
}

// TestEngineVerifierSourceVSAWalksTheChainOnce (stele#570): two
// releases of one repository read through one engine verifier cost one
// walk of its chain, whether that walk passes or refuses.
func TestEngineVerifierSourceVSAWalksTheChainOnce(t *testing.T) {
	t.Parallel()

	const (
		nextTag = "v1.2.4"
		ledger  = "refs/notes/commits"
	)

	for _, tt := range []struct {
		name string
		// swapped puts the genesis's link on the release, where its
		// statements name another revision.
		swapped bool
		checks  int
		want    string
	}{
		{name: "the chain verifies", checks: 4}, // two links, two halves each
		{
			name: "the chain's walk refuses", swapped: true,
			checks: 1, // the walk ends at the first half's subject
			want:   " (walks refused: refs/heads/main: ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			repo := newLinkedRelease(t, clitest.ReleaseTag, nextTag)

			// Signed while the chain still verified.
			envelopes := map[string][]byte{}
			for _, tag := range []string{clitest.ReleaseTag, nextTag} {
				envelopes[tag] = repo.SourceVerdict(clitest.Policy, tag)
			}

			if tt.swapped {
				repo.Note(ledger, repo.release, []byte(repo.Git("notes", "--ref", ledger, "show", repo.genesis)))
			}

			checks := 0
			source := enginePolicy(t).Source
			ev := deepSource(t, linkCountingBV{
				BundleVerifier: repo.BV, san: source.Identity.For("acme", "widget"), links: &checks,
			}, map[string]*gittest.Repo{"acme/widget": repo.Repo})

			for _, tag := range []string{clitest.ReleaseTag, nextTag} {
				err := ev.SourceVSA(
					t.Context(), verify.Coords{Owner: "acme", Repo: "widget", Tag: tag}, envelopes[tag], sourcePins(),
				)

				unnamed := "source verdict for " + tag + ": it names no link a declared branch's ledger holds on " + repo.release

				switch {
				case tt.want == "" && err != nil:
					t.Fatalf("SourceVSA %s = %v", tag, err)
				case tt.want != "" && (err == nil || !strings.Contains(err.Error(), unnamed+tt.want)):
					t.Fatalf("SourceVSA %s = %v, want %q", tag, err, tt.want)
				}
			}

			if checks != tt.checks {
				t.Fatalf("two source verdicts cost %d link signature check(s), want one walk's %d", checks, tt.checks)
			}
		})
	}
}

// TestLoadFullDepthSourceHistory: a walk owing source verdicts gets a
// history session over the declared protected branches and the
// ledger; one whose policy declares no source section refuses.
func TestLoadFullDepthSourceHistory(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(clitest.ScriptedBV{})

	vp := enginePolicy(t)

	_, history, err := loadFullDepth(e, vp, []byte(`{"any": "bytes"}`), clitest.NoPins{}, true, nil)
	if err != nil {
		t.Fatalf("loadFullDepth = %v", err)
	}

	if history == nil || !slices.Equal(history.Want.Branches, []string{"refs/heads/main"}) ||
		!slices.Equal(history.Want.NotesRefs, []string{"refs/notes/commits"}) || !history.Want.Tags || history.Want.Shallow {
		t.Fatalf("history session = %+v, want the protected branches, the ledger and the tags, unshallow", history)
	}

	e.newDeepVerifier = func(
		vp *policy.Policy, tags assert.TagResolver, bv verify.BundleVerifier, served sourcechain.Histories,
	) (*assert.FullDepth, error) {
		if served != nil {
			t.Errorf("a walk owing nothing was handed %v to read a verdict against", served)
		}

		return engineFullDepth(vp, tags, bv, served)
	}

	_, history, err = loadFullDepth(e, vp, []byte(`{"any": "bytes"}`), clitest.NoPins{}, false, nil)
	if err != nil || history != nil {
		t.Fatalf("loadFullDepth owing nothing = %v, %v — want no history session", history, err)
	}

	vp.Source = nil

	if _, _, err := loadFullDepth(e, vp, nil, clitest.NoPins{}, true, nil); err == nil ||
		err.Error() != "the policy owes source verdicts but declares no source section — "+
			"the history they are read against is undeclared" {
		t.Fatalf("loadFullDepth = %v, want the undeclared history refused by name", err)
	}
}
