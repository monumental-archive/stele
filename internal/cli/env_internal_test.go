// The environment a test hands a command (stele#592).

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// snapshotAt opens the recording at dir for the test's life.
func snapshotAt(t *testing.T, dir string) gh.Snapshot {
	t.Helper()

	s, err := gh.OpenSnapshot(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if cerr := s.Close(); cerr != nil {
			t.Error(cerr)
		}
	})

	return s
}

// newTestEnv is an environment that reaches no forge, no store, no TUF
// instance, no git remote and no signing identity: each constructor of
// one hands out something that refuses. A test sets the fields its
// command is to be handed.
func newTestEnv(t *testing.T) *env {
	t.Helper()

	e := newEnv(io.Discard, io.Discard)

	e.resolveTrustedRoot = noInstance
	e.newGitSession = noRemotes
	e.newForge = func() gh.Forge { return noForge() }
	e.newClient = noForge
	e.newMetaClient = func(string) *gh.Client { return noForge() }
	e.newDependencyGraph = func() dependencyGraph { return noForge() }
	e.resolveCommit = func(ctx context.Context, owner, repo, ref string) (string, bool, error) {
		return noForge().CommitSHA(ctx, owner, repo, ref)
	}
	e.newStore = func(bool) verify.Store { return scriptedStore{err: errNoNetwork} }
	e.newSigner = func(string) emit.Signer { return noSigner{} }
	// A remote on this disk alone, and so the push that follows.
	e.cloneEmitGit = func(
		ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (emit.Git, error) {
		if !filepath.IsAbs(remote) {
			return nil, fmt.Errorf("%w: %s", errNoNetwork, remote)
		}

		return cloneEmitGit(ctx, dir, notesRef, remote, token, branch, author)
	}
	e.newPinTags = func(log func(string, ...any)) (assert.TagResolver, func() error) {
		s := noRemotes(gitfetch.Want{Tags: true, Shallow: true}, log)

		return &checkedTags{s: s}, s.Close
	}

	return e
}

// errNoNetwork is what everything newTestEnv fences refuses with.
var errNoNetwork = errors.New("the gate does not reach the network")

// noTransport refuses every request.
type noTransport struct{}

func (noTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("%w: %s", errNoNetwork, r.URL)
}

// noForge is the live forge client with no way out, and no wait between
// its attempts.
func noForge() *gh.Client {
	c := gh.New("")
	c.HTTP = &http.Client{Transport: noTransport{}}
	c.Sleep = func(context.Context, time.Duration) error { return nil }

	return c
}

// noSigner is the signer of a test that scripted none: cosign itself
// would ask a certificate authority.
type noSigner struct{}

func (noSigner) Check(context.Context) error { return errNoNetwork }

func (noSigner) Sign(context.Context, []byte) ([]byte, error) { return nil, errNoNetwork }

// noInstance resolves a trusted root that is a file, which is just a
// read, and refuses the one that is fetched from a TUF instance: a test
// that means to fetch one hands its own resolver.
func noInstance(ctx context.Context, p trust.RootPlan) ([]byte, error) {
	if p.Origin == trust.OriginTUF {
		return nil, fmt.Errorf("%w: plan %s", errNoNetwork, p.Describe())
	}

	return trust.ResolveRoot(ctx, p)
}

// noRemotes is a git session whose every remote is a path that is not
// there, so a test that fetches must build its repositories and say so
// (gitRemotes).
func noRemotes(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
	return &gitfetch.Session{
		Remote: func(owner, repo string) string {
			return "file:///the-gate-does-not-reach-the-network/" + owner + "/" + repo
		},
		Want: want,
		Log:  log,
	}
}

// scriptedEnv is newTestEnv with the cryptographic verifier and the
// store scripted, and no history to walk.
func scriptedEnv(t *testing.T, bv verify.BundleVerifier, store verify.Store) *env {
	t.Helper()

	e := newTestEnv(t)

	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
	e.newStore = func(bool) verify.Store { return store }
	e.openHistory = func(context.Context, string, *policy.ProtectedBranch) (*chain.History, error) {
		return nil, errors.New("no history in this test")
	}

	return e
}

// walks hands the environment's chain walk a scripted repository.
func (e *env) walks(src verify.HistorySource) {
	e.openHistory = func(ctx context.Context, _ string, b *policy.ProtectedBranch) (*chain.History, error) {
		return src.HistoryAt(ctx, b, b.Ref())
	}
}

// reads hands the environment's commands a scripted forge.
func (e *env) reads(f gh.Forge) { e.newForge = func() gh.Forge { return f } }

// proves hands them a scripted cryptographic verifier.
func (e *env) proves(bv verify.BundleVerifier) {
	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// fetches points every git fetch at the repositories given.
func (e *env) fetches(t *testing.T, repos map[string]*gittest.Repo) {
	t.Helper()

	e.newGitSession = gitRemotes(t, repos)
}

// pulls hands them a scripted registry.
func (e *env) pulls(r oci.Reader) { e.newOCIReader = func() oci.Reader { return r } }

// provesTags hands them a scripted tag-signature verifier.
func (e *env) provesTags(tv assert.TagVerifier) {
	e.newTagVerifier = func([]byte, string, string) (assert.TagVerifier, error) { return tv, nil }
}

// reverifies hands the full-depth walk a scripted engine.
func (e *env) reverifies(deep assert.DeepVerifier) {
	e.newDeepVerifier = func(
		vp *policy.Policy, tags assert.TagResolver, _ verify.BundleVerifier, _ sourceHistories,
	) (*assert.FullDepth, error) {
		return assert.NewFullDepth(deep, tags, *vp.Trust.Verdict.VerifierWorkflow, *vp.Trust.Provenance.SignerWorkflow)
	}
}

// signs hands them a scripted signer.
func (e *env) signs(s emit.Signer) { e.newSigner = func(string) emit.Signer { return s } }

// stamps stops their clock.
func (e *env) stamps(at time.Time) { e.clock = func() time.Time { return at } }

// resolves hands them the forge's answer to which commit a ref names.
func (e *env) resolves(sha string, ok bool, err error) {
	e.resolveCommit = func(context.Context, string, string, string) (string, bool, error) { return sha, ok, err }
}

// emitsInto hands them a scripted repository to emit a chain into.
func (e *env) emitsInto(g emit.Git, err error) {
	e.openEmitGit = func(context.Context, string, string, string, string, gitrepo.Author) (emit.Git, error) {
		return g, err
	}
}

// runIn runs one command line in e, writing to the two streams given.
func runIn(t *testing.T, e *env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.stdout, in.stderr = stdout, stderr

	return run(t.Context(), &in, args)
}

// ran is how one command line ended: its exit code, and what it wrote to
// each stream.
type ran struct {
	code           int
	stdout, stderr string
}

// ranIn runs one command line in e and keeps what it wrote. A test whose
// subject is a stream hands its own to runIn.
func ranIn(t *testing.T, e *env, args []string) ran {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, args, &stdout, &stderr)

	return ran{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// TestNewTestEnvReachesNothing: each way out an unscripted command could
// take refuses.
func TestNewTestEnvReachesNothing(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t)
	forge := func(c *gh.Client) error {
		_, _, err := c.CommitSHA(t.Context(), "acme", "widget", "main")

		return err
	}

	for _, tt := range []struct {
		name  string
		reach func() error
	}{
		{"the forge", func() error {
			_, err := e.newForge().ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0")

			return err
		}},
		{"the forge client", func() error { return forge(e.newClient()) }},
		{"another forge's client", func() error { return forge(e.newMetaClient("https://forge.example")) }},
		{"the dependency graph", func() error {
			_, err := e.newDependencyGraph().DependencyGraphSBOM(t.Context(), "acme", "widget")

			return err
		}},
		{"a ref's commit", func() error {
			_, _, err := e.resolveCommit(t.Context(), "acme", "widget", "main")

			return err
		}},
		{"the store", func() error {
			_, err := e.newStore(false).Bundles(t.Context(), "acme/widget", subjectSHA)

			return err
		}},
		{"the TUF instance", func() error {
			plan, err := trust.PlanRoot("", "", "")
			if err != nil {
				return err
			}

			_, err = e.resolveTrustedRoot(t.Context(), plan)

			return err
		}},
		{"the signer's check", func() error { return e.newSigner("").Check(t.Context()) }},
		{"the signer", func() error {
			_, err := e.newSigner("").Sign(t.Context(), nil)

			return err
		}},
		{"a clone", func() error {
			_, err := e.cloneEmitGit(t.Context(), t.TempDir(), splitNotesRef, "https://forge.example/acme/widget.git",
				"", "refs/heads/main", splitAuthor())

			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := tt.reach(); err == nil || !strings.Contains(err.Error(), errNoNetwork.Error()) {
				t.Fatalf("reached: %v, want %q", err, errNoNetwork)
			}
		})
	}
}
