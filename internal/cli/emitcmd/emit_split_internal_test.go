// Internal tests for the split chain emission (stele#390): `emit chain
// --no-append` signs and writes links without touching the ledger,
// `emit chain-append` judges and pushes them. Real git end to end —
// the ledger's bytes are git's, so only git can prove the two halves
// publish exactly what the one-piece emitter publishes. Only the
// signer, the bundle verifier and the clock are scripted, and the
// verifier binds every bundle to the digest it was signed over, so a
// tampered link is refused for real.

package emitcmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	splitWorkflowRef = "acme/widget/.github/workflows/source-attest.yml@refs/heads/main"
	splitIdentity    = "https://github.com/" + splitWorkflowRef
	splitCommitter   = "source-attest <attest@example.test>"
	splitNotesRef    = "refs/notes/commits"
)

// splitAuthor is splitCommitter as the ledger is handed it.
func splitAuthor() gitrepo.Author {
	return gitrepo.Author{Name: "source-attest", Email: "attest@example.test"}
}

// digestBundle is what the scripted signer certifies: the identity and
// the digest of exactly the bytes it signed.
type digestBundle struct {
	SAN    string `json:"san"`
	Digest string `json:"digest"`
}

type digestSigner struct{}

func (digestSigner) Check(context.Context) error { return nil }

func (digestSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	return jsonx.Marshal(digestBundle{SAN: splitIdentity, Digest: chain.SHA256Hex(payload)})
}

// digestBV accepts a bundle only for the identity and digest it
// names — what the real trust boundary enforces.
type digestBV struct{}

func (b digestBV) Blob(bundle []byte, id trust.Identity, sha string) (*trust.Verified, error) {
	db, err := jsonx.DecodeForeign[digestBundle](bundle)
	if err != nil {
		return nil, errors.New("unparsable bundle")
	}

	if db.SAN != id.SAN || db.Digest != sha {
		return nil, errors.New("bundle does not cover this statement")
	}

	return &trust.Verified{SAN: db.SAN}, nil
}

func (b digestBV) Attestation(bundle []byte, id trust.Identity, sha string) (*trust.Verified, error) {
	return b.Blob(bundle, id, sha)
}

func (digestBV) Peek([]byte) ([]byte, error) { return nil, errors.New("peek is never judged here") }

// LoggedAt answers one fixed instant: the scripted log observed every
// signing at the clock the scripted emitter runs on.
func (digestBV) LoggedAt(*trust.Verified) (time.Time, error) {
	return time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC), nil
}

// splitGit runs real git in dir, with the identity and the date of every
// commit pinned, so identical histories have identical object names.
func splitGit(t *testing.T, dir string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitrepo.Env(
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_AUTHOR_DATE=@1700000000 +0000", "GIT_COMMITTER_DATE=@1700000000 +0000",
	)

	var out bytes.Buffer

	cmd.Stdout, cmd.Stderr = &out, &out

	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out.String())
	}

	return strings.TrimSpace(out.String())
}

// splitWorld is one source repository (seed, a working tree on main)
// and the bare remotes it publishes to.
type splitWorld struct {
	env  *emitEnv
	seed string
	px   chainFiles
}

// newSplitWorld scripts the signer, the verifier and the clock, and
// builds a seed with one commit.
func newSplitWorld(t *testing.T) *splitWorld {
	t.Helper()

	e := newEmitTestEnv(t)
	e.proves(digestBV{})

	e.finds(map[string]string{"GITHUB_WORKFLOW_REF": splitWorkflowRef})
	e.signs(digestSigner{})
	e.stamps(time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC))

	w := &splitWorld{env: e, seed: t.TempDir(), px: emitFiles(t)}

	splitGit(t, w.seed, "init", "-q", "-b", "main")
	w.commit(t, "one")

	return w
}

// commit adds an empty commit to the seed and returns it.
func (w *splitWorld) commit(t *testing.T, msg string) string {
	t.Helper()

	splitGit(t, w.seed, "commit", "-q", "--allow-empty", "-m", msg)

	return splitGit(t, w.seed, "rev-parse", "HEAD")
}

// remote creates a bare remote carrying the seed's main.
func (w *splitWorld) remote(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	splitGit(t, dir, "init", "-q", "--bare", "-b", "main")
	w.publish(t, dir)

	return dir
}

// publish pushes the seed's main to a remote.
func (w *splitWorld) publish(t *testing.T, remote string) {
	t.Helper()

	splitGit(t, w.seed, "push", "-q", remote, "main")
}

// clone is a working clone of remote with its ledger fetched and an
// identity of its own in its config, which no note may be written as —
// the --git-dir a caller's own job would hold.
func clone(t *testing.T, remote string) string {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "clone")
	splitGit(t, filepath.Dir(dir), "clone", "-q", "-b", "main", remote, dir)
	splitGit(t, dir, "fetch", "-q", "origin", "+"+splitNotesRef+":"+splitNotesRef)
	splitGit(t, dir, "config", "user.name", "t")
	splitGit(t, dir, "config", "user.email", "t@example.com")

	return dir
}

// ledger is the remote's notes ref, or "" when the chain is unfounded.
func ledger(t *testing.T, repo string) string {
	t.Helper()

	return splitGit(t, repo, "for-each-ref", "--format=%(objectname)", splitNotesRef)
}

// cloneFlags names a remote the engine clones itself.
func cloneFlags(remote string) []string {
	return []string{"--clone", remote, "--committer", splitCommitter}
}

// dirFlags names a clone the caller holds.
func dirFlags(dir string) []string {
	return []string{"--git-dir", dir, "--committer", splitCommitter}
}

// chainArgs is `emit chain` against where, for rev, plus extra.
func (w *splitWorld) chainArgs(where []string, rev string, extra ...string) []string {
	return append(append([]string{
		"emit", "chain",
		"--policy", w.px.Policy, "--trusted-root", w.px.Root,
		"--repo", "acme/widget",
		"--ref", "refs/heads/main",
		"--rev", rev, "--claims", w.px.claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
	}, where...), extra...)
}

// mustChain runs `emit chain` and requires it to pass.
func (w *splitWorld) mustChain(t *testing.T, where []string, rev string, extra ...string) {
	t.Helper()

	if got := w.env.ran(t, w.chainArgs(where, rev, extra...)); got.Code != command.ExitOK {
		t.Fatalf("emit chain %v = %d: %s", extra, got.Code, got.Stderr)
	}
}

// sign runs the signing half and returns the directory it wrote.
func (w *splitWorld) sign(t *testing.T, where []string, rev string, extra ...string) string {
	t.Helper()

	out := filepath.Join(t.TempDir(), "links")
	w.mustChain(t, where, rev, append([]string{"--no-append", "--out", out}, extra...)...)

	return out
}

// appendArgs is `emit chain-append` against where for the links in dir.
func (w *splitWorld) appendArgs(where []string, dir string) []string {
	return append([]string{
		"emit", "chain-append",
		"--policy", w.px.Policy, "--trusted-root", w.px.Root,
		"--repo", "acme/widget", "--ref", "refs/heads/main",
		"--links", dir,
	}, where...)
}

// appendRun runs it.
func (w *splitWorld) appendRun(t *testing.T, where []string, dir string) clitest.Ran {
	t.Helper()

	return w.env.ran(t, w.appendArgs(where, dir))
}

// walk proves the chain of the remote's main the way `stele verify chain`
// does.
func (w *splitWorld) walk(t *testing.T, remote string) {
	t.Helper()

	w.walkOf(t, clone(t, remote), "refs/heads/main")
}

// walkOf is walk over one protected branch of the repository at dir. It
// returns how many links it proved.
func (w *splitWorld) walkOf(t *testing.T, dir, ref string) int {
	t.Helper()

	doc, err := policyfile.Load([]byte(clitest.MustRead(t, w.px.Policy)))
	if err != nil {
		t.Fatal(err)
	}

	p := doc.Verify()

	branch, err := p.Source.Branch(ref)
	if err != nil {
		t.Fatal(err)
	}

	r, err := sourcechain.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}

	h, err := r.HistoryAt(t.Context(), branch, branch.Ref())
	if err != nil {
		t.Fatal(err)
	}

	repo := verify.Repository{Owner: "acme", Name: "widget"}

	verdict, err := verify.Chain(p, repo, branch, h, digestBV{}, func(string, ...any) {})
	if err != nil {
		t.Fatalf("verify.Chain over the published ledger of %s = %v", ref, err)
	}

	return verdict.Links()
}

// linkNames lists the files a signing half wrote.
func linkNames(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}

	return names
}

// TestEmitChainNoAppendLeavesTheLedger: the signing half reads the
// ledger, writes the links it would have appended — a heal and the
// pushed revision, in order — and leaves every notes ref, local and
// remote, exactly as it found it, with no scratch ref behind. The
// links it wrote are ones verify accepts once appended.
func TestEmitChainNoAppendLeavesTheLedger(t *testing.T) {
	w := newSplitWorld(t)
	remote := w.remote(t)

	w.mustChain(t, cloneFlags(remote), splitGit(t, w.seed, "rev-parse", "HEAD"), "--genesis")

	two := w.commit(t, "two")
	three := w.commit(t, "three")
	w.publish(t, remote)

	local := clone(t, remote)
	localRefs := splitGit(t, local, "for-each-ref", "refs/notes/")
	remoteLedger := ledger(t, remote)

	links := w.sign(t, dirFlags(local), three)

	if got := splitGit(t, local, "for-each-ref", "refs/notes/"); got != localRefs {
		t.Fatalf("the signing half moved the local notes refs:\nbefore %s\nafter  %s", localRefs, got)
	}

	if got := ledger(t, remote); got != remoteLedger {
		t.Fatal("the signing half moved the remote ledger")
	}

	want := []string{"0001-" + two + ".json", "0002-" + three + ".json"}
	if got := linkNames(t, links); !slices.Equal(got, want) {
		t.Fatalf("links written = %v, want %v", got, want)
	}

	if got := w.appendRun(t, dirFlags(local), links); got.Code != command.ExitOK {
		t.Fatalf("emit chain-append = %d: %s", got.Code, got.Stderr)
	}

	w.walk(t, remote)
}

// TestEmitChainForASecondBranch: `emit chain` for the second protected
// branch founds, extends and heals that branch's own chain, in one piece
// and split, and writes and pushes only that branch's notes ref. Both
// branches then verify, though they share a commit and end apart.
func TestEmitChainForASecondBranch(t *testing.T) {
	const (
		stable    = "refs/heads/stable"
		stableRef = "refs/notes/chain/stable"
	)

	w := newSplitWorld(t)

	doc := strings.Replace(clitest.Policy, `"protectedBranches": [`, `"protectedBranches": [
      {"name": "stable", "notesRef": "`+stableRef+`", "targetLevel": "SLSA_SOURCE_LEVEL_3",
       "levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
         {"name": "ORG_SOURCE_GATED", "since": "2020-01-01T00:00:00Z"}]}]},`, 1)
	w.px.Policy = clitest.WritePolicy(t, doc)

	one := splitGit(t, w.seed, "rev-parse", "HEAD")
	remote := w.remote(t)
	where := append(cloneFlags(remote), "--ref", stable)
	notes := func(ref string) string { return splitGit(t, remote, "for-each-ref", "--format=%(objectname)", ref) }

	splitGit(t, w.seed, "push", "-q", remote, "main:"+stable)
	w.mustChain(t, cloneFlags(remote), one, "--genesis")

	mains := notes(splitNotesRef)

	// One commit, a link in each ledger.
	w.mustChain(t, where, one, "--genesis")

	splitGit(t, w.seed, "checkout", "-q", "-b", "stable")

	fix := w.commit(t, "a fix")
	splitGit(t, w.seed, "push", "-q", remote, "stable:"+stable)
	w.mustChain(t, where, fix)

	// Two more, of which only the second is emitted for: the signing half
	// heals the first.
	w.commit(t, "a second fix")
	third := w.commit(t, "a third fix")
	splitGit(t, w.seed, "push", "-q", remote, "stable:"+stable)

	links := w.sign(t, where, third)
	if got := w.appendRun(t, where, links); got.Code != command.ExitOK {
		t.Fatalf("emit chain-append = %d: %s", got.Code, got.Stderr)
	}

	if got := notes(splitNotesRef); got != mains {
		t.Errorf("emitting for stable moved main's ledger from %s to %s", mains, got)
	}

	if got, want := splitGit(t, remote, "for-each-ref", "--format=%(refname)", "refs/notes/"),
		stableRef+"\n"+splitNotesRef; got != want {
		t.Errorf("notes refs on the remote = %q, want the two ledgers and nothing else", got)
	}

	// main moves on, so neither branch's tip is on the other.
	splitGit(t, w.seed, "checkout", "-q", "main")
	two := w.commit(t, "two")
	w.publish(t, remote)
	w.mustChain(t, cloneFlags(remote), two)

	for ref, want := range map[string]int{"refs/heads/main": 2, stable: 4} {
		if got := w.walkOf(t, remote, ref); got != want {
			t.Errorf("the chain of %s has %d link(s), want %d", ref, got, want)
		}
	}
}

// TestEmitChainSplitMatchesOnePiece: on two identical repositories,
// `emit chain` in one piece and the two halves in order publish the
// same ledger: commit for commit the same tree, so every note byte for
// byte, under the same author, committer and message. The dates are the
// moment each half ran, so the commit ids differ.
func TestEmitChainSplitMatchesOnePiece(t *testing.T) {
	w := newSplitWorld(t)
	one := splitGit(t, w.seed, "rev-parse", "HEAD")
	whole, split := w.remote(t), w.remote(t)

	w.mustChain(t, cloneFlags(whole), one, "--genesis")
	splitGit(t, split, "fetch", "-q", whole, splitNotesRef+":"+splitNotesRef)

	if ledger(t, whole) != ledger(t, split) {
		t.Fatal("the two repositories do not start identical")
	}

	w.commit(t, "two")
	three := w.commit(t, "three")
	w.publish(t, whole)
	w.publish(t, split)

	w.mustChain(t, cloneFlags(whole), three)

	links := w.sign(t, cloneFlags(split), three)
	if got := w.appendRun(t, cloneFlags(split), links); got.Code != command.ExitOK {
		t.Fatalf("emit chain-append = %d: %s", got.Code, got.Stderr)
	}

	published := func(repo string) string {
		return splitGit(t, repo, "log", "--format=%T %an <%ae> %cn <%ce> %B", splitNotesRef)
	}

	if got, want := published(split), published(whole); got != want {
		t.Fatalf("the halves published:\n%s\n--- the one-piece emitter:\n%s", got, want)
	}

	w.walk(t, split)
}

// TestEmitChainSplitGenesis: genesis works through both halves, and
// the append half refuses to found a chain that already has a link —
// two founding links signed against the same empty ledger, the second
// appended after the first.
func TestEmitChainSplitGenesis(t *testing.T) {
	w := newSplitWorld(t)
	one := splitGit(t, w.seed, "rev-parse", "HEAD")
	two := w.commit(t, "two")
	remote := w.remote(t)

	first := w.sign(t, cloneFlags(remote), one, "--genesis")
	second := w.sign(t, cloneFlags(remote), two, "--genesis")

	if ledger(t, remote) != "" {
		t.Fatal("the signing half founded the remote ledger")
	}

	if got := w.appendRun(t, cloneFlags(remote), first); got.Code != command.ExitOK {
		t.Fatalf("emit chain-append of the founding link = %d: %s", got.Code, got.Stderr)
	}

	w.walk(t, remote)

	founded := ledger(t, remote)

	got := w.appendRun(t, cloneFlags(remote), second)
	if got.Code != command.ExitRefused ||
		!strings.Contains(got.Stderr, "genesis refused — a chain link already exists on this history") {
		t.Fatalf("second founding = %d: %s; want the genesis refusal", got.Code, got.Stderr)
	}

	if ledger(t, remote) != founded {
		t.Fatal("a refused founding moved the remote ledger")
	}
}

// TestEmitChainNamesItsCommitter: --git-dir is no exception to
// --committer. Every commit of the published ledger is the one it names,
// from `emit chain` and from `emit chain-append`, though the clone's
// config names another (stele#679).
func TestEmitChainNamesItsCommitter(t *testing.T) {
	for _, tt := range []struct {
		name string
		emit func(t *testing.T, w *splitWorld, local, rev string)
	}{
		{"emit chain", func(t *testing.T, w *splitWorld, local, rev string) {
			t.Helper()
			w.mustChain(t, dirFlags(local), rev)
		}},
		{"emit chain-append", func(t *testing.T, w *splitWorld, local, rev string) {
			t.Helper()

			links := w.sign(t, dirFlags(local), rev)
			if got := w.appendRun(t, dirFlags(local), links); got.Code != command.ExitOK {
				t.Fatalf("emit chain-append = %d: %s", got.Code, got.Stderr)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newSplitWorld(t)
			remote := w.remote(t)
			w.mustChain(t, cloneFlags(remote), splitGit(t, w.seed, "rev-parse", "HEAD"), "--genesis")

			two := w.commit(t, "two")
			w.publish(t, remote)
			tt.emit(t, w, clone(t, remote), two)

			const line = splitCommitter + " / " + splitCommitter

			// The founding commit and the one this run published.
			got := splitGit(t, remote, "log", "--format=%an <%ae> / %cn <%ce>", splitNotesRef)
			if want := line + "\n" + line; got != want {
				t.Errorf("the ledger's authors / committers:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// TestEmitChainRefusesANameGitRefuses: git will not write as some names,
// and the run learns it before anything is signed
// (monumental-archive/.github#236).
func TestEmitChainRefusesANameGitRefuses(t *testing.T) {
	w := newSplitWorld(t)
	remote := w.remote(t)
	one := splitGit(t, w.seed, "rev-parse", "HEAD")
	w.mustChain(t, cloneFlags(remote), one, "--genesis")

	two := w.commit(t, "two")
	w.publish(t, remote)

	before := ledger(t, remote)

	for _, where := range [][]string{{"--clone", remote}, {"--git-dir", clone(t, remote)}} {
		t.Run(where[0], func(t *testing.T) {
			signed := 0
			w.env.signs(interruptingSigner{Signer: digestSigner{}, interrupt: func() {}, signed: &signed})

			got := w.env.ran(t, w.chainArgs(where, two, "--committer", "<> <attest@example.test>"))

			const want = `emit: preflight: gitrepo: git will not write as "<>" <attest@example.test>: `
			if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, want) {
				t.Errorf("emit chain = %d: %s; want it to name %q", got.Code, got.Stderr, want)
			}

			if signed != 0 {
				t.Errorf("signed %d statement(s) for a ledger git will not write", signed)
			}

			if ledger(t, remote) != before {
				t.Error("a refused run moved the remote ledger")
			}
		})
	}
}

// tamperLink rewrites a link file's provenance bundle to cover other
// bytes — a link edited after it was signed.
func tamperLink(t *testing.T, dir string) {
	t.Helper()

	names := linkNames(t, dir)
	path := filepath.Join(dir, names[0])

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	link, err := jsonx.DecodeBytes[chain.Note](raw)
	if err != nil {
		t.Fatal(err)
	}

	link.Provenance.Bundle, err = jsonx.Marshal(digestBundle{SAN: splitIdentity, Digest: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}

	out, err := jsonx.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, append(out, '\n'), command.OwnerRW); err != nil {
		t.Fatal(err)
	}
}

// TestEmitChainAppendRefusals: a tampered link, a ledger that moved
// before the append read it, and a ledger that moved between the
// append's read and its push — each refused by name, and the remote
// ledger is exactly what it was before the append ran.
func TestEmitChainAppendRefusals(t *testing.T) {
	for _, tt := range []struct {
		name string
		// arrange signs, perhaps disturbs the world, and returns the
		// links and where the append half runs.
		arrange func(t *testing.T, w *splitWorld, remote, two string) (string, []string)
		want    string
	}{
		{
			name: "a tampered link file",
			arrange: func(t *testing.T, w *splitWorld, remote, two string) (string, []string) {
				t.Helper()

				links := w.sign(t, cloneFlags(remote), two)
				tamperLink(t, links)

				return links, cloneFlags(remote)
			},
			want: "the links are refused — the verify walk refuses the chain they would extend: " +
				"verify: link at %s: provenance refused",
		},
		{
			name: "the ledger moved before the append read it",
			arrange: func(t *testing.T, w *splitWorld, remote, two string) (string, []string) {
				t.Helper()

				links := w.sign(t, cloneFlags(remote), two)
				w.mustChain(t, cloneFlags(remote), two)

				return links, cloneFlags(remote)
			},
			want: "the ledger moved under this run — %s already carries a link; re-run the signing job",
		},
		{
			name: "the ledger moved between the append's read and its push",
			arrange: func(t *testing.T, w *splitWorld, remote, two string) (string, []string) {
				t.Helper()

				local := clone(t, remote)
				links := w.sign(t, dirFlags(local), two)

				// A competing run an hour later: with the clock pinned
				// it would publish byte-identical notes, and a push of
				// the same ledger is no race at all.
				w.env.stamps(time.Date(2026, 8, 19, 13, 0, 0, 0, time.UTC))
				w.mustChain(t, cloneFlags(remote), two)

				return links, dirFlags(local)
			},
			want: "notes push rejected — the ledger moved under this run; re-run it from the signing job",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newSplitWorld(t)
			remote := w.remote(t)
			w.mustChain(t, cloneFlags(remote), splitGit(t, w.seed, "rev-parse", "HEAD"), "--genesis")

			two := w.commit(t, "two")
			w.publish(t, remote)

			links, where := tt.arrange(t, w, remote, two)
			before := ledger(t, remote)

			got := w.appendRun(t, where, links)

			want := strings.Replace(tt.want, "%s", two, 1)

			if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, want) {
				t.Fatalf("emit chain-append = %d: %s; want it to name %q", got.Code, got.Stderr, want)
			}

			if ledger(t, remote) != before {
				t.Fatal("a refused append moved the remote ledger")
			}
		})
	}
}

// TestEmitChainSplitUsageRefusals: the flag contradictions of both
// halves, each refused by name before anything opens the repository.
func TestEmitChainSplitUsageRefusals(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := emitFiles(t)
	nonEmpty := t.TempDir()

	if err := os.WriteFile(filepath.Join(nonEmpty, "stray"), nil, command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	chainCmd := func(extra ...string) []string {
		return append([]string{
			"emit", "chain", "--repo", "acme/widget",
			"--policy", px.Policy, "--trusted-root", px.Root, "--git-dir", "x", "--committer", splitCommitter,
			"--claims", px.claims,
		}, extra...)
	}

	appendArgs := func(extra ...string) []string {
		return append([]string{
			"emit", "chain-append", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
		}, extra...)
	}

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no-append without out", chainCmd("--no-append"), "--no-append needs --out"},
		{"out without no-append", chainCmd("--out", t.TempDir()), "--out is the --no-append hand-off"},
		{"append: no repository", appendArgs("--links", t.TempDir()), "--git-dir is required without --clone"},
		{
			"append: git-dir alongside clone",
			appendArgs("--git-dir", "x", "--clone", "https://example.test/acme/widget.git"),
			"--git-dir cannot accompany --clone",
		},
		{"append: links missing", appendArgs(dirFlags("x")...), "--links is required"},
		{
			"append: links directory absent",
			appendArgs(append(dirFlags("x"), "--links", filepath.Join(t.TempDir(), "absent"))...),
			"link directory",
		},
		{
			"append: a stray file among the links",
			appendArgs(append(dirFlags("x"), "--links", nonEmpty)...),
			"stray in the link directory is not a link file",
		},
		{
			"append: takes no machinery digest",
			appendArgs(append(dirFlags("x"), "--links", t.TempDir(), "--machinery-digest", strings.Repeat("b", 40))...),
			"flag provided but not defined: -machinery-digest",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

// TestEmitCommitterRefusals: both halves, over either repository, refuse
// a run that does not say who writes the ledger, as a usage error: before
// anything is opened (stele#679).
func TestEmitCommitterRefusals(t *testing.T) {
	px := emitFiles(t)

	for _, tt := range []struct {
		name      string
		committer []string
		want      string
	}{
		{"none", nil, "--committer \"\" is not `Name <email>`"},
		{"no email", []string{"--committer", "nobody"}, "--committer \"nobody\" is not `Name <email>`"},
		{"never opened", []string{"--committer", "n e>"}, "--committer \"n e>\" is not `Name <email>`"},
		{"never closed", []string{"--committer", "n <e"}, "--committer \"n <e\" is not `Name <email>`"},
		{"an address alone", []string{"--committer", "<e>"}, `--committer "<e>" names no author`},
		{"a blank name", []string{"--committer", " <e>"}, `--committer " <e>" names no author`},
		{"both blank", []string{"--committer", "<>"}, `--committer "<>" names no author`},
		{"a blank address", []string{"--committer", "n < >"}, `--committer "n < >" names no author`},
	} {
		for _, mode := range []string{emitChain, emitChainAppend} {
			for _, where := range []string{"--clone", "--git-dir"} {
				t.Run(tt.name+"/"+mode+" "+where, func(t *testing.T) {
					got := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}).ran(t, append([]string{
						"emit", mode, "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
						where, t.TempDir(),
					}, tt.committer...))

					if want := "emit " + mode + ": " + tt.want; got.Code != command.ExitUsage || !strings.Contains(got.Stderr, want) {
						t.Errorf("Run = %d, stderr %q; want %d naming %q", got.Code, got.Stderr, command.ExitUsage, want)
					}
				})
			}
		}
	}
}

// TestEmitCommitterHelp: both halves say what --committer takes, that it
// is required, and that nothing stands in for it.
func TestEmitCommitterHelp(t *testing.T) {
	t.Parallel()

	const want = "  -committer Name <email>\n" +
		"    \tName <email> that authors and commits every note this run writes (required): it lands in a " +
		"permanent ledger, so none is taken from a git config, the environment or the machine\n"

	for _, mode := range []string{emitChain, emitChainAppend} {
		if got := newEmitTestEnv(t).ran(t, []string{"emit", mode, "-h"}); got.Code != command.ExitOK ||
			!strings.Contains(got.Stdout, want) {
			t.Errorf("emit %s -h = %d: %s\nwant it to hold %q", mode, got.Code, got.Stdout, want)
		}
	}
}

// stagingGit is the scripted git with a staging ledger whose every
// step can be made to fail.
type stagingGit struct {
	*fakeEmitGit

	stageErr, releaseErr, noteErr error
	staged                        bool
}

func (g *stagingGit) StageNotes(context.Context) (func(context.Context) error, error) {
	if g.stageErr != nil {
		return nil, g.stageErr
	}

	g.staged = true

	return func(context.Context) error {
		g.staged = false

		return g.releaseErr
	}, nil
}

func (g *stagingGit) Note(ctx context.Context, rev string) ([]byte, error) {
	if g.noteErr != nil && len(g.notes) > 0 {
		return nil, g.noteErr
	}

	return g.fakeEmitGit.Note(ctx, rev)
}

// TestEmitChainSplitRefusals: every guard branch of the CLI's two
// halves that the real-git tests cannot reach — each asserting its
// message and its exit code.
func TestEmitChainSplitRefusals(t *testing.T) {
	px := emitFiles(t)

	signArgs := func(out string) []string {
		return append(chainArgs(px), "--no-append", "--out", out)
	}

	for _, tt := range []struct {
		name string
		g    chainGit
		args func(t *testing.T) []string
		want string
	}{
		{
			name: "staging fails",
			g:    &stagingGit{fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}, stageErr: errors.New("refs locked")},
			args: func(t *testing.T) []string {
				t.Helper()

				return signArgs(t.TempDir())
			},
			want: "refs locked",
		},
		{
			name: "the signing half refuses",
			g:    &stagingGit{fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{emitRev: emitLink(t)}}},
			args: func(t *testing.T) []string {
				t.Helper()

				return signArgs(t.TempDir())
			},
			want: "genesis refused",
		},
		{
			name: "a staged note cannot be read back",
			g: &stagingGit{
				fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}, noteErr: errors.New("object store torn"),
			},
			args: func(t *testing.T) []string {
				t.Helper()

				return signArgs(t.TempDir())
			},
			want: "object store torn",
		},
		{
			name: "the links cannot be written",
			g:    &stagingGit{fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}},
			args: func(t *testing.T) []string {
				t.Helper()

				out := t.TempDir()
				if err := os.WriteFile(filepath.Join(out, "stray"), nil, command.OwnerRW); err != nil {
					t.Fatal(err)
				}

				return signArgs(out)
			},
			want: "--out: emit: link directory ",
		},
		{
			name: "the staging cannot be released",
			g: &stagingGit{
				fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}, releaseErr: errors.New("scratch ref stuck"),
			},
			args: func(t *testing.T) []string {
				t.Helper()

				return signArgs(t.TempDir())
			},
			want: "scratch ref stuck",
		},
		{
			name: "the signing half refuses and the staging cannot be released",
			g: &stagingGit{
				fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}},
				noteErr:     errors.New("object store torn"), releaseErr: errors.New("scratch ref stuck"),
			},
			args: func(t *testing.T) []string {
				t.Helper()

				return signArgs(t.TempDir())
			},
			want: "object store torn",
		},
		{
			name: "the append half's repository cannot be opened",
			args: func(t *testing.T) []string {
				t.Helper()

				return []string{
					"emit", "chain-append", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
					"--clone", filepath.Join(t.TempDir(), "absent"), "--committer", splitCommitter, "--links", t.TempDir(),
				}
			},
			want: "gitrepo: fetching refs/heads/main from ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
			e.emitsChain(t, tt.g, nil)

			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args(t), &stdout, &stderr); code != command.ExitRefused {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}

			if sg, ok := tt.g.(*stagingGit); ok && sg.staged {
				t.Error("the staging was left in place")
			}
		})
	}
}

// lastReadLost is a staged ledger whose last read fails: the one that
// takes the links back out to be handed over.
type lastReadLost struct {
	stagingGit

	reads, last int
}

func (g *lastReadLost) Note(ctx context.Context, rev string) ([]byte, error) {
	g.reads++
	if g.reads == g.last {
		return nil, errors.New("object store torn")
	}

	return g.stagingGit.Note(ctx, rev)
}

// TestEmitChainCannotReadItsLinksBack: a link signed and stored that
// cannot be read back is not handed over.
func TestEmitChainCannotReadItsLinksBack(t *testing.T) {
	t.Parallel()

	px := emitFiles(t)
	sign := func(last int) (*lastReadLost, clitest.Ran, string) {
		g := &lastReadLost{fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}, last: last}
		e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.emitsChain(t, g, nil)

		out := filepath.Join(t.TempDir(), "links")

		return g, e.ran(t, append(chainArgs(px), "--no-append", "--out", out)), out
	}

	whole, got, _ := sign(0)
	if got.Code != command.ExitOK {
		t.Fatalf("%+v, want the links written", got)
	}

	_, got, out := sign(whole.reads)
	if want := "emit: reading the staged note for " + emitRev + ": object store torn\n"; got.Code != command.ExitRefused ||
		got.Stderr != want {
		t.Errorf("%+v, want %d and %q", got, command.ExitRefused, want)
	}

	if written(out) {
		t.Error("a run that lost a link wrote its links out")
	}
}

// TestEmitStagesUnderItsOwnName: each mode that stages files does it in
// one directory named for it, which the run removes.
func TestEmitStagesUnderItsOwnName(t *testing.T) {
	clitest.LeavesNothing(t, func() {
		staging := os.Getenv("TMPDIR")
		holds := func(t *testing.T, name string) {
			t.Helper()

			if found, err := filepath.Glob(filepath.Join(staging, name)); err != nil || len(found) != 1 {
				t.Errorf("staging directories of the name %s: %v, %v, want one", name, found, err)
			}
		}

		px := emitFiles(t)
		e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.emitsChain(t, &fakeEmitGit{notes: map[string][]byte{}}, nil)
		e.newSigner = func(string) emit.Signer {
			holds(t, "stele-emit-*")

			return fakeEmitSigner{}
		}

		if got := e.ran(t, chainArgs(px)); got.Code != command.ExitOK {
			t.Fatalf("emit chain: %+v", got)
		}

		e.openEmitGit = func(context.Context, string, string, string, string, gitrepo.Author) (chainGit, error) {
			holds(t, "stele-emit-*")

			return nil, errors.New("stop here")
		}
		if got := e.ran(t, []string{
			"emit", "chain-append", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
			"--git-dir", "x", "--committer", splitCommitter, "--links", t.TempDir(),
		}); got.Stderr != "stop here\n" {
			t.Fatalf("emit chain-append: %+v", got)
		}

		w := newSourceWorld(t)
		w.build(t)
		w.env.newSigner = func(string) emit.Signer {
			holds(t, "stele-source-verdict-*")

			return registeringSigner{bv: w.BV}
		}

		if got := w.emitSource(t, sourcePolicy(t, true)); got.Code != command.ExitOK {
			t.Fatalf("emit source-vsa: %+v", got)
		}
	})
}

// TestEmitChainAppendStagingDirectory: the append half, like the
// one-piece emitter, refuses before anything when it cannot make its
// staging directory.
func TestEmitChainAppendStagingDirectory(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)
	links := t.TempDir()

	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"emit", "chain-append", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
		"--git-dir", "x", "--committer", splitCommitter, "--links", links,
	}, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "staging directory") {
		t.Fatalf("Run = %d, stderr %q; want the staging-directory refusal", code, stderr.String())
	}
}

// emitLink is a genesis link the scripted engine emits — a note that
// decodes as a link, so a second founding on it is refused.
func emitLink(t *testing.T) []byte {
	t.Helper()

	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	if code := e.run(t.Context(), chainArgs(px), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("founding the fixture link = %d: %s", code, stderr.String())
	}

	return g.notes[emitRev]
}
