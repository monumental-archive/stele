// The source verdict leg of `emit vsa` (stele#391), end to end through
// the verb over a real repository: a release world whose provenance
// folds to a commit carrying a verified chain link, a signed release
// tag on that commit, and a signer that registers what it signs with
// the truthful verifier — so the emitter's own read-back judges the
// exact bytes it is about to write.

package emitcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	srcLinkSAN    = "https://github.com/acme/widget/.github/workflows/source-attest.yml@refs/heads/main"
	srcVerdictSAN = "https://github.com/acme/canon/.github/workflows/verify-release.yml@" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	srcMinter = "release-mint[bot]"
)

// sourceWorld is the release world plus the repository its source
// verdict reads.
type sourceWorld struct {
	*clitest.ReleaseWorld

	// env is what the world's commands are handed.
	env *emitEnv

	repo   *gittest.Repo
	commit string
	// tagged is the commit the release tag points at.
	tagged string
	// lastFloor, lastIdentity and lastRoot record what the tag check asked
	// of the signature verifier.
	lastFloor    trust.TagFloor
	lastIdentity trust.TagIdentity
	lastRoot     string
}

// signedLink renders a version-3 chain link on rev whose two halves the
// truthful verifier accepts under the source identity.
func (w *sourceWorld) signedLink(t *testing.T, rev string, levels []string) []byte {
	t.Helper()

	subject := []any{map[string]any{
		"digest":      map[string]any{"gitCommit": rev},
		"annotations": map[string]any{"sourceRefs": []any{"refs/heads/main"}},
	}}

	prov := clitest.MustMarshal(t, map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subject,
		"predicateType": "https://acme.example/attestations/source-provenance/v1",
		"predicate": map[string]any{
			"repository": "acme/widget", "ref": "refs/heads/main", "commitTime": "2026-08-01T00:00:00Z",
			"controls":   []any{map[string]any{"property": "ORG_SOURCE_GATED", "evidence": map[string]any{}}},
			"ledgerPrev": nil,
		},
	})

	summary := clitest.MustMarshal(t, map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subject,
		"predicateType": "https://slsa.dev/verification_summary/v1",
		"predicate": map[string]any{
			"verifier":           map[string]any{"id": srcLinkSAN},
			"resourceUri":        "git+https://github.com/acme/widget",
			"policy":             map[string]any{"uri": "https://github.com/acme/canon/tree/v1.0.0"},
			"verificationResult": "PASSED",
			"verifiedLevels":     levels,
		},
	})

	half := func(name string, stmt []byte) map[string]any {
		raw := []byte(`{"prepared":"link-` + name + `-` + rev[:8] + `"}`)
		w.BV.ByRaw[string(raw)] = &clitest.Prepared{
			Raw: raw, SAN: srcLinkSAN,
			Digests: map[string]bool{chain.SHA256Hex(dsse.PAE(chain.StatementType, stmt)): true},
		}

		bundle, err := jsonx.DecodeBytes[map[string]any](raw)
		if err != nil {
			t.Fatal(err)
		}

		return map[string]any{
			"payloadType": chain.StatementType,
			"statement":   b64Std(stmt),
			"bundle":      *bundle,
		}
	}

	return clitest.MustMarshal(t, map[string]any{
		"version":    3,
		"provenance": half("prov", prov),
		"vsa":        half("vsa", summary),
	})
}

// newSourceWorld builds the clean world: one linked genesis commit on
// main, a signed annotated release tag on it by the minting tagger,
// and the release's provenance folded to that commit.
func newSourceWorld(t *testing.T) *sourceWorld {
	t.Helper()

	w := &sourceWorld{ReleaseWorld: clitest.NewReleaseWorld(), repo: gittest.New(t)}
	w.commit = w.repo.Commit("feat: the release")
	w.tagged = w.commit

	// The provenance names this repository's real commit.
	prov := w.BV.ByRaw[`{"prepared": "provenance"}`]
	prov.Statement = bytes.ReplaceAll(prov.Statement, []byte(clitest.ReleaseRev), []byte(w.commit))

	return w
}

// build lays the notes and the tag, and scripts what the leg is handed:
// the release's verifier and store, a signer that registers its bundles
// with the truthful verifier, and a tag verifier that records what it
// was asked.
func (w *sourceWorld) build(t *testing.T) {
	t.Helper()

	w.repo.Note("refs/notes/commits", w.commit, w.signedLink(t, w.commit, []string{"SLSA_SOURCE_LEVEL_3"}))
	w.repo.Annotated(clitest.ReleaseTag, w.tagged, srcMinter, true)

	w.script(t, w.Store, registeringSigner{bv: w.BV}, nil)
}

// script builds the environment over the world's truthful verifier.
func (w *sourceWorld) script(t *testing.T, store verify.Store, s emit.Signer, tagErr error) {
	t.Helper()

	w.env = scriptedEmit(t, w.BV, store)
	w.env.signs(s)
	// The instant both verdicts are stamped with.
	w.env.stamps(time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC))
	w.env.verifyTagSignature = func(
		_ context.Context, root, _, _ []byte, id trust.TagIdentity, floor trust.TagFloor,
	) (*trust.TagVerdict, error) {
		w.lastFloor, w.lastIdentity, w.lastRoot = floor, id, string(root)
		if tagErr != nil {
			return nil, tagErr
		}

		return &trust.TagVerdict{SAN: "https://github.com/acme/mint", Depth: floor}, nil
	}
}

// registeringSigner plays the verdict identity: what it signs, the
// truthful verifier will verify under that identity and pin.
type registeringSigner struct {
	bv       clitest.TruthfulBV
	checkErr error
	signErr  error
	// unregistered signs without telling the verifier — a bundle that
	// will not prove as published.
	unregistered bool
	// torn answers with bytes that are no bundle.
	torn bool
}

func (s registeringSigner) Check(context.Context) error { return s.checkErr }

func (s registeringSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	if s.signErr != nil {
		return nil, s.signErr
	}

	if s.torn {
		return []byte("{"), nil
	}

	// One bundle per payload, so a run signing two verdicts keeps both.
	raw := []byte(`{"prepared":"source-verdict-` + chain.SHA256Hex(payload) + `"}`)
	if !s.unregistered {
		s.bv.ByRaw[string(raw)] = &clitest.Prepared{
			Raw: raw, SAN: srcVerdictSAN,
			Digests:    map[string]bool{chain.SHA256Hex(payload): true},
			Extensions: certificate.Extensions{BuildSignerDigest: strings.Repeat("b", 40)},
		}
	}

	return raw, nil
}

// sourcePolicy writes the world's policy: the test document, declaring
// the tag obligation with the given repositories unsigned, and naming
// the source verdict's asset when one is owed.
func sourcePolicy(t *testing.T, owed bool, unsigned ...string) string {
	t.Helper()

	asset := ""
	if owed {
		asset = `"sourceVerdictBundle": "source-verdict.json", `
	}

	return clitest.WritePolicy(t, clitest.WithSections(t, clitest.Policy, evidenceDeclaring(asset)+`, `+
		`"tags": {"tagPattern": "^v[0-9]", "taggerName": "`+srcMinter+`", `+
		`"identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "observer-timestamp"}, `+
		`"unsigned": `+string(clitest.MustMarshal(t, append([]string{}, unsigned...)))+`}`))
}

// evidenceDeclaring is an evidence section over one class, with the
// given members added.
func evidenceDeclaring(members string) string {
	return `"evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt", ` + members +
		`"umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json", ` +
		`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}`
}

// sourceRun is one emit invocation with its outputs.
type sourceRun struct {
	clitest.Ran

	predicate, source string
}

// run runs one emit command line in the world's environment.
func (w *sourceWorld) run(t *testing.T, args []string, run sourceRun) sourceRun {
	t.Helper()

	run.Ran = w.env.ran(t, args)

	return run
}

// emitSource runs `emit source-vsa` for the release tag over the
// world's clone; extra flags are appended last, so they win.
func (w *sourceWorld) emitSource(t *testing.T, policyPath string, extra ...string) sourceRun {
	t.Helper()

	args, run := w.sourceArgs(t, policyPath)

	return w.run(t, append(args, extra...), run)
}

// sourceArgs is that command line, and where it writes.
func (w *sourceWorld) sourceArgs(t *testing.T, policyPath string) ([]string, sourceRun) {
	t.Helper()

	px := clitest.NewInputs(t)
	run := sourceRun{source: filepath.Join(t.TempDir(), "source.json")}

	return []string{
		"emit", "source-vsa",
		"--policy", policyPath, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--git-dir", w.repo.Dir, "--out", run.source,
	}, run
}

// emitVSA runs `emit vsa` for the release under the given policy, with
// the published source verdict when given.
func (w *sourceWorld) emitVSA(t *testing.T, policyPath, sourceVerdict string, extra ...string) sourceRun {
	t.Helper()

	args, run := w.vsaArgs(t, policyPath, sourceVerdict)

	return w.run(t, append(args, extra...), run)
}

// vsaArgs is that command line, and where it writes.
func (w *sourceWorld) vsaArgs(t *testing.T, policyPath, sourceVerdict string) ([]string, sourceRun) {
	t.Helper()

	px := clitest.NewInputs(t)
	manifests := w.Manifests(t)
	run := sourceRun{predicate: filepath.Join(t.TempDir(), "vsa.json")}

	args := []string{
		"emit", "vsa",
		"--policy", policyPath, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--out", run.predicate,
		"--git-dir", w.repo.Dir,
	}

	if sourceVerdict != "" {
		args = append(args, "--source-verdict", sourceVerdict)
	}

	return args, run
}

func written(path string) bool {
	_, err := os.Stat(path)

	return err == nil
}

// taglessPolicy declares an evidence section and no tag obligation.
func taglessPolicy(t *testing.T) string {
	t.Helper()

	return clitest.WritePolicy(t, clitest.WithSections(t, clitest.Policy, evidenceDeclaring("")))
}

// TestEmitSourceVSAWritesTheEnvelopeWithoutARelease (stele#468): the
// mode writes the envelope from a clone with a signed tag and a chain
// link, against a store that refuses every read — it reads no release,
// no store and no registry. The envelope is the one a consumer's read
// accepts, and the tag was judged at the declared floor.
func TestEmitSourceVSAWritesTheEnvelopeWithoutARelease(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)
	w.script(t, clitest.ScriptedStore{Err: errors.New("the store was read — this mode reads none")},
		registeringSigner{bv: w.BV}, nil)

	run := w.emitSource(t, sourcePolicy(t, true))
	if run.Code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", run.Code, run.Stdout, run.Stderr)
	}

	env, err := os.ReadFile(run.source)
	if err != nil {
		t.Fatalf("the envelope was not written: %v", err)
	}

	if w.lastFloor != trust.TagFloorObserverTimestamp ||
		w.lastIdentity.Issuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("tag judged at floor %q under %+v — want the declared floor and identity",
			w.lastFloor, w.lastIdentity)
	}

	if want := clitest.MustRead(t, clitest.NewInputs(t).Root); w.lastRoot != want {
		t.Errorf("tag judged under the root %q, want the run's own", w.lastRoot)
	}

	vp := loadTestPolicy(t)

	g, err := sourcechain.Open(t.Context(), w.repo.Dir)
	if err != nil {
		t.Fatal(err)
	}

	c := verify.Coords{Owner: "acme", Repo: "widget", Tag: clitest.ReleaseTag}
	chains := verify.NewProtectedChains(vp, c.Repository(), g, w.BV, func(string, ...any) {})
	pins := verify.Pins{Signer: strings.Repeat("a", 40), Machinery: strings.Repeat("b", 40)}

	got, err := verify.SourceVSA(t.Context(), vp, c, pins, w.commit, chains, bytes.TrimSpace(env), w.BV)
	if err != nil {
		t.Fatalf("the written envelope does not read back: %v", err)
	}

	if strings.Join(got.Levels(), " ") != "SLSA_SOURCE_LEVEL_3" {
		t.Errorf("levels = %v, want the link's", got.Levels())
	}
}

// TestEmitSourceVSARefusals: every check the producer makes refuses by
// name and writes nothing.
func TestEmitSourceVSARefusals(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, w *sourceWorld)
		policy func(t *testing.T) string
		tagger string
		// unsigned lays the tag without a signature block.
		unsigned bool
		tagErr   error
		signer   *registeringSigner
		extra    []string
		code     int
		want     string
	}{
		{
			name: "no tags section", policy: taglessPolicy, code: command.ExitUsage,
			want: "the policy declares no tags section — a source verdict binds a signed tag",
		},
		{name: "no asset named", policy: func(t *testing.T) string {
			t.Helper()

			return sourcePolicy(t, false)
		}, code: command.ExitUsage, want: "declares no evidence.sourceVerdictBundle — nobody owes a source verdict"},
		{name: "no evidence section", policy: func(t *testing.T) string {
			t.Helper()

			return clitest.WithoutSection(t, sourcePolicy(t, false), "evidence")
		}, code: command.ExitUsage, want: "declares no evidence.sourceVerdictBundle — nobody owes a source verdict"},
		{name: "a lightweight tag", setup: func(t *testing.T, w *sourceWorld) {
			t.Helper()
			w.repo.Lightweight(clitest.ReleaseTag, w.commit)
		}, tagger: "-", code: command.ExitRefused, want: "is lightweight"},
		{
			name: "a tag by another tagger", tagger: "someone", code: command.ExitRefused,
			want: `made by tagger "someone", not the minting identity`,
		},
		{
			name: "a tag by a tagger before it by name", tagger: "a bot", code: command.ExitRefused,
			want: `emit: source verdict: tag v1.2.3 was made by tagger "a bot", not the minting identity "release-mint[bot]"`,
		},
		{name: "no chain link at the target", setup: func(t *testing.T, w *sourceWorld) {
			t.Helper()
			w.tagged = w.repo.Commit("feat: past the ledger")
		}, code: command.ExitRefused, want: "carries no verified chain link on a declared protected branch"},
		{
			name: "the tag's signature fails", tagErr: errors.New("chain untrusted"), code: command.ExitRefused,
			want: "tag " + clitest.ReleaseTag + " signature refused (floor observer-timestamp): chain untrusted",
		},
		{
			name: "the tag is not fetched", tagger: "-", code: command.ExitRefused,
			want: "emit: source verdict: tag " + clitest.ReleaseTag + " is not in the clone — fetch it",
		},
		{
			name: "a repository declared unsigned", policy: func(t *testing.T) string {
				t.Helper()

				return sourcePolicy(t, true, "widget")
			}, code: command.ExitUsage,
			want: "acme/widget@" + clitest.ReleaseTag +
				" owes no source verdict: tags.unsigned names widget, whose release tags" +
				" carry no signature",
		},
		{
			name: "an unsigned tag", unsigned: true, code: command.ExitRefused,
			want: "tag " + clitest.ReleaseTag + " is unsigned",
		},
		{
			name: "the clone cannot be opened", extra: []string{"--git-dir", "/nonexistent"}, code: command.ExitRefused,
			want: "emit: source verdict:",
		},
		{
			name: "the signer is unusable", signer: &registeringSigner{checkErr: errors.New("no cosign")},
			code: command.ExitRefused, want: "emit: source verdict: no cosign\n",
		},
		{
			name: "signing fails", signer: &registeringSigner{signErr: errors.New("no token")}, code: command.ExitRefused,
			want: "signing: no token",
		},
		{
			name: "the signed verdict does not verify", signer: &registeringSigner{unregistered: true},
			code: command.ExitRefused, want: "the source verdict just signed does not verify as published",
		},
		{name: "a protected branch's walk refuses", setup: func(t *testing.T, w *sourceWorld) {
			t.Helper()
			w.repo.Note("refs/notes/commits", w.commit, w.signedLink(t, strings.Repeat("e", 40), nil))
		}, code: command.ExitRefused, want: "emit: source verdict for v1.2.3: "},
		{name: "a link that claims no level", setup: func(t *testing.T, w *sourceWorld) {
			t.Helper()
			w.repo.Note("refs/notes/commits", w.commit, w.signedLink(t, w.commit, []string{}))
		}, code: command.ExitRefused, want: "claims no level to copy"},
		{
			name: "a policy with no address", extra: []string{"--policy-uri", ""}, code: command.ExitRefused,
			want: "verify: source verdict predicate: ",
		},
		{
			name: "a signature that is no bundle", signer: &registeringSigner{torn: true}, code: command.ExitRefused,
			want: "emit: source verdict: jsonx: ",
		},
		{
			name: "an unwritable output", extra: []string{"--out", "/nonexistent/dir/source.json"}, code: command.ExitRefused,
			want: "emit: writing the source verdict",
		},
		{name: "no tag", extra: []string{"--tag", ""}, code: command.ExitUsage, want: "--tag is required"},
		{
			name: "no policy", extra: []string{"--policy", ""}, code: command.ExitUsage,
			want: "--policy is required",
		},
		{name: "no clone", extra: []string{"--git-dir", ""}, code: command.ExitUsage, want: "--git-dir is required"},
		{name: "no output", extra: []string{"--out", ""}, code: command.ExitUsage, want: "--out is required"},
		{
			name: "the machinery version selects nothing, so it is no flag", code: command.ExitUsage,
			extra: []string{"--machinery-version", "v1.0.0"},
			want:  "flag provided but not defined: -machinery-version",
		},
		{
			name: "an unreadable policy", extra: []string{"--policy", "/nonexistent"}, code: command.ExitUsage,
			want: "reading the policy (--policy):",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newSourceWorld(t)

			tagger := tt.tagger
			if tagger == "" {
				tagger = srcMinter
			}

			w.repo.Note("refs/notes/commits", w.commit, w.signedLink(t, w.commit, []string{"SLSA_SOURCE_LEVEL_3"}))

			if tt.setup != nil {
				tt.setup(t, w)
			}

			if tagger != "-" {
				w.repo.Annotated(clitest.ReleaseTag, w.tagged, tagger, !tt.unsigned)
			}

			signer := registeringSigner{bv: w.BV}
			if tt.signer != nil {
				signer = *tt.signer
				signer.bv = w.BV
			}

			w.script(t, w.Store, signer, tt.tagErr)

			policyPath := sourcePolicy(t, true)
			if tt.policy != nil {
				policyPath = tt.policy(t)
			}

			run := w.emitSource(t, policyPath, tt.extra...)
			if run.Code != tt.code || !strings.Contains(run.Stderr, tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %d and %q", run.Code, run.Stderr, tt.code, tt.want)
			}

			if written(run.source) {
				t.Error("a refusal wrote an envelope")
			}
		})
	}
}

// TestEmitSourceVSANoSourceSection: a policy with no source section names no resource for the verdict.
func TestEmitSourceVSANoSourceSection(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)

	run := w.emitSource(t, clitest.WithoutSection(t, sourcePolicy(t, true), "source"))
	if run.Code != command.ExitUsage || !strings.Contains(run.Stderr, "the policy declares no source section") {
		t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
	}
}

// publishSource produces the world's envelope with `emit source-vsa`
// and returns its path — what a publisher attaches before it seals.
func (w *sourceWorld) publishSource(t *testing.T) string {
	t.Helper()

	run := w.emitSource(t, sourcePolicy(t, true))
	if run.Code != command.ExitOK {
		t.Fatalf("emit source-vsa = %d: %s", run.Code, run.Stderr)
	}

	return run.source
}

// goldenPredicate is the release predicate `emit vsa` renders for the
// source world when no source verdict is owed.
var goldenPredicate = filepath.Join("testdata", "emit-vsa-predicate.golden")

// TestEmitVSARequiresThePublishedSourceVerdict (stele#468): `emit vsa`
// no longer writes a source verdict. Where one is owed it requires the
// published envelope, and a release built from another commit than the
// one it binds is refused; where none is owed it is byte-for-byte what it was.
func TestEmitVSARequiresThePublishedSourceVerdict(t *testing.T) {
	t.Run("owed and absent is refused by name", func(t *testing.T) {
		w := newSourceWorld(t)
		w.build(t)

		run := w.emitVSA(t, sourcePolicy(t, true), "")
		const want = "stele emit vsa: --source-verdict is required: the policy owes a source verdict for the tag, " +
			"and this verdict holds the published one against the tag's commit\n"
		if run.Code != command.ExitUsage || run.Stderr != want {
			t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
		}

		if written(run.predicate) {
			t.Error("the release predicate was written without the source verdict it owes")
		}
	})

	t.Run("present and matching passes", func(t *testing.T) {
		w := newSourceWorld(t)
		w.build(t)

		run := w.emitVSA(t, sourcePolicy(t, true), w.publishSource(t))
		if run.Code != command.ExitOK || !written(run.predicate) {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", run.Code, run.Stdout, run.Stderr)
		}

		if !strings.Contains(run.Stdout, "published source verdict for acme/widget@"+clitest.ReleaseTag+" holds") {
			t.Errorf("stdout = %q, want the published verdict's check", run.Stdout)
		}
	})

	t.Run("present, and the release built from another commit", builtElsewhere)

	t.Run("not owed and absent writes the same bytes as before", notOwedIsUnchanged)
}

// builtElsewhere: the release's own provenance names other, not the tag's
// commit, which the published verdict binds.
func builtElsewhere(t *testing.T) {
	other := strings.Repeat("f", 40)

	w := newSourceWorld(t)
	w.build(t)
	env := w.publishSource(t)

	prov := w.BV.ByRaw[`{"prepared": "provenance"}`]
	prov.Statement = bytes.ReplaceAll(prov.Statement, []byte(w.commit), []byte(other))

	run := w.emitVSA(t, sourcePolicy(t, true), env)

	want := "verify: app.tar.gz: provenance attests source revision " + other + ", and " + clitest.ReleaseTag +
		" is commit " + w.commit
	if run.Code != command.ExitRefused || !strings.Contains(run.Stderr, want) {
		t.Fatalf("Run = %d, stderr %q — want %q", run.Code, run.Stderr, want)
	}

	if written(run.predicate) {
		t.Error("the release predicate was written beside a source verdict for another commit")
	}
}

// TestReleaseTagRefusedNamesNoCommit: a tag that does not prove answers
// with no commit, whichever check refuses it.
func TestReleaseTagRefusedNamesNoCommit(t *testing.T) {
	t.Parallel()

	for name, lay := range map[string]func(w *sourceWorld){
		"no tag":        func(*sourceWorld) {},
		"a lightweight": func(w *sourceWorld) { w.repo.Lightweight(clitest.ReleaseTag, w.commit) },
		"another's":     func(w *sourceWorld) { w.repo.Annotated(clitest.ReleaseTag, w.commit, "someone", true) },
		"unsigned":      func(w *sourceWorld) { w.repo.Annotated(clitest.ReleaseTag, w.commit, srcMinter, false) },
		"unproven":      func(w *sourceWorld) { w.repo.Annotated(clitest.ReleaseTag, w.commit, srcMinter, true) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := newSourceWorld(t)
			lay(w)
			w.script(t, w.Store, registeringSigner{bv: w.BV}, errors.New("chain untrusted"))

			doc, err := (&command.PolicyFlag{Path: sourcePolicy(t, true)}).Load()
			if err != nil {
				t.Fatal(err)
			}

			g, err := sourcechain.Open(t.Context(), w.repo.Dir)
			if err != nil {
				t.Fatal(err)
			}

			ea := &emitArgs{tags: doc.Tags, coords: verify.Coords{Owner: "acme", Repo: "widget", Tag: clitest.ReleaseTag}}
			if commit, proof, err := ea.releaseTag(t.Context(), w.env, g); err == nil || commit != "" || proof != nil {
				t.Errorf("releaseTag = %q, %v, %v, want a refusal alone", commit, proof, err)
			}
		})
	}
}

// notOwedIsUnchanged: with no evidence section, and with one that owes
// no source verdict, the release predicate is the golden bytes.
func notOwedIsUnchanged(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)

	want, err := os.ReadFile(goldenPredicate)
	if err != nil {
		t.Fatal(err)
	}

	for _, declared := range []string{
		clitest.WritePolicy(t, clitest.Policy),
		sourcePolicy(t, false),
		// Declared, but this repository signs no tags.
		sourcePolicy(t, true, "widget"),
	} {
		run := w.emitVSA(t, declared, "")
		if run.Code != command.ExitOK {
			t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
		}

		got, rerr := os.ReadFile(run.predicate)
		if rerr != nil {
			t.Fatal(rerr)
		}

		if !bytes.Equal(got, want) {
			t.Fatalf("predicate (policy %q) drifted from %s:\n%s", declared, goldenPredicate, got)
		}
	}
}

// TestEmitVSASourceVerdictRefusals: the guards around the published
// envelope, each by name.
func TestEmitVSASourceVerdictRefusals(t *testing.T) {
	notOwed := func(t *testing.T) string {
		t.Helper()

		return sourcePolicy(t, false)
	}
	owed := func(t *testing.T) string {
		t.Helper()

		return sourcePolicy(t, true)
	}

	garbage := filepath.Join(t.TempDir(), "garbage.json")
	if err := os.WriteFile(garbage, []byte(`{"not": "an envelope"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name          string
		policy        func(t *testing.T) string
		sourceVerdict string
		extra         []string
		code          int
		want          string
	}{
		{
			"an envelope nobody owes", notOwed, garbage, nil, command.ExitUsage,
			"--source-verdict was given, but this release owes no source verdict: the policy declares no " +
				"evidence.sourceVerdictBundle",
		},
		{
			"an envelope for a repository declared unsigned", func(t *testing.T) string {
				t.Helper()

				return sourcePolicy(t, true, "widget")
			}, garbage, nil, command.ExitUsage,
			"this release owes no source verdict: tags.unsigned names widget",
		},
		{
			"an envelope under a policy with no evidence section", nil, garbage, nil, command.ExitUsage,
			"--source-verdict was given, but this release owes no source verdict: the policy declares no evidence section",
		},
		{
			"an unreadable envelope", owed, "/nonexistent/source.json", nil, command.ExitUsage,
			"reading the source verdict (--source-verdict): ",
		},
		{
			"an envelope that does not verify", owed, garbage, nil, command.ExitRefused,
			"the published source verdict does not verify",
		},
		{
			"the machinery version selects nothing, so it is no flag", owed, garbage,
			[]string{"--machinery-version", "v1.0.0"},
			command.ExitUsage,
			"flag provided but not defined: -machinery-version",
		},
		{
			"no clone", notOwed, "",
			[]string{"--git-dir", ""},
			command.ExitUsage,
			"--git-dir is required: the release's provenance must name the commit its tag points at\n",
		},
		{
			"a clone without the tag", notOwed, "",
			[]string{"--tag", "v9.9.9"},
			command.ExitRefused,
			"emit: tag v9.9.9 is not in the clone — fetch it\n",
		},
		{
			"an unreadable policy", nil, "",
			[]string{"--policy", "/nonexistent"},
			command.ExitUsage,
			"reading the policy (--policy):",
		},
		{
			"the clone cannot be opened", owed, garbage,
			[]string{"--git-dir", "/nonexistent"},
			command.ExitRefused,
			"emit: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newSourceWorld(t)
			w.build(t)

			policyPath := clitest.WritePolicy(t, clitest.Policy)
			if tt.policy != nil {
				policyPath = tt.policy(t)
			}

			run := w.emitVSA(t, policyPath, tt.sourceVerdict, tt.extra...)
			if run.Code != tt.code || !strings.Contains(run.Stderr, tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %d and %q", run.Code, run.Stderr, tt.code, tt.want)
			}
		})
	}
}

// TestEmitVSAOwedUnderASourcelessPolicy: owed, but the policy names no source resource to read the verdict against.
func TestEmitVSAOwedUnderASourcelessPolicy(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)

	run := w.emitVSA(t, clitest.WithoutSection(t, sourcePolicy(t, true), "source"), "x")
	if run.Code != command.ExitUsage || !strings.Contains(run.Stderr, "declares no source section") {
		t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
	}
}

// TestEmitVSASourceOutIsGone (stele#468): `emit vsa` writes no source
// verdict, so its old output flag is refused as unknown and its help
// no longer lists it.
func TestEmitVSASourceOutIsGone(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)

	run := w.emitVSA(t, clitest.WritePolicy(t, clitest.Policy), "", "--source-out", "x")
	if run.Code != command.ExitUsage || !strings.Contains(run.Stderr, "flag provided but not defined: -source-out") {
		t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
	}

	help := w.run(t, []string{"emit", "vsa", "-h"}, sourceRun{})
	if help.Code != command.ExitOK || strings.Contains(help.Stdout, "source-out") ||
		!strings.Contains(help.Stdout, "-source-verdict") {
		t.Fatalf("emit vsa -h = %d:\n%s", help.Code, help.Stdout)
	}
}

func b64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func loadTestPolicy(t *testing.T) *policy.Policy {
	t.Helper()

	d, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	return d.Verify()
}

// emitSourcePinned runs `emit source-vsa` with the policy pin given by
// the caller — pin replaces the explicit --machinery-digest and
// --policy-uri the other helper passes — over a policy file whose own
// directory is the policy tree.
func (w *sourceWorld) emitSourcePinned(t *testing.T, pin func(tree string) []string, extra ...string) sourceRun {
	t.Helper()

	px := clitest.NewInputs(t)
	policyPath := sourcePolicy(t, true)
	run := sourceRun{source: filepath.Join(t.TempDir(), "source.json")}

	args := append([]string{
		"emit", "source-vsa",
		"--policy", policyPath, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--git-dir", w.repo.Dir, "--out", run.source,
	}, pin(filepath.Dir(policyPath))...)

	return w.run(t, append(args, extra...), run)
}

// TestEmitSourceVSAResolvesThePolicyRef (stele#472): --policy-ref,
// resolved through the same code `emit vsa` runs, yields byte for byte
// the envelope the explicit --machinery-digest and --policy-uri for
// that commit yield.
func TestEmitSourceVSAResolvesThePolicyRef(t *testing.T) {
	w := newSourceWorld(t)
	w.build(t)

	sha := strings.Repeat("b", 40)
	w.env.resolves(sha, true, nil)

	byRef := w.emitSourcePinned(t, func(tree string) []string {
		return []string{"--policy-ref", "v1.69.4", "--policy-repo", "acme/canon", "--policy-tree", tree}
	})
	if byRef.Code != command.ExitOK {
		t.Fatalf("by ref: Run = %d, stderr %q", byRef.Code, byRef.Stderr)
	}

	explicit := w.emitSourcePinned(t, func(string) []string {
		return []string{
			"--machinery-digest", sha,
			"--policy-uri", "https://github.com/acme/canon/blob/" + sha + "/policy.json",
		}
	})
	if explicit.Code != command.ExitOK {
		t.Fatalf("explicit: Run = %d, stderr %q", explicit.Code, explicit.Stderr)
	}

	got, err := os.ReadFile(byRef.source)
	if err != nil {
		t.Fatal(err)
	}

	want, err := os.ReadFile(explicit.source)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("the envelope by ref differs from the explicit one:\n by ref: %s\nexplicit: %s", got, want)
	}

	if !strings.Contains(byRef.Stdout, "emit: policy ref v1.69.4 is commit "+sha) {
		t.Errorf("stdout = %q, want the resolution stated", byRef.Stdout)
	}
}

// TestEmitSourceVSAPolicyRefRefusals: the pin's guards, each by name,
// the same as on `emit vsa`.
func TestEmitSourceVSAPolicyRefRefusals(t *testing.T) {
	sha := strings.Repeat("b", 40)

	tests := []struct {
		name    string
		pin     func(tree string) []string
		resolve func(e *emitEnv)
		code    int
		want    string
	}{
		{
			"a ref beside an explicit digest", func(tree string) []string {
				return []string{
					"--policy-ref", "v1.69.4", "--policy-repo", "acme/canon", "--policy-tree", tree,
					"--machinery-digest", sha,
				}
			}, nil, command.ExitUsage,
			"--policy-ref resolves the machinery digest and the policy URI — --machinery-digest and --policy-uri",
		},
		{"a ref with no repository", func(tree string) []string {
			return []string{"--policy-ref", "v1.69.4", "--policy-tree", tree}
		}, nil, command.ExitUsage, "--policy-ref needs --policy-repo owner/repo"},
		{"a ref with no tree", func(string) []string {
			return []string{"--policy-ref", "v1.69.4", "--policy-repo", "acme/canon"}
		}, nil, command.ExitUsage, "--policy-tree is required"},
		{
			"a ref the forge does not resolve", func(tree string) []string {
				return []string{"--policy-ref", "v9.9.9", "--policy-repo", "acme/canon", "--policy-tree", tree}
			}, func(e *emitEnv) { e.resolves("", false, nil) }, command.ExitRefused,
			"emit: could not resolve the policy ref v9.9.9 to a commit: acme/canon has no such ref",
		},
		{
			"a forge that fails", func(tree string) []string {
				return []string{"--policy-ref", "v1.69.4", "--policy-repo", "acme/canon", "--policy-tree", tree}
			}, func(e *emitEnv) { e.resolves("", false, errors.New("forge down")) }, command.ExitRefused,
			"could not resolve the policy ref v1.69.4 to a commit: forge down",
		},
		{
			"no pin at all", func(string) []string { return nil }, nil, command.ExitUsage,
			`--machinery-digest "" is not a commit, and no --policy-ref names one`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newSourceWorld(t)
			w.build(t)

			if tt.resolve != nil {
				tt.resolve(w.env)
			}

			run := w.emitSourcePinned(t, tt.pin)
			if run.Code != tt.code || !strings.Contains(run.Stderr, tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %d and %q", run.Code, run.Stderr, tt.code, tt.want)
			}

			if written(run.source) {
				t.Error("a refusal wrote an envelope")
			}
		})
	}
}
