// `verify release` and `verify vsa` over a published release with
// the inputs a consumer cannot know left out (stele#447): derived by
// the deep walk's own derivation, printed, and never preferred over a
// flag that was given.

package verifycmd

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// A commit that is none of the recorded release's pins, and the digest of
// the SBOM a test adds to it.
var (
	tagC    = strings.Repeat("c", 40)
	sbomSHA = strings.Repeat("6", 64)
)

// derivedVSA is the verdict the deep world's release carries.
var derivedVSA = strings.NewReplacer(clitest.SubjectSHA, clitest.RecordedSHA, "v1.2.3", "v1.0.0").Replace(vsaStatement)

// pinBV serves the verdict only to an identity pinned at want — the
// one property of the trust boundary these tests turn on: which pin
// the run verified against.
type pinBV struct {
	clitest.ScriptedBV

	want string
}

func (b pinBV) Attestation(raw []byte, id trust.Identity, sha string) (*trust.Verified, error) {
	if !strings.HasSuffix(id.SAN, "@"+b.want) {
		return nil, errors.New("identity " + id.SAN + " is not pinned at " + b.want)
	}

	v, err := b.ScriptedBV.Attestation(raw, id, sha)
	if err != nil {
		return nil, err
	}

	// The certificate names the pin it was signed at — the pin, since
	// the identity matched it.
	v.Extensions.BuildSignerDigest = b.want

	return v, nil
}

// derivedWorld stages the deep world and the verify inputs over it,
// with the pin tags scripted: the policy, the trusted root and the
// snapshot.
type derivedWorld struct {
	policy, root, snap string
	tags               assert.TagResolver
	closeErr           error
}

// env is an environment over the world, judging with bv.
func (w *derivedWorld) env(t *testing.T, bv verify.BundleVerifier) *verifyEnv {
	t.Helper()

	e := scriptedVerify(t, bv, clitest.ScriptedStore{})
	e.reads(clitest.SnapshotAt(t, w.snap))
	e.newPinTags = func(func(string, ...any)) (assert.TagResolver, func() error) {
		return w.tags, func() error { return w.closeErr }
	}

	return e
}

func stageDerived(t *testing.T, tags assert.TagResolver, closeErr error) *derivedWorld {
	t.Helper()

	return derivedOver(clitest.DeepSnapshot(t, nil), tags, closeErr)
}

// derivedOver is the derived world over a release already recorded.
func derivedOver(w clitest.Deep, tags assert.TagResolver, closeErr error) *derivedWorld {
	return &derivedWorld{policy: w.Policy, root: w.Root, snap: w.Dir, tags: tags, closeErr: closeErr}
}

// newPinBV is the verifier pinned at want, serving the deep world's
// verdict.
func newPinBV(want string) pinBV {
	return pinBV{Payload: []byte(derivedVSA), want: want}
}

// snapPath names a file of acme/widget in the replayed forge.
func snapPath(snap string, parts ...string) string {
	return filepath.Join(append([]string{snap, "acme", "widget"}, parts...)...)
}

func (w *derivedWorld) vsa(extra ...string) []string {
	return append([]string{
		"verify", "vsa", "--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/widget", "--tag", "v1.0.0",
	}, extra...)
}

// TestVerifyDerivesItsPins runs `verify vsa` over a recorded release
// with no digest flags: the pins come from the trees at the tag, are
// printed, and are the ones the verdict's identity is held to. A digest
// that IS given is used as given, and a wrong one refuses as it always
// has.
func TestVerifyDerivesItsPins(t *testing.T) {
	t.Run("no digest flags: both pins derived and verified against", func(t *testing.T) {
		w := stageDerived(t, clitest.NoPins{}, nil)
		e := w.env(t, newPinBV(clitest.RecordedMachinery))

		subjects := tempFile(t, "subjects", clitest.RecordedSHA+"  app.tar.gz\n")

		var stdout, stderr bytes.Buffer
		if code := e.run(t.Context(), w.vsa("--subjects", subjects), &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		for _, want := range []string{
			"derived --machinery-digest " + clitest.RecordedMachinery, "derived --signer-digest " + clitest.RecordedSigner,
		} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("stdout does not state %q:\n%s", want, stdout.String())
			}
		}
	})

	t.Run("no digest flags and no subjects: everything read from the release", func(t *testing.T) {
		w := stageDerived(t, clitest.NoPins{}, nil)
		e := w.env(t, newPinBV(clitest.RecordedMachinery))

		var stdout, stderr bytes.Buffer
		if code := e.run(t.Context(), w.vsa(), &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		if want := "derived subject " + clitest.RecordedSHA + "  app.tar.gz"; !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout does not state %q:\n%s", want, stdout.String())
		}
	})

	t.Run("a wrong explicit digest still refuses, and is not replaced", func(t *testing.T) {
		w := stageDerived(t, clitest.NoPins{}, nil)
		e := w.env(t, newPinBV(clitest.RecordedMachinery))

		subjects := tempFile(t, "subjects", clitest.RecordedSHA+"  app.tar.gz\n")

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), w.vsa("--subjects", subjects, "--machinery-digest", tagC), &stdout, &stderr)
		if code != command.ExitRefused {
			t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitRefused, stderr.String())
		}

		if strings.Contains(stdout.String(), "derived --machinery-digest") {
			t.Errorf("a given digest was derived over:\n%s", stdout.String())
		}

		if !strings.Contains(stderr.String(), "not pinned at "+clitest.RecordedMachinery) {
			t.Errorf("stderr = %q, want the identity refusal", stderr.String())
		}
	})
}

// recordingDeep records what the corpus walk hands the engine for one
// release, and accepts it.
type recordingDeep struct {
	assert.DeepVerifier

	released verify.Published
	pins     verify.Pins
	calls    int
}

func (r *recordingDeep) Release(
	_ context.Context, _ verify.Coords, rel *verify.Published, p verify.Pins, _ *verify.StoreView,
) error {
	r.released, r.pins = *rel, p
	r.calls++

	return nil
}

func (*recordingDeep) VSA(
	context.Context, verify.Coords, verify.Contents, verify.Pins, *verify.StoreView, verify.EnrichmentDemand,
) error {
	return nil
}

// walked is what the corpus walk at full depth hands the engine for the
// world's one release.
func (w *derivedWorld) walked(t *testing.T) *recordingDeep {
	t.Helper()

	doc, err := policyfile.Load([]byte(clitest.MustRead(t, w.policy)))
	if err != nil {
		t.Fatal(err)
	}

	deep, trusted := &recordingDeep{}, doc.Verify().Trust

	full, err := assert.NewFullDepth(deep, w.tags, *trusted.Verdict.VerifierWorkflow, *trusted.Provenance.SignerWorkflow)
	if err != nil {
		t.Fatal(err)
	}

	forge := clitest.SnapshotAt(t, w.snap)

	pop, err := population.Resolve(t.Context(), population.Scope{Org: "acme"}, forge, nil)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := assert.Evidence(t.Context(), doc.Assert(), pop, forge, nil, report.NewJournal(), nil, full, t.Logf)
	if err != nil || !rep.Passed() || deep.calls != 1 {
		t.Fatalf("the walk ended %+v, %v, over %d release(s), want a pass over the one", rep, err, deep.calls)
	}

	return deep
}

// TestVerifyAndTheDeepWalkDeriveTheSame reads one recorded release
// through both callers: the corpus walk at full depth, and the command's
// derivation. The pins, the commit, the subjects, the SBOM candidates
// and the plan are equal: one derivation, two callers.
func TestVerifyAndTheDeepWalkDeriveTheSame(t *testing.T) {
	w := stageDerived(t, fixedTags{sha: tagC}, nil)

	// An SBOM beside the artifact, so the candidates are not trivially
	// empty on both sides.
	place(t, snapPath(w.snap, "releases", "v1.0.0", "assets", "checksums.txt"),
		clitest.RecordedSHA+"  app.tar.gz\n"+sbomSHA+"  app.spdx.json\n")

	deep := w.walked(t)
	e := w.env(t, clitest.ScriptedBV{})

	va, err := parseVerifyArgs(t.Context(), e, modeRelease, []string{
		"--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/widget", "--tag", "v1.0.0",
	})
	if err != nil {
		t.Fatalf("parseVerifyArgs = %v", err)
	}

	if err := va.derive(t.Context(), e, command.NewLatch(t.Output())); err != nil {
		t.Fatalf("derive = %v", err)
	}

	if got := (verify.Pins{Signer: va.signerPin, Machinery: va.machineryPin}); got != deep.pins {
		t.Errorf("command pins %+v, walk pins %+v", got, deep.pins)
	}

	if va.commit != tagC || va.commit != deep.released.Commit {
		t.Errorf("command commit %s, walk commit %s, want both %s", va.commit, deep.released.Commit, tagC)
	}

	got, walked := va.contents(), deep.released.Contents
	if !slices.Equal(got.Subjects, walked.Subjects) || got.Coverage != verify.CoverageExact ||
		walked.Coverage != verify.CoverageExact {
		t.Errorf("command contents %+v, walk contents %+v", got, walked)
	}

	sboms := deep.released.SBOMs
	if !slices.Equal(va.sbomList, sboms.Assets) || !slices.Equal(va.inventoryList, sboms.Planned) {
		t.Errorf("command sboms %v / plan %v, walk %+v", va.sbomList, va.inventoryList, sboms)
	}

	if len(va.sbomList) != 1 {
		t.Errorf("sboms = %v — the fixture's SBOM was not read", va.sbomList)
	}
}

// fixedTags answers every tag with one commit, or one error.
type fixedTags struct {
	sha string
	err error
}

func (f fixedTags) TagCommit(context.Context, string, string, string) (string, error) {
	return f.sha, f.err
}

// selfAttesting is the world's policy with the signer identity
// templated — every repository signs for itself.
func (w *derivedWorld) selfAttesting(t *testing.T) string {
	t.Helper()

	return clitest.WritePolicy(t, strings.Replace(clitest.MustRead(t, w.policy),
		`"acme/signer/.github/workflows/sign.yml"`, `"{owner}/{repo}/.github/workflows/release.yml"`, 1))
}

// TestVerifyDerivationUsageRefusals holds the inputs a derivation
// needs to the usage vocabulary: refused before anything is read, by
// name.
func TestVerifyDerivationUsageRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		args func(w *derivedWorld) []string
		want string
	}{
		{
			name: "no --subjects, and no evidence section to derive them from",
			args: func(w *derivedWorld) []string { return w.vsa("--policy", clitest.WritePolicy(t, clitest.Policy)) },
			want: "--subjects is required: the policy declares no evidence section, which is what says where a release" +
				" states its subjects\n",
		},
		{
			name: "release mode: no --sboms, and no evidence section to derive them from",
			args: func(w *derivedWorld) []string {
				subjects := tempFile(t, "subjects", clitest.RecordedSHA+"  app.tar.gz\n")

				return []string{
					"verify", "release", "--policy", clitest.WritePolicy(t, clitest.Policy), "--trusted-root", w.root,
					"--repo", "acme/widget", "--tag", "v1.0.0", "--subjects", subjects,
				}
			},
			want: "--sboms is required: the policy declares no evidence section, which is what says where a release" +
				" states its SBOM assets\n",
		},
		{
			name: "an unreadable policy",
			args: func(w *derivedWorld) []string { return w.vsa("--policy", "/no/such/policy.json") },
			want: "reading the policy (--policy): open /no/such/policy.json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stageDerived(t, clitest.NoPins{}, nil)

			var stdout, stderr bytes.Buffer
			if code := w.env(t, clitest.ScriptedBV{}).run(t.Context(), tc.args(w), &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d (stderr %s)", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.want)
			}
		})
	}
}

// TestVerifyDerivationRefusals holds every derivation that cannot
// complete to a refusal naming the release and the cause — never a
// verdict over inputs nobody derived.
func TestVerifyDerivationRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tags  assert.TagResolver
		shape func(t *testing.T, w *derivedWorld) []string
		want  []string
	}{
		{
			name: "a publish stub calling the machinery at a moving ref",
			tags: clitest.NoPins{},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()
				place(t, snapPath(w.snap, "files", "v1.0.0", url.PathEscape(".github/workflows/publish.yml")),
					"jobs:\n  publish:\n    uses: acme/canon/.github/workflows/publish.yml@v1\n")

				return w.vsa()
			},
			want: []string{
				"the signing pins of acme/widget@v1.0.0: .github/workflows/publish.yml at v1.0.0 calls " +
					`.github/workflows/publish.yml at "v1" (jobs.publish), which is not a commit`,
			},
		},
		{
			name: "a release whose publish stub is absent at the tag",
			tags: clitest.NoPins{},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				if err := os.Remove(snapPath(w.snap, "files", "v1.0.0",
					url.PathEscape(".github/workflows/publish.yml"))); err != nil {
					t.Fatal(err)
				}

				return w.vsa()
			},
			want: []string{
				"the signing pins of acme/widget@v1.0.0: the publish workflow .github/workflows/publish.yml is absent" +
					" at v1.0.0",
			},
		},
		{
			name: "pins derived with no release workflow declared",
			tags: clitest.NoPins{},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				return w.vsa("--policy", clitest.WritePolicy(t, clitest.Policy),
					"--subjects", tempFile(t, "subjects", clitest.RecordedSHA+"  app.tar.gz\n"))
			},
			want: []string{
				"the signing pins of acme/widget@v1.0.0: no evidence.publish is declared and the signer identity" +
					" is not templated",
			},
		},
		{
			name: "a tag the resolver cannot read",
			tags: fixedTags{err: errors.New("no such tag v1.0.0")},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				return []string{
					"verify", "vsa", "--policy", w.selfAttesting(t), "--trusted-root", w.root,
					"--repo", "acme/widget", "--tag", "v1.0.0",
				}
			},
			want: []string{"the signing pins of acme/widget@v1.0.0", "no such tag v1.0.0"},
		},
		{
			name: "a release of the machinery's own repository, its self stub undeclared",
			tags: fixedTags{sha: tagC},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				return []string{
					"verify", "vsa", "--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/canon",
					"--tag", "v1.0.0",
				}
			},
			want: []string{
				"the signing pins of acme/canon@v1.0.0: acme/canon carries its own machinery, and evidence.publish" +
					" declares no selfStubPath",
			},
		},
		{
			name: "release mode: a commit the resolver cannot read",
			tags: fixedTags{err: errors.New("no such tag v1.0.0")},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				return []string{
					"verify", "release", "--policy", w.policy, "--trusted-root", w.root,
					"--repo", "acme/widget", "--tag", "v1.0.0",
				}
			},
			want: []string{"verify: the commit acme/widget@v1.0.0 points at: no such tag v1.0.0"},
		},
		{
			name: "no resolver to read a tag through",
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				return w.vsa()
			},
			want: []string{"the signing pins of acme/widget@v1.0.0: pin resolution needs a tag resolver"},
		},
		{
			name: "what the release shipped cannot be read",
			tags: clitest.NoPins{},
			shape: func(t *testing.T, w *derivedWorld) []string {
				t.Helper()

				if err := os.Remove(snapPath(w.snap, "releases", "v1.0.0", "assets", "checksums.txt")); err != nil {
					t.Fatal(err)
				}

				return w.vsa()
			},
			want: []string{"what acme/widget@v1.0.0 shipped: the checksum manifest is unreadable"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stageDerived(t, tc.tags, nil)
			e := w.env(t, newPinBV(clitest.RecordedMachinery))

			var stdout, stderr bytes.Buffer
			if code := e.run(t.Context(), tc.shape(t, w), &stdout, &stderr); code != command.ExitRefused {
				t.Fatalf("Run = %d, want %d (stderr %s)", code, command.ExitRefused, stderr.String())
			}

			for _, want := range tc.want {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want %q", stderr.String(), want)
				}
			}
		})
	}
}

// TestVerifyDerivesSelfAttestingPins is the templated-signer topology:
// both identities are pinned at the tag's own commit, read through
// the tag resolver.
func TestVerifyDerivesSelfAttestingPins(t *testing.T) {
	w := stageDerived(t, fixedTags{sha: tagC}, nil)
	e := w.env(t, newPinBV(tagC))

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--policy", w.selfAttesting(t), "--trusted-root", w.root, "--repo", "acme/widget",
		"--tag", "v1.0.0",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	for _, want := range []string{"derived --machinery-digest " + tagC, "derived --signer-digest " + tagC} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout does not state %q:\n%s", want, stdout.String())
		}
	}
}

// TestVerifyDerivationCloseFailure: a tag session that will not close
// is said, and the verdict it did not affect stands.
func TestVerifyDerivationCloseFailure(t *testing.T) {
	w := stageDerived(t, clitest.NoPins{}, errors.New("fetched directory stuck"))
	e := w.env(t, newPinBV(clitest.RecordedMachinery))

	var stdout, stderr bytes.Buffer
	if code := e.run(t.Context(), w.vsa(), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("Run = %d, stderr %s", code, stderr.String())
	}

	if !strings.Contains(stdout.String(), "verify: fetched directory stuck") {
		t.Errorf("stdout = %q, want the close failure said", stdout.String())
	}
}

// TestVerifyDerivationKeepsExplicitPlan: with the SBOMs derived, a
// plan given on the command line is used as given.
func TestVerifyDerivationKeepsExplicitPlan(t *testing.T) {
	w := stageDerived(t, fixedTags{sha: tagC}, nil)
	plan := tempFile(t, "plan", strings.Repeat("7", 64)+"  planned.spdx.json\n")

	e := w.env(t, clitest.ScriptedBV{})

	va, err := parseVerifyArgs(t.Context(), e, modeRelease, []string{
		"--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/widget", "--tag", "v1.0.0",
		"--inventories", plan,
		"--signer-digest", clitest.RecordedSigner, "--machinery-digest", clitest.RecordedMachinery,
	})
	if err != nil {
		t.Fatalf("parseVerifyArgs = %v", err)
	}

	var out bytes.Buffer
	if err := va.derive(t.Context(), e, command.NewLatch(&out)); err != nil {
		t.Fatalf("derive = %v", err)
	}

	if len(va.inventoryList) != 1 || va.inventoryList[0].Name != "planned.spdx.json" {
		t.Errorf("plan = %v, want the explicit one", va.inventoryList)
	}

	if strings.Contains(out.String(), "derived planned inventory") || strings.Contains(out.String(), "derived --") {
		t.Errorf("a given input was derived over:\n%s", out.String())
	}
}

// checkedTags is the real resolver's guard: an unusable git refuses at
// the first tag read, never at construction.
func TestCheckedTagsRefusesAnUnusableGit(t *testing.T) {
	ct := &checkedTags{s: &gitfetch.Session{Fetcher: &gitfetch.Fetcher{Git: filepath.Join(t.TempDir(), "no-git")}}}

	sha, err := ct.TagCommit(t.Context(), "acme", "widget", "v1.0.0")
	if sha != "" || !errors.Is(err, gitfetch.ErrGit) {
		t.Fatalf("TagCommit = %q, %v, want the unusable git refused", sha, err)
	}
}

// TestCheckedTagsReadsATagThroughAUsableGit: past the check, the answer
// is the commit the tag names.
func TestCheckedTagsReadsATagThroughAUsableGit(t *testing.T) {
	r := gittest.New(t)
	commit := r.Commit("one")
	r.Lightweight("v1.0.0", commit)

	s := clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": r})(
		gitfetch.Want{Tags: true, Shallow: true}, t.Logf,
	)
	s.Fetcher = &gitfetch.Fetcher{Sleep: func(context.Context, time.Duration) error { return nil }}

	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})

	if sha, err := (&checkedTags{s: s}).TagCommit(t.Context(), "acme", "widget", "v1.0.0"); err != nil || sha != commit {
		t.Fatalf("TagCommit = %q, %v, want %s", sha, err, commit)
	}
}

// stageShipped is a release a consumer verifies with no input but its name: an
// SBOM its class planned, and an owed bundle it does not carry.
func stageShipped(t *testing.T) *derivedWorld {
	t.Helper()

	const release = "snap/acme/widget/releases/v1.0.0/"

	deep := clitest.DeepSnapshot(t, func(files map[string]string) {
		files[release+"assets.json"] = string(clitest.MustMarshal(t, ghtest.Listing([]string{
			"evidence-manifest.json", "app.spdx.json", "checksums.txt",
		}, nil)))
		files["policy.json"] = strings.Replace(files["policy.json"], `"bundles": ["attestations-image.intoto.jsonl"]`,
			`"bundles": ["attestations-image.intoto.jsonl"], "assetPrefixes": [{"prefix": "app.spdx", "planned": true}]`, 1)
	})
	place(t, snapPath(deep.Dir, "releases", "v1.0.0", "assets", "checksums.txt"),
		clitest.RecordedSHA+"  app.tar.gz\n"+sbomSHA+"  app.spdx.json\n")

	return derivedOver(deep, fixedTags{sha: tagC}, nil)
}

// TestVerifyDerivesWhatIsAbsent: each input left out is read from the
// release and stated, each one given is neither, and a mode is asked
// only for what it reads.
func TestVerifyDerivesWhatIsAbsent(t *testing.T) {
	const (
		signer    = "verify: derived --signer-digest "
		machinery = "verify: derived --machinery-digest "
		subject   = "verify: derived subject "
		asset     = "verify: derived SBOM asset "
		inventory = "verify: derived planned inventory "
		absent    = "verify: acme/widget@v1.0.0: the owed class bundle attestations-image.intoto.jsonl is absent" +
			" — the claim is cross-checked against the bundles present\n"
	)

	var (
		app   = verify.Subject{Name: "app.tar.gz", SHA256: clitest.RecordedSHA}
		sbom  = verify.Subject{Name: "app.spdx.json", SHA256: sbomSHA}
		given = verify.Subject{Name: "given", SHA256: strings.Repeat("7", 64)}

		commitLine    = "verify: v1.0.0 is commit " + tagC + "\n"
		signerLine    = signer + clitest.RecordedSigner + "\n"
		machineryLine = machinery + clitest.RecordedMachinery + "\n"
		subjectLine   = subject + clitest.RecordedSHA + "  app.tar.gz\n"
		sbomLine      = asset + sbomSHA + "  app.spdx.json\n"
		planLine      = inventory + sbomSHA + "  app.spdx.json\n"
	)

	for _, tc := range []struct {
		name string
		mode string
		// given are the flags the command line carries; a digest is tagC,
		// a manifest names the one subject.
		given    []string
		said     string
		pins     verify.Pins
		subjects []verify.Subject
		sboms    []verify.Subject
		plan     []verify.Subject
	}{
		{
			name: "release, nothing given", mode: modeRelease,
			said:     signerLine + machineryLine + commitLine + absent + subjectLine + sbomLine + planLine,
			pins:     verify.Pins{Signer: clitest.RecordedSigner, Machinery: clitest.RecordedMachinery},
			subjects: []verify.Subject{app}, sboms: []verify.Subject{sbom}, plan: []verify.Subject{sbom},
		},
		{
			name: "vsa, nothing given", mode: modeVSA,
			said:     signerLine + machineryLine + absent + subjectLine,
			pins:     verify.Pins{Signer: clitest.RecordedSigner, Machinery: clitest.RecordedMachinery},
			subjects: []verify.Subject{app},
		},
		{
			name: "the signer digest given", mode: modeVSA, given: []string{"--signer-digest"},
			said:     machineryLine + absent + subjectLine,
			pins:     verify.Pins{Signer: tagC, Machinery: clitest.RecordedMachinery},
			subjects: []verify.Subject{app},
		},
		{
			name: "the machinery digest given", mode: modeVSA, given: []string{"--machinery-digest"},
			said:     signerLine + absent + subjectLine,
			pins:     verify.Pins{Signer: clitest.RecordedSigner, Machinery: tagC},
			subjects: []verify.Subject{app},
		},
		{
			name: "both digests and the subjects given", mode: modeRelease,
			given:    []string{"--signer-digest", "--machinery-digest", "--subjects"},
			said:     commitLine + absent + sbomLine + planLine,
			pins:     verify.Pins{Signer: tagC, Machinery: tagC},
			subjects: []verify.Subject{given}, sboms: []verify.Subject{sbom}, plan: []verify.Subject{sbom},
		},
		{
			name: "both digests and the SBOMs given", mode: modeRelease,
			given:    []string{"--signer-digest", "--machinery-digest", "--sboms"},
			said:     commitLine + absent + subjectLine,
			pins:     verify.Pins{Signer: tagC, Machinery: tagC},
			subjects: []verify.Subject{app}, sboms: []verify.Subject{given},
		},
		{
			name: "both digests and the plan given", mode: modeRelease,
			given:    []string{"--signer-digest", "--machinery-digest", "--inventories"},
			said:     commitLine + absent + subjectLine + sbomLine,
			pins:     verify.Pins{Signer: tagC, Machinery: tagC},
			subjects: []verify.Subject{app}, sboms: []verify.Subject{sbom}, plan: []verify.Subject{given},
		},
		{
			name: "everything given", mode: modeRelease,
			given:    []string{"--signer-digest", "--machinery-digest", "--subjects", "--sboms"},
			said:     commitLine,
			pins:     verify.Pins{Signer: tagC, Machinery: tagC},
			subjects: []verify.Subject{given}, sboms: []verify.Subject{given},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stageShipped(t)
			e := w.env(t, clitest.ScriptedBV{})
			manifest := tempFile(t, "manifest", given.SHA256+"  "+given.Name+"\n")

			args := []string{
				"--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/widget", "--tag", "v1.0.0",
			}

			for _, flag := range tc.given {
				value := manifest
				if strings.HasSuffix(flag, "-digest") {
					value = tagC
				}

				args = append(args, flag, value)
			}

			va, err := parseVerifyArgs(t.Context(), e, tc.mode, args)
			if err != nil {
				t.Fatalf("parseVerifyArgs = %v", err)
			}

			var out bytes.Buffer
			if err := va.derive(t.Context(), e, command.NewLatch(&out)); err != nil {
				t.Fatalf("derive = %v", err)
			}

			if out.String() != tc.said {
				t.Errorf("said:\n%s\nwant:\n%s", out.String(), tc.said)
			}

			if got := (verify.Pins{Signer: va.signerPin, Machinery: va.machineryPin}); got != tc.pins {
				t.Errorf("pins = %+v, want %+v", got, tc.pins)
			}

			if !slices.Equal(va.subjectList, tc.subjects) || !slices.Equal(va.sbomList, tc.sboms) ||
				!slices.Equal(va.inventoryList, tc.plan) {
				t.Errorf("subjects %v, SBOMs %v, plan %v, want %v, %v, %v",
					va.subjectList, va.sbomList, va.inventoryList, tc.subjects, tc.sboms, tc.plan)
			}
		})
	}
}

// TestSBOMsAreDerivedForADecidedReleaseAlone: no other mode reads them,
// and neither does a release whose policy declares no decision.
func TestSBOMsAreDerivedForADecidedReleaseAlone(t *testing.T) {
	decided := &policy.Policy{Trust: &policy.Trust{Decision: &policy.DecisionTrust{}}}
	undecided := &policy.Policy{Trust: &policy.Trust{}}

	for _, mode := range []string{modeRelease, modeVSA, modeSourceVSA, modeChain, modeRepro} {
		if got := (&verifyArgs{mode: mode, p: decided}).sbomsDerived(); got != (mode == modeRelease) {
			t.Errorf("%s: SBOMs derived = %v", mode, got)
		}

		if (&verifyArgs{mode: mode, p: undecided}).sbomsDerived() {
			t.Errorf("%s: SBOMs derived for a decision nobody declared", mode)
		}

		if (&verifyArgs{mode: mode, p: decided, sboms: "given"}).sbomsDerived() {
			t.Errorf("%s: SBOMs derived over the ones given", mode)
		}
	}
}

// TestVerifyDerivesPinsWithNoVerdictTrust: a policy that declares no
// verdict identity names no machinery repository, and the pins are
// still the ones the release's own trees state.
func TestVerifyDerivesPinsWithNoVerdictTrust(t *testing.T) {
	w := stageDerived(t, fixedTags{sha: tagC}, nil)
	e := w.env(t, clitest.ScriptedBV{})

	doc := clitest.PolicyObject(t, clitest.MustRead(t, w.policy))

	identities, ok := doc["trust"].(map[string]any)
	if !ok || identities["verdict"] == nil {
		t.Fatal("the fixture policy declares no verdict trust to take out")
	}

	delete(identities, "verdict")

	va, err := parseVerifyArgs(t.Context(), e, modeRelease, []string{
		"--policy", clitest.WritePolicy(t, string(clitest.MustMarshal(t, doc))), "--trusted-root", w.root,
		"--repo", "acme/widget", "--tag", "v1.0.0",
	})
	if err != nil {
		t.Fatalf("parseVerifyArgs = %v", err)
	}

	var out bytes.Buffer
	if err := va.derive(t.Context(), e, command.NewLatch(&out)); err != nil {
		t.Fatalf("derive = %v", err)
	}

	if va.signerPin != clitest.RecordedSigner || va.machineryPin != clitest.RecordedMachinery {
		t.Errorf("pins = %s, %s, want the trees' own", va.signerPin, va.machineryPin)
	}
}
