// The engine over two releases this organisation did not build, as
// recorded under testdata/outside: a build on the default branch, and
// one whose statement spells its files' names another way than the
// release does.

package verify_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/shipped"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	tagBuilds   = `"refs/tags/{tag}"`
	trunkBuilds = `"refs/heads/trunk"`
)

// outsideWorld is one recorded release and the signing a test scripts
// over it.
type outsideWorld struct {
	coords   verify.Coords
	commit   string
	workflow string
	signer   string
	refs     string
	// artifacts is what build.artifacts states, nothing where it is empty.
	artifacts string
	stmt      map[string]any
	// peeked, when set, is what the bundle says before it is verified.
	peeked map[string]any
	san    string
	ext    certificate.Extensions
	pins   verify.Pins
}

// recorded reads one recorded document whole.
func recorded(t *testing.T, name string) map[string]any {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("testdata", "outside", name))
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonx.DecodeBytes[map[string]any](b)
	if err != nil {
		t.Fatal(err)
	}

	return *doc
}

// builtOnTrunk is cli/cli v2.108.0: a dispatched run on the default
// branch built it and created its tag.
func builtOnTrunk(t *testing.T) *outsideWorld {
	t.Helper()

	const (
		commit   = "2f28d66fec4786d7e0fe6e549407932b73435b81"
		workflow = "cli/cli/.github/workflows/deployment.yml"
		at       = "https://github.com/" + workflow + "@refs/heads/trunk"
	)

	return &outsideWorld{
		coords: verify.Coords{Owner: "cli", Repo: "cli", Tag: "v2.108.0"},
		commit: commit, workflow: workflow, signer: "{owner}/{repo}/.github/workflows/deployment.yml", refs: trunkBuilds,
		stmt: recorded(t, "cli-v2.108.0-provenance.json"), san: at,
		ext: certificate.Extensions{
			BuildSignerDigest: commit, RunnerEnvironment: "github-hosted",
			SourceRepositoryURI: "https://github.com/cli/cli", BuildConfigURI: at,
		},
		pins: verify.Pins{Signer: commit, Machinery: commit},
	}
}

// policy is the policy of someone who verifies that project and declares
// nothing else.
func (w *outsideWorld) policy(t *testing.T) *policy.Policy {
	t.Helper()

	claims := ""
	if w.artifacts != "" {
		claims = `"artifacts": [` + w.artifacts + `],`
	}

	doc, err := policyfile.Load([]byte(`{
  "issuer": "` + issuer + `",
  "trust": {"provenance": {"signerWorkflow": "` + w.signer + `"}},
  "build": {
    "buildTypes": {"` + buildType + `": {"externalParameterKeys": ["workflow"]}},
    "refs": [` + w.refs + `],` + claims + `
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_2",
    "runnerEnvironments": ["github-hosted"]
  }
}`))
	if err != nil {
		t.Fatal(err)
	}

	return doc.Verify()
}

// attested are the files the recorded statement names.
func (w *outsideWorld) attested(t *testing.T) []verify.Subject {
	t.Helper()

	stmt, err := intoto.Parse(mustJSON(t, w.stmt))
	if err != nil {
		t.Fatal(err)
	}

	var out []verify.Subject
	for _, s := range stmt.Subject {
		out = append(out, verify.Subject{Name: *s.Name, SHA256: s.Digest[intoto.AlgSHA256]})
	}

	return out
}

// bundle is the recorded statement as the world has it signed.
func (w *outsideWorld) bundle(t *testing.T) *fakeBundle {
	t.Helper()

	fb := &fakeBundle{Stmt: mustJSON(t, w.stmt), SAN: w.san, Issuer: issuer, Ext: w.ext}
	if w.peeked != nil {
		fb.PeekStmt = mustJSON(t, w.peeked)
	}

	for _, s := range w.attested(t) {
		fb.Digests = append(fb.Digests, s.SHA256)
	}

	return fb
}

// store serves the one bundle for each file the statement names, and
// nothing for the other files of the release.
func (w *outsideWorld) store(t *testing.T, files []verify.Subject) fakeStore {
	t.Helper()

	bundle := w.bundle(t).bytes(t)
	store := fakeStore{bundles: map[string][]verify.StoredBundle{}}
	for _, s := range files {
		store.bundles[s.SHA256] = nil
	}

	for _, s := range w.attested(t) {
		store.bundles[s.SHA256] = []verify.StoredBundle{{URI: "https://store.example/prov", Bundle: bundle}}
	}

	return store
}

// verified runs the engine over the release holding these files.
func (w *outsideWorld) verified(t *testing.T, contents verify.Contents) (*verify.ReleaseVerdict, error) {
	t.Helper()

	return verify.Release(t.Context(), w.policy(t), w.coords, &verify.Published{Commit: w.commit, Contents: contents},
		w.pins, w.store(t, contents.Subjects).view(), fakeBV{}, discardLog)
}

// entry is the workflow the recorded build says it was started from.
func entry(stmt map[string]any) map[string]any {
	return dig(stmt, "predicate", "buildDefinition", "externalParameters", "workflow")
}

// TestReleaseHoldsTheBuildToTheDeclaredRefs: where a project builds its
// releases is what its policy says. The recorded build ran on the default
// branch: it verifies under a policy that admits that branch, signed
// there, and under no other.
func TestReleaseHoldsTheBuildToTheDeclaredRefs(t *testing.T) {
	t.Parallel()

	const (
		subject = "verify: gh_2.108.0_linux_386.deb: "
		tagRef  = "refs/tags/v2.108.0"
		foreign = "sigs/signer/.github/workflows/sign.yml"
	)

	pin := strings.Repeat("d", 40)

	for _, tt := range []struct {
		name  string
		shape func(t *testing.T, w *outsideWorld)
		// want is the refusal, empty where the release verifies.
		want string
	}{
		{name: "the recorded build, on the branch declared"},
		{
			name: "the recorded build, under a policy that admits the tag alone",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.refs = tagBuilds
			},
			want: subject + "the build ran at refs/heads/trunk, and the policy admits " + tagRef,
		},
		{
			name: "two refs declared, neither the build's",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.refs = tagBuilds + `, "refs/heads/release"`
			},
			want: subject + "the build ran at refs/heads/trunk, and the policy admits " + tagRef + ", refs/heads/release",
		},
		{
			name:  "two refs declared, the build at the second",
			shape: func(_ *testing.T, w *outsideWorld) { w.refs = tagBuilds + ", " + trunkBuilds },
		},
		{
			name: "a certificate that ran at another ref than the statement says",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.refs = tagBuilds + ", " + trunkBuilds
				w.ext.BuildConfigURI = "https://github.com/" + w.workflow + "@" + tagRef
			},
			want: subject + "externalParameters.workflow does not match the release coordinates: configRef",
		},
		{
			name: "signed at another ref than the statement says",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.refs = tagBuilds + ", " + trunkBuilds
				w.san = "https://github.com/" + w.workflow + "@" + tagRef
			},
			want: subject + "provenance bundle refused: identity mismatch",
		},
		{
			name: "a bundle that says one ref before it is verified and another after",
			shape: func(t *testing.T, w *outsideWorld) {
				t.Helper()

				w.refs = tagBuilds + ", " + trunkBuilds
				w.peeked = recorded(t, "cli-v2.108.0-provenance.json")
				entry(w.peeked)["ref"] = tagRef
				w.san = "https://github.com/" + w.workflow + "@" + tagRef
			},
			want: subject + "the verified provenance was built at another ref than it was signed at",
		},
		{
			name: "a verified statement that names no ref",
			shape: func(t *testing.T, w *outsideWorld) {
				t.Helper()

				w.peeked = recorded(t, "cli-v2.108.0-provenance.json")
				delete(entry(w.stmt), "ref")
			},
			want: subject + "externalParameters.workflow names no ref",
		},
		{
			name: "a predicate that does not decode",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.stmt["predicate"] = []any{}
			},
			want: subject + "provenance predicate: ",
		},
		{
			name: "a predicate that states no build",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.stmt["predicate"] = map[string]any{}
			},
			want: subject + "provenance: buildDefinition is absent",
		},
		{
			name: "parameters that are no object",
			shape: func(_ *testing.T, w *outsideWorld) {
				dig(w.stmt, "predicate", "buildDefinition")["externalParameters"] = []any{}
			},
			want: subject + "externalParameters: ",
		},
		{
			name: "a signer in another repository, at its pinned commit",
			shape: func(_ *testing.T, w *outsideWorld) {
				at := "https://github.com/" + foreign + "@" + pin
				w.signer, w.san, w.ext.BuildSignerDigest, w.pins.Signer = foreign, at, pin, pin
				dig(w.stmt, "predicate", "runDetails", "builder")["id"] = at
			},
		},
		{
			name: "a signer in a repository whose name begins with this one's",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.signer = "cli/cli-signer/.github/workflows/sign.yml"
				at := "https://github.com/" + w.signer + "@" + pin
				w.san, w.ext.BuildSignerDigest, w.pins.Signer = at, pin, pin
				dig(w.stmt, "predicate", "runDetails", "builder")["id"] = at
			},
		},
		{
			name: "a signer in another repository, at a ref",
			shape: func(_ *testing.T, w *outsideWorld) {
				w.signer, w.san, w.pins.Signer = foreign, "https://github.com/"+foreign+"@refs/heads/trunk", pin
			},
			want: subject + "provenance bundle refused: identity mismatch",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := builtOnTrunk(t)
			contents := exactly(w.attested(t))

			if tt.shape != nil {
				tt.shape(t, w)
			}

			got, err := w.verified(t, contents)

			switch {
			case tt.want == "" && (err != nil || got.SourceRevision() != w.commit):
				t.Errorf("Release = %+v, %v, want the release proved at %s", got, err, w.commit)
			case tt.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tt.want)):
				t.Errorf("Release = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestReleaseHoldsTheSourceRevisionToTheTag: a build of one commit is no
// proof of a tag at another, whatever else holds.
func TestReleaseHoldsTheSourceRevisionToTheTag(t *testing.T) {
	t.Parallel()

	w := builtOnTrunk(t)
	built := w.commit
	w.commit = strings.Repeat("e", 40)

	_, err := w.verified(t, exactly(w.attested(t)))

	want := "verify: gh_2.108.0_linux_386.deb: provenance attests source revision " + built + ", and v2.108.0 is commit " +
		w.commit
	if err == nil || err.Error() != want {
		t.Errorf("Release = %v, want %q", err, want)
	}
}

// builtAtTheTag is jdx/mise v2026.12.16: a push of the release tag built
// it, and its statement names each file "./" and its name.
func builtAtTheTag(t *testing.T) *outsideWorld {
	t.Helper()

	const (
		commit   = "03cab07e3ed0360829d851617d263547d9898008"
		workflow = "jdx/mise/.github/workflows/release.yml"
		at       = "https://github.com/" + workflow + "@refs/tags/v2026.12.16"
	)

	return &outsideWorld{
		coords: verify.Coords{Owner: "jdx", Repo: "mise", Tag: "v2026.12.16"},
		commit: commit, workflow: workflow, signer: "{owner}/{repo}/.github/workflows/release.yml", refs: tagBuilds,
		stmt: recorded(t, "mise-v2026.12.16-provenance.json"), san: at,
		ext: certificate.Extensions{
			BuildSignerDigest: commit, RunnerEnvironment: "github-hosted",
			SourceRepositoryURI: "https://github.com/jdx/mise", BuildConfigURI: at,
		},
		pins: verify.Pins{Signer: commit, Machinery: commit},
	}
}

// listed are the artifacts of a recorded listing: its assets, without
// those named, which are documents about the release.
func listed(t *testing.T, path string, documents ...string) []shipped.Artifact {
	t.Helper()

	type listing struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonx.DecodeForeign[listing](b)
	if err != nil {
		t.Fatal(err)
	}

	var out []shipped.Artifact

	for _, a := range doc.Assets {
		if !slices.Contains(documents, a.Name) {
			out = append(out, shipped.Artifact{Name: a.Name, SHA256: strings.TrimPrefix(a.Digest, "sha256:")})
		}
	}

	if len(out) != len(doc.Assets)-len(documents) {
		t.Fatalf("%s does not list the documents %v", path, documents)
	}

	return out
}

// miseListing is what the forge lists of the recorded mise release, less
// its checksum file and the attestation it carries.
func miseListing(t *testing.T) []shipped.Artifact {
	t.Helper()

	return listed(t, filepath.Join("testdata", "outside", "mise-v2026.12.16-assets.json"),
		"SHASUMS256.txt", "packslip.sigstore.json")
}

// TestReleaseCoverage: a release that states its contents is held to them
// by digest and name. One that does not is held to what the forge lists,
// or to what of it the policy says its build claims, by digest alone.
func TestReleaseCoverage(t *testing.T) {
	t.Parallel()

	const (
		archives   = `"{repo}-{tag}-*"`
		unattested = ": no verified provenance covers this subject"
		unclaimed  = "verify: provenance covers a subject this release does not claim"
	)

	// attested lists the files the recorded statement names, as the
	// release has them.
	attested := func(t *testing.T, w *outsideWorld) []shipped.Artifact {
		t.Helper()

		var out []shipped.Artifact
		for _, s := range w.attested(t) {
			out = append(out, shipped.Artifact{Name: s.Name, SHA256: s.SHA256})
		}

		return out
	}

	for _, tt := range []struct {
		name  string
		world func(t *testing.T) *outsideWorld
		lists func(t *testing.T, w *outsideWorld) []shipped.Artifact
		// claims is build.artifacts, none where it is empty.
		claims string
		// strict judges the same files as the release's own statement.
		strict bool
		want   string
		// over is how many subjects a passing run proves, and unjudged how
		// many it leaves out.
		over, unjudged int
	}{
		{
			name: "mise, whose build claims its archives", world: builtAtTheTag, claims: archives,
			lists: func(t *testing.T, _ *outsideWorld) []shipped.Artifact { t.Helper(); return miseListing(t) },
			over:  40, unjudged: 18,
		},
		{
			name: "mise, with nothing said of what its build claims", world: builtAtTheTag,
			lists: func(t *testing.T, _ *outsideWorld) []shipped.Artifact { t.Helper(); return miseListing(t) },
			want:  "verify: install.ps1" + unattested,
		},
		{
			name: "an entry that names no asset", world: builtAtTheTag, claims: archives + `, "{repo}-{version}-*"`,
			lists: func(t *testing.T, _ *outsideWorld) []shipped.Artifact { t.Helper(); return miseListing(t) },
			want:  "build.artifacts entry mise-2026.12.16-* names no asset of jdx/mise@v2026.12.16",
		},
		{
			name: "a claimed archive swapped for other bytes", world: builtAtTheTag, claims: archives,
			lists: func(t *testing.T, _ *outsideWorld) []shipped.Artifact {
				t.Helper()

				files := miseListing(t)
				i := slices.IndexFunc(files, func(a shipped.Artifact) bool {
					return a.Name == "mise-v2026.12.16-linux-x64.tar.gz"
				})
				files[i].SHA256 = digestHex([]byte("swapped"))

				return files
			},
			want: "verify: mise-v2026.12.16-linux-x64.tar.gz" + unattested,
		},
		{
			name: "cli, whose every listed artifact is attested", world: builtOnTrunk,
			lists: func(t *testing.T, _ *outsideWorld) []shipped.Artifact {
				t.Helper()

				return listed(t, filepath.Join("..", "gh", "testdata", "release-assets", "cli-v2.108.0.json"),
					"gh_2.108.0_checksums.txt")
			},
			over: 21,
		},
		{
			name: "a file under another name than the statement's", world: builtOnTrunk,
			lists: func(t *testing.T, w *outsideWorld) []shipped.Artifact {
				t.Helper()

				files := attested(t, w)
				files[0].Name = "renamed.deb"

				return files
			},
			over: 21,
		},
		{
			name: "a file no statement names", world: builtOnTrunk,
			lists: func(t *testing.T, w *outsideWorld) []shipped.Artifact {
				t.Helper()

				return append(attested(t, w), shipped.Artifact{Name: "late.zip", SHA256: digestHex([]byte("late"))})
			},
			want: "verify: late.zip" + unattested,
		},
		{
			name: "exact: a statement naming one file more", world: builtOnTrunk, strict: true,
			lists: func(t *testing.T, w *outsideWorld) []shipped.Artifact { t.Helper(); return attested(t, w)[1:] },
			want:  unclaimed,
		},
		{
			name: "exact: a file under another name than the statement's", world: builtOnTrunk, strict: true,
			lists: func(t *testing.T, w *outsideWorld) []shipped.Artifact {
				t.Helper()

				files := attested(t, w)
				files[0].Name = "renamed.deb"

				return files
			},
			want: unclaimed,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := tt.world(t)
			w.artifacts = tt.claims

			contents, err := assert.SelectArtifacts(w.coords, tt.lists(t, w), w.policy(t).Build)
			if err != nil {
				if err.Error() != tt.want {
					t.Errorf("SelectArtifacts = %v, want %q", err, tt.want)
				}

				return
			}

			if tt.strict {
				contents.Coverage = verify.CoverageExact
			}

			_, err = w.verified(t, *contents)

			switch {
			case tt.want != "":
				if err == nil || err.Error() != tt.want {
					t.Errorf("Release = %v, want %q", err, tt.want)
				}
			case err != nil || len(contents.Subjects) != tt.over || contents.Unjudged != tt.unjudged:
				t.Errorf("Release = %v over %d subject(s), %d unjudged, want %d and %d",
					err, len(contents.Subjects), contents.Unjudged, tt.over, tt.unjudged)
			}
		})
	}
}

// TestReleaseUnderNoKnownStanceIsStrict: only the lax stance, by its own
// name, loosens anything, and under any other an exact release passes.
func TestReleaseUnderNoKnownStanceIsStrict(t *testing.T) {
	t.Parallel()

	for _, stance := range []verify.Coverage{"", "exact", "unheard-of"} {
		w := builtOnTrunk(t)

		_, err := w.verified(t, verify.Contents{Subjects: w.attested(t)[1:], Coverage: stance})
		if want := "verify: provenance covers a subject this release does not claim"; err == nil || err.Error() != want {
			t.Errorf("Release under %q = %v, want %q", stance, err, want)
		}

		// The release that states its files as the statement does verifies.
		if _, err := w.verified(t, verify.Contents{Subjects: w.attested(t), Coverage: stance}); err != nil {
			t.Errorf("Release under %q, every file stated = %v", stance, err)
		}

		// Its files under other names than the statement's, too.
		renamed := w.attested(t)
		renamed[0].Name = "renamed.deb"

		if _, err := w.verified(t, verify.Contents{Subjects: renamed, Coverage: stance}); err == nil {
			t.Errorf("Release under %q took a file by its digest alone", stance)
		}
	}
}

// TestTheReportsWords: what a report states of a verdict's reach is read
// by other programs, so the words are a promise.
func TestTheReportsWords(t *testing.T) {
	t.Parallel()

	got := []string{
		string(verify.CoverageExact), string(verify.CoverageListed), string(verify.OriginManifest),
		string(verify.OriginListing), string(verify.OriginDeclared), string(verify.OriginGiven),
	}
	if want := []string{"exact", "listed", "manifest", "listing", "declared", "given"}; !slices.Equal(got, want) {
		t.Errorf("the words are %q, want %q", got, want)
	}
}

// TestClosingLineSaysWhoseListItWas: a verdict's count is never read as
// more than it is, whoever stated the list.
func TestClosingLineSaysWhoseListItWas(t *testing.T) {
	t.Parallel()

	for origin, clause := range map[verify.Origin]string{
		verify.OriginManifest: "the release's manifest exactly",
		verify.OriginListing:  "every artifact the forge lists",
		verify.OriginDeclared: "the artifacts build.artifacts names; 7 other artifact(s) not judged",
		verify.OriginGiven:    "the subjects --subjects names",
	} {
		w, v, e := newReleaseWorld(), newVSAWorld(), builtOnTrunk(t)
		w.build(t)
		v.assemble(t)

		var lines []string

		log := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
		over := func(subjects []verify.Subject) verify.Contents {
			return verify.Contents{Subjects: subjects, Coverage: verify.CoverageExact, Origin: origin, Unjudged: 7}
		}

		decided := w.published()
		decided.Contents = over(w.subjects)

		if _, err := verify.Release(
			t.Context(), loadPolicy(t), coords, decided, pins, w.store.view(), fakeBV{}, log,
		); err != nil {
			t.Fatal(err)
		}

		if _, err := verify.Release(
			t.Context(), e.policy(t), e.coords, &verify.Published{Commit: e.commit, Contents: over(e.attested(t))}, e.pins,
			e.store(t, e.attested(t)).view(), fakeBV{}, log,
		); err != nil {
			t.Fatal(err)
		}

		if _, err := verify.VSA(
			t.Context(), loadPolicy(t), coords, over(v.subjects), pins, v.store.view(), fakeBV{}, log,
			verify.EnrichmentDemand{},
		); err != nil {
			t.Fatal(err)
		}

		for _, want := range []string{
			"verify: release acme/widget@v1.2.3: source revision " + srcRev +
				", 2 attestation(s) opened over 2 subject(s), " + clause,
			"verify: release cli/cli@v2.108.0: source revision " + e.commit +
				", 1 provenance attestation(s) opened over 21 subject(s), " + clause,
			"verify: vsa acme/widget@v1.2.3: verdict verified over 1 subject(s), " + clause,
		} {
			if !slices.Contains(lines, want) {
				t.Errorf("%s: the run said\n%s\nwant the line %q", origin, strings.Join(lines, "\n"), want)
			}
		}
	}
}

// TestReleaseReadsProvenanceTheReleaseCarries: the specification has a
// producer publish provenance as part of the release. A bundle among the
// release's assets proves a file as a stored one does, under the same rule
// and once, and what no pass can verify is said and never counted.
func TestReleaseReadsProvenanceTheReleaseCarries(t *testing.T) {
	t.Parallel()

	const (
		asset   = "https://github.com/cli/cli/releases/download/v2.108.0/provenance.jsonl"
		stored  = "https://store.example/prov"
		subject = "verify: gh_2.108.0_linux_386.deb: "
		bare    = ", and the release carries 2 attestation(s) in a form this build does not verify"
	)

	// respelled is a bundle's JSON written another way, as a forge that
	// parsed it serves it.
	respelled := func(b []byte) []byte { return append([]byte(" "), b...) }

	for _, tt := range []struct {
		name  string
		shape func(w *outsideWorld)
		// store is what the attestation store answers for every file.
		store func(own verify.StoredBundle) ([]verify.StoredBundle, error)
		// carried is what the release carries, given its own bundle.
		carried func(t *testing.T, own verify.StoredBundle) verify.Carried
		want    string
		cites   []string
	}{
		{
			name:    "the release alone holds it",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, verify.ErrNothingStored },
			carried: carrying, cites: []string{asset},
		},
		{
			name:    "a store that answers with nothing",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, nil },
			carried: carrying, cites: []string{asset},
		},
		{
			name:  "provenance carried after another claim",
			store: func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, verify.ErrNothingStored },
			carried: func(t *testing.T, own verify.StoredBundle) verify.Carried {
				t.Helper()

				return verify.Carried{Bundles: []verify.StoredBundle{otherClaim(t), own}}
			},
			cites: []string{asset},
		},
		{
			name: "provenance stored after another claim",
			store: func(own verify.StoredBundle) ([]verify.StoredBundle, error) {
				return []verify.StoredBundle{otherClaim(t), {URI: stored, Bundle: own.Bundle}}, nil
			},
			carried: func(*testing.T, verify.StoredBundle) verify.Carried { return verify.Carried{} },
			cites:   []string{stored},
		},
		{
			name: "the same bundle in both places",
			store: func(own verify.StoredBundle) ([]verify.StoredBundle, error) {
				return []verify.StoredBundle{{URI: stored, Bundle: respelled(own.Bundle)}}, nil
			},
			carried: carrying, cites: []string{stored},
		},
		{
			name:    "a carried bundle signed by another identity",
			shape:   func(w *outsideWorld) { w.san = "https://github.com/mallory/x.yml@y" },
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, verify.ErrNothingStored },
			carried: carrying, want: subject + "provenance bundle refused: identity mismatch",
		},
		{
			name:  "a store that could not be read",
			store: func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, fakeError("torn") },
			carried: func(t *testing.T, own verify.StoredBundle) verify.Carried {
				t.Helper()

				c := carrying(t, own)
				c.Envelopes = 2

				return c
			},
			want: subject + "no attestation retrievable: torn",
		},
		{
			name:    "a store that could not be read, and nothing carried",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, fakeError("torn") },
			carried: func(*testing.T, verify.StoredBundle) verify.Carried { return verify.Carried{} },
			want:    subject + "no attestation retrievable: torn",
		},
		{
			name:    "proof in bare envelopes alone",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, verify.ErrNothingStored },
			carried: func(*testing.T, verify.StoredBundle) verify.Carried { return verify.Carried{Envelopes: 2} },
			want:    subject + "no attestation retrievable: the store holds no attestations for this digest" + bare,
		},
		{
			name:    "proof in one bare envelope",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, nil },
			carried: func(*testing.T, verify.StoredBundle) verify.Carried { return verify.Carried{Envelopes: 1} },
			want:    subject + "no verified provenance covers this subject" + strings.Replace(bare, "2", "1", 1),
		},
		{
			name:    "bare envelopes, and a store that answers with nothing",
			store:   func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, nil },
			carried: func(*testing.T, verify.StoredBundle) verify.Carried { return verify.Carried{Envelopes: 2} },
			want:    subject + "no verified provenance covers this subject" + bare,
		},
		{
			name:  "proof nowhere",
			store: func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, verify.ErrNothingStored },
			carried: func(t *testing.T, _ verify.StoredBundle) verify.Carried {
				t.Helper()

				return verify.Carried{Bundles: []verify.StoredBundle{otherClaim(t)}}
			},
			want: subject + "no attestation retrievable: the store holds no attestations for this digest",
		},
		{
			name:  "a carried bundle that does not read",
			store: func(verify.StoredBundle) ([]verify.StoredBundle, error) { return nil, nil },
			carried: func(_ *testing.T, own verify.StoredBundle) verify.Carried {
				return verify.Carried{Bundles: []verify.StoredBundle{{URI: own.URI, Bundle: []byte("{")}}}
			},
			want: "verify: what the release carries: unreadable bundle at " + asset + ": ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := builtOnTrunk(t)
			files := w.attested(t)

			if tt.shape != nil {
				tt.shape(w)
			}

			own := verify.StoredBundle{URI: asset, Bundle: w.bundle(t).bytes(t)}
			held, err := tt.store(own)

			got, err := verify.Release(t.Context(), w.policy(t), w.coords,
				&verify.Published{Commit: w.commit, Contents: exactly(files), Carried: tt.carried(t, own)},
				w.pins, verify.NewStoreView(everywhere{bundles: held, err: err}), fakeBV{}, discardLog)
			if tt.want != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tt.want) ||
					strings.Contains(err.Error(), "in a form") != strings.Contains(tt.want, "in a form") {
					t.Errorf("Release = %v, want %q", err, tt.want)
				}

				return
			}

			if err != nil {
				t.Fatalf("Release = %v", err)
			}

			var cited []string
			for _, ref := range got.InputAttestations() {
				cited = append(cited, ref.URI)
			}

			if !slices.Equal(cited, tt.cites) {
				t.Errorf("the verdict rests on %q, want %q", cited, tt.cites)
			}
		})
	}
}

// TestACarriedBundleIsNotWaitedFor: the store's wait is for an attestation
// just published, and a subject whose proof the release carries has none to
// wait for. A store that failed to answer is another matter, and is asked
// again; and a subject whose proof is nowhere yet is waited for.
func TestACarriedBundleIsNotWaitedFor(t *testing.T) {
	t.Parallel()

	const (
		absent = http.StatusNotFound
		down   = http.StatusServiceUnavailable
	)

	for _, tt := range []struct {
		name    string
		answers []int
		// bare is a release that carries nothing.
		bare bool
	}{
		{name: "nothing stored", answers: []int{absent}},
		{name: "a store that is down, then answering", answers: []int{down, absent}},
		{name: "a throttle, then nothing stored", answers: []int{http.StatusTooManyRequests, absent}},
		{
			name: "nothing stored, and nothing carried", bare: true,
			answers: slices.Repeat([]int{absent}, ghstore.DefaultAttempts),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			answers := tt.answers

			var asked atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				i := int(asked.Add(1)) - 1
				if i >= len(answers) {
					t.Errorf("the store was asked %d times, want %d", i+1, len(answers))

					i = len(answers) - 1
				}

				rw.WriteHeader(answers[i])
			}))
			t.Cleanup(srv.Close)

			store := &ghstore.Client{
				Base: srv.URL, HTTP: srv.Client(), Sleep: func(context.Context, time.Duration) error { return nil },
			}

			w := builtOnTrunk(t)

			var own verify.Carried
			if !tt.bare {
				own = carrying(t, verify.StoredBundle{URI: "https://dl.example/provenance.json", Bundle: w.bundle(t).bytes(t)})
			}

			got, err := verify.Release(t.Context(), w.policy(t), w.coords, &verify.Published{
				Commit:   w.commit,
				Contents: verify.Contents{Subjects: w.attested(t)[:1], Coverage: verify.CoverageListed},
				Carried:  own,
			}, w.pins, verify.NewStoreView(store), fakeBV{}, discardLog)
			if tt.bare != errors.Is(err, verify.ErrNothingStored) || (got == nil) != tt.bare {
				t.Errorf("Release = %+v, %v, want it proved by what it carries, or refused for want of it", got, err)
			}

			if int(asked.Load()) != len(answers) {
				t.Errorf("the store was asked %d time(s), want %d", asked.Load(), len(answers))
			}
		})
	}
}

// otherClaim is a bundle about the recorded cli/cli files that is no
// provenance of them: what the forge says of a release it holds.
func otherClaim(t *testing.T) verify.StoredBundle {
	t.Helper()

	stmt := recorded(t, "cli-v2.108.0-provenance.json")
	stmt["predicateType"] = "https://in-toto.io/attestation/release/v0.2"

	claim := &fakeBundle{Stmt: mustJSON(t, stmt)}

	return verify.StoredBundle{URI: "https://store.example/release", Bundle: claim.bytes(t)}
}

// carrying is a release that carries that one bundle.
func carrying(_ *testing.T, own verify.StoredBundle) verify.Carried {
	return verify.Carried{Bundles: []verify.StoredBundle{own}}
}

// everywhere is a store that answers the same for every digest.
type everywhere struct {
	bundles []verify.StoredBundle
	err     error
}

func (s everywhere) Bundles(context.Context, string, string, verify.Absence) ([]verify.StoredBundle, error) {
	return s.bundles, s.err
}
