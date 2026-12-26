// The engine over two releases this organisation did not build, as
// recorded under testdata/outside: a build on the default branch, and
// one whose statement spells its files' names another way than the
// release does.

package verify_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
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
	stmt     map[string]any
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

	doc, err := policyfile.Load([]byte(`{
  "issuer": "` + issuer + `",
  "trust": {"provenance": {"signerWorkflow": "` + w.signer + `"}},
  "build": {
    "buildTypes": {"` + buildType + `": {"externalParameterKeys": ["workflow"]}},
    "refs": [` + w.refs + `],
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

// verified runs the engine over the release holding these files, the one
// bundle served for each that the statement names.
func (w *outsideWorld) verified(t *testing.T, contents verify.Contents) (*verify.ReleaseVerdict, error) {
	t.Helper()

	fb := &fakeBundle{Stmt: mustJSON(t, w.stmt), SAN: w.san, Issuer: issuer, Ext: w.ext}
	if w.peeked != nil {
		fb.PeekStmt = mustJSON(t, w.peeked)
	}

	named := w.attested(t)
	for _, s := range named {
		fb.Digests = append(fb.Digests, s.SHA256)
	}

	store := fakeStore{bundles: map[string][]verify.StoredBundle{}}
	for _, s := range contents.Subjects {
		store.bundles[s.SHA256] = nil
	}

	for _, s := range named {
		store.bundles[s.SHA256] = []verify.StoredBundle{{URI: "https://store.example/prov", Bundle: fb.bytes(t)}}
	}

	return verify.Release(t.Context(), w.policy(t), w.coords, &verify.Published{Commit: w.commit, Contents: contents},
		w.pins, store.view(), fakeBV{}, discardLog)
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

// TestReleaseCoverage: a release that states its contents is held to them
// by digest and name, and one that does not is held to what it is listed
// as holding, by digest alone.
func TestReleaseCoverage(t *testing.T) {
	t.Parallel()

	unattested := verify.Subject{Name: "unattested.zip", SHA256: digestHex([]byte("unattested"))}

	for _, tt := range []struct {
		name     string
		coverage verify.Coverage
		files    func(attested []verify.Subject) []verify.Subject
		want     string
	}{
		{
			name: "listed: a file under another name than the statement's", coverage: verify.CoverageListed,
			files: func(a []verify.Subject) []verify.Subject {
				renamed := slices.Clone(a)
				renamed[0].Name = "renamed.deb"

				return renamed
			},
		},
		{
			name: "listed: a statement naming a file the release does not list", coverage: verify.CoverageListed,
			files: func(a []verify.Subject) []verify.Subject { return a[1:] },
		},
		{
			name: "listed: a file no statement names", coverage: verify.CoverageListed,
			files: func(a []verify.Subject) []verify.Subject { return append(slices.Clone(a), unattested) },
			want:  "verify: unattested.zip: no verified provenance covers this subject",
		},
		{
			name: "exact: a file under another name than the statement's", coverage: verify.CoverageExact,
			files: func(a []verify.Subject) []verify.Subject {
				renamed := slices.Clone(a)
				renamed[0].Name = "renamed.deb"

				return renamed
			},
			want: "verify: provenance covers a subject this release does not claim",
		},
		{
			name: "exact: a statement naming one file more", coverage: verify.CoverageExact,
			files: func(a []verify.Subject) []verify.Subject { return a[1:] },
			want:  "verify: provenance covers a subject this release does not claim",
		},
		{
			name:  "no stance stated is the strict one",
			files: func(a []verify.Subject) []verify.Subject { return a[1:] },
			want:  "verify: provenance covers a subject this release does not claim",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := builtOnTrunk(t)

			_, err := w.verified(t, verify.Contents{Subjects: tt.files(w.attested(t)), Coverage: tt.coverage})
			if got := said(err); got != tt.want {
				t.Errorf("Release said %q, want %q", got, tt.want)
			}
		})
	}
}

// said is an error's words, none for nil.
func said(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}
