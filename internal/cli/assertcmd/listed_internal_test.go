// `assert evidence` under a policy that declares no evidence section, run
// over a recorded forge.

package assertcmd

import (
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
)

// provenanceOver is a Sigstore bundle, signed by nobody, whose statement
// is build provenance for one digest.
func provenanceOver(digest string) string {
	stmt := `{"_type": "https://in-toto.io/Statement/v1", "subject": [{"digest": {"sha256": "` + digest + `"}}], ` +
		`"predicateType": "https://slsa.dev/provenance/v1", "predicate": {}}`

	return `{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", ` +
		`"verificationMaterial": {"publicKey": {"hint": "nobody"}}, ` +
		`"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": "` +
		base64.StdEncoding.EncodeToString([]byte(stmt)) + `", "signatures": [{"sig": "AA=="}]}}`
}

// listedSnapshot records acme/widget with one release of these files. The
// store holds provenance for each that attested names, and the bytes
// of the one named lost are not recorded.
func listedSnapshot(t *testing.T, names, attested []string, lost string) string {
	t.Helper()

	const release = "acme/widget/releases/v1.0.0/"

	files := map[string][]byte{}
	for _, name := range names {
		files[name] = []byte(name)
	}

	tree := map[string]string{
		"acme/widget/tags.json": `["v1.0.0"]`,
		release + "assets.json": string(clitest.MustMarshal(t, ghtest.Listing(slices.Sorted(maps.Keys(files)), files))),
	}

	for name, content := range files {
		if name != lost {
			tree[release+"heads/512/"+name] = string(ghtest.Head(content, 512))
		}

		held := `[]`
		if slices.Contains(attested, name) {
			held = `[` + provenanceOver(chain.SHA256Hex(content)) + `]`
		}

		tree["acme/widget/attestations/"+chain.SHA256Hex(content)+".json"] = held
	}

	dir := t.TempDir()
	clitest.WriteTree(t, dir, tree)

	return dir
}

// guidePolicy is the policy docs/adoption.md gives one repository, with
// the start it has an audit add. It says what its build claims; without
// claims it says nothing of that.
func guidePolicy(t *testing.T, claims bool) string {
	t.Helper()

	const guide = "../../../docs/adoption.md"

	doc := clitest.PolicyObject(t, clitest.WithSections(t,
		clitest.Fence(t, guide, "json policy-single"), clitest.Fence(t, guide, "json policy-start")))

	build, ok := doc["build"].(map[string]any)
	if !ok || build["artifacts"] == nil {
		t.Fatalf("build = %v, want the guide's claim of artifacts", doc["build"])
	}

	if !claims {
		delete(build, "artifacts")
	}

	return clitest.WritePolicy(t, string(clitest.MustMarshal(t, doc)))
}

// TestAssertEvidenceOverAReleaseWithNoManifest: the guide's own policy
// audits a repository whose releases state no manifest. The run says once
// which reading it was, and the report carries it.
func TestAssertEvidenceOverAReleaseWithNoManifest(t *testing.T) {
	const line = "assert: evidence: the policy declares no evidence section; each release is judged by "

	both := []string{"widget-v1.0.0-linux.tar.gz", "install.sh"}

	for _, tt := range []struct {
		name            string
		claims          bool
		attested        []string
		lost            string
		code            int
		ending, subject string
	}{
		{
			name: "every artifact has provenance", attested: both, code: command.ExitOK,
			ending: "what the forge lists\n", subject: "listing",
		},
		{
			name: "one has none", attested: both[:1], code: command.ExitRefused,
			ending: "what the forge lists\n", subject: "listing",
		},
		{
			name: "one the build does not claim has none", claims: true, attested: both[:1],
			code:   command.ExitOK,
			ending: "the artifacts build.artifacts names among what the forge lists\n", subject: "declared",
		},
		{
			name: "one cannot be read", attested: both, lost: both[0], code: command.ExitBlind,
			ending: "what the forge lists\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			args := []string{
				"assert", "evidence", "--repo", "acme/widget", "--policy", guidePolicy(t, tt.claims),
				"--snapshot", listedSnapshot(t, both, tt.attested, tt.lost), "--json",
			}

			got := e.ran(t, args)
			if got.Code != tt.code || strings.Count(got.Stderr, line+tt.ending) != 1 {
				t.Fatalf("%+v, want exit %d saying %q once", got, tt.code, line+tt.ending)
			}

			if tt.subject == "" {
				return
			}

			facts := map[string]string{}
			for _, f := range clitest.DecodeReport(t, got.Stdout).Facts {
				facts[f.Name] = f.Value
			}

			if facts["coverage"] != "listed" || facts["subjects"] != tt.subject {
				t.Errorf("facts = %v, want coverage listed and subjects %s", facts, tt.subject)
			}
		})
	}
}
