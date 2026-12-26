// `stele verify source-vsa` over a published source verdict: a real
// repository, linked and tagged, and the envelope as the release asset
// the policy names.

package verifycmd

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
)

// tagger is who makes the release tags below.
const tagger = "release-mint[bot]"

// verdictPolicy is the policy of a publisher of source verdicts.
func verdictPolicy(t *testing.T) string {
	t.Helper()

	return clitest.WritePolicy(t, clitest.WithSections(t, clitest.Policy, `"evidence": {
	  "sbomSuffix": ".spdx.json", "checksums": "checksums.txt", "sourceVerdictBundle": "source-verdict.json",
	  "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	  "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}},
	  "tags": {"tagPattern": "^v[0-9]", "taggerName": "`+tagger+`", "identityPattern": "^https://github\\.com/acme/",
	    "proofFloor": {"floor": "observer-timestamp"}, "unsigned": []}`))
}

// publication is a tagged and linked commit, and the forge its source
// verdict is published on.
type publication struct {
	repo   *clitest.SourceRepo
	commit string
	forge  gh.Forge
}

// publish links a commit, tags it v1.2.3 and publishes that tag's source
// verdict on the release of each tag given.
func publish(t *testing.T, releases ...string) *publication {
	t.Helper()

	r := clitest.NewSourceRepo(t)
	commit := r.Commit("feat: the release")
	r.Link(clitest.Policy, commit)
	r.Annotated("v1.2.3", commit, tagger, true)

	envelope, assets := string(r.SourceVerdict(clitest.Policy, "v1.2.3")), map[string]string{}
	for _, tag := range releases {
		assets["acme/widget/releases/"+tag+"/assets/source-verdict.json"] = envelope
	}

	dir := t.TempDir()
	clitest.WriteTree(t, dir, assets)

	return &publication{repo: r, commit: commit, forge: clitest.SnapshotAt(t, dir)}
}

// env is an environment that trusts what the publisher signed and reads
// the forge it published on.
func (p *publication) env(t *testing.T) *verifyEnv {
	t.Helper()

	e := newVerifyEnv(clitest.NewEnv(t))
	e.proves(p.repo.BV)
	e.reads(p.forge)

	return e
}

// verify runs `stele verify source-vsa` for one tag. The extra flags come
// last, so they win.
func (p *publication) verify(t *testing.T, policy, tag string, extra ...string) clitest.Ran {
	t.Helper()

	return p.env(t).ran(t, append([]string{
		"verify", "source-vsa", "--policy", policy, "--trusted-root", clitest.NewInputs(t).Root,
		"--repo", "acme/widget", "--tag", tag, "--git-dir", p.repo.Dir, "--machinery-digest", clitest.MachineryPin,
	}, extra...))
}

// TestVerifySourceVSA: the published verdict, fetched as the release
// asset the policy names, reads back against the tag's commit
// and that commit's link — and the report carries both.
func TestVerifySourceVSA(t *testing.T) {
	w := publish(t, "v1.2.3")
	policyPath := verdictPolicy(t)

	run := w.verify(t, policyPath, "v1.2.3", "--json")
	if run.Code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", run.Code, run.Stdout, run.Stderr)
	}

	doc := clitest.DecodeReport(t, run.Stdout)
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}

	if got := factOf(doc, "sourceRevision"); got != w.commit {
		t.Errorf("sourceRevision = %q, want %q", got, w.commit)
	}

	if got := factOf(doc, "verifiedLevels"); got != "SLSA_SOURCE_LEVEL_3 ORG_SOURCE_GATED" {
		t.Errorf("verifiedLevels = %q, want the link's levels", got)
	}
}

// TestVerifySourceVSARefusals: each guard of the read refuses by name.
func TestVerifySourceVSARefusals(t *testing.T) {
	w := publish(t, "v1.2.3", "v1.2.4", "v9.9.9")
	policyPath := verdictPolicy(t)

	// Another tag on the same commit, served the same verdict: the
	// subject matches, the tag it names does not.
	w.repo.Annotated("v1.2.4", w.commit, tagger, true)

	bare := clitest.WritePolicy(t, strings.Replace(
		clitest.MustRead(t, policyPath), `"sourceVerdictBundle":"source-verdict.json",`, "", 1,
	))
	notAPolicy := clitest.WritePolicy(t, `{}`)

	tests := []struct {
		name  string
		tag   string
		extra []string
		code  int
		want  string
	}{
		{
			"a verdict naming another tag fails by name", "v1.2.4",
			nil, command.ExitRefused,
			`sourceRefs names "[refs/tags/v1.2.3]", not exactly refs/tags/v1.2.4`,
		},
		{
			"the asset is not published", "v1.2.5",
			nil, command.ExitRefused,
			"source verdict asset source-verdict.json of acme/widget@v1.2.5: ",
		},
		{
			"the tag is not in the clone", "v9.9.9",
			nil, command.ExitRefused,
			"tag v9.9.9 is not in the clone",
		},
		{
			"the clone cannot be opened", "v1.2.3",
			[]string{"--git-dir", "/nonexistent"},
			command.ExitRefused, "verify: ",
		},
		{"no --tag", "", nil, command.ExitUsage, "--tag is required"},
		{"no --git-dir", "v1.2.3", []string{"--git-dir", ""}, command.ExitUsage, "--git-dir is required"},
		{"no --policy", "v1.2.3", []string{"--policy", ""}, command.ExitUsage, "--policy is required"},
		{
			"an unreadable policy", "v1.2.3",
			[]string{"--policy", "/nonexistent"},
			command.ExitUsage,
			"reading the policy (--policy):",
		},
		{
			"an invalid policy", "v1.2.3",
			[]string{"--policy", notAPolicy},
			command.ExitUsage,
			"policy: issuer must be present",
		},
		{
			"a policy naming no asset", "v1.2.3",
			[]string{"--policy", bare},
			command.ExitUsage,
			"the policy declares no evidence.sourceVerdictBundle — there is no asset a source verdict is published as\n",
		},
		{
			"a policy with no evidence section", "v1.2.3",
			[]string{"--policy", clitest.WritePolicy(t, clitest.Policy)},
			command.ExitUsage,
			"the policy declares no evidence.sourceVerdictBundle — there is no asset a source verdict is published as\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := w.verify(t, policyPath, tt.tag, tt.extra...)
			if run.Code != tt.code || !strings.Contains(run.Stderr, tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %d and %q", run.Code, run.Stderr, tt.code, tt.want)
			}
		})
	}
}

// TestVerifySourceVSAWithoutASourceSection: a policy that
// declares no source section names no resource for the verdict.
func TestVerifySourceVSAWithoutASourceSection(t *testing.T) {
	w := publish(t, "v1.2.3")
	policyPath := verdictPolicy(t)

	run := w.verify(t, clitest.WithoutSection(t, policyPath, "source"), "v1.2.3")
	if want := "the policy declares no source section — a source verdict names its resource\n"; run.Code !=
		command.ExitRefused || !strings.Contains(run.Stderr, want) {
		t.Fatalf("Run = %d, stderr %q", run.Code, run.Stderr)
	}
}
