// `derive population` at the command surface (stele#388).

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/population"
)

// popForge is a forge whose listing answers with names, or tears.
type popForge struct {
	gh.Forge

	repos   []gh.Repo
	listErr error
}

func (f *popForge) ListRepos(context.Context, string) ([]gh.Repo, error) { return f.repos, f.listErr }

// popOrg is three live repositories, an archive and a fork.
func popOrg() *popForge {
	return &popForge{repos: []gh.Repo{
		{Name: "canon"},
		{Name: "lab"},
		{Name: "signer"},
		{Name: "attic", Archived: true},
		{Name: "mirror", Fork: true},
	}}
}

// popRoster is the declared population: canon by default, lab excluded,
// signer on source alone.
const popRoster = `"population": {"repositories": [
    {"repo": "canon"},
    {"repo": "lab", "tracks": [], "reason": "a laboratory: it publishes nothing"},
    {"repo": "signer", "tracks": ["source"], "reason": "the signing workflow repository"}
  ]},`

// popPolicy writes a policy carrying the given population
// section ("" for none).
func popPolicy(t *testing.T, section string) string {
	t.Helper()

	doc := `{` + clitest.MinimalMembers + `, ` + section + `
  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}}`

	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// popEnv is an environment whose forge is f.
func popEnv(t *testing.T, f gh.Forge) *deriveEnv {
	t.Helper()

	e := newDeriveTestEnv(t)
	e.NewForge = func() gh.Forge { return f }

	return e
}

type popRun struct {
	code           int
	stdout, stderr string
}

func derivePop(t *testing.T, e *deriveEnv, args ...string) popRun {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, e, append([]string{"population"}, args...), &stdout, &stderr)

	return popRun{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func decodePop(t *testing.T, s string) population.Document {
	t.Helper()

	doc, err := jsonx.DecodeBytes[population.Document]([]byte(s))
	if err != nil {
		t.Fatalf("not a population document: %v\n%s", err, s)
	}

	return *doc
}

// TestDerivePopulationPrintsTheSet: the organisation's population, one
// member per declared repository with its resolved tracks.
func TestDerivePopulationPrintsTheSet(t *testing.T) {
	e := popEnv(t, popOrg())

	run := derivePop(t, e, "--policy", popPolicy(t, popRoster), "--org", "acme")
	if run.code != command.ExitOK {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	doc := decodePop(t, run.stdout)

	var got []string
	for _, m := range doc.Members {
		got = append(got, m.Repo+":"+strings.Join(m.Tracks, "+"))
	}

	if !slices.Equal(got, []string{"canon:build+source+dependency", "lab:", "signer:source"}) {
		t.Fatalf("members = %v", got)
	}
}

// TestDerivePopulationIsTheAssertPopulation: the verb prints exactly
// what population.Resolve — the one door every assert target walks
// through — returns for the same forge and policy.
func TestDerivePopulationIsTheAssertPopulation(t *testing.T) {
	f := popOrg()
	e := popEnv(t, f)

	policyPath := popPolicy(t, popRoster)

	pol, err := (&command.PolicyFlag{Path: policyPath}).Load()
	if err != nil {
		t.Fatal(err)
	}

	set, err := population.Resolve(t.Context(), population.Scope{Org: "acme"}, f, pol.Population)
	if err != nil {
		t.Fatal(err)
	}

	want, err := jsonx.Marshal(set.Document())
	if err != nil {
		t.Fatal(err)
	}

	run := derivePop(t, e, "--policy", policyPath, "--org", "acme")
	if strings.TrimSpace(run.stdout) != string(want) {
		t.Fatalf("printed %s\nassert's %s", run.stdout, want)
	}
}

// TestDerivePopulationExitCodes: disagreement is 1 and prints both
// directions by name; a listing that cannot be read is 4.
func TestDerivePopulationExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		forge   gh.Forge
		section string
		code    int
		want    string
	}{
		{
			"a declared member the listing does not show", &popForge{repos: []gh.Repo{{Name: "canon"}, {Name: "lab"}}},
			popRoster, command.ExitRefused, "the declared population names signer, which the listing does not show",
		},
		{
			"a listed repository nobody declared", &popForge{repos: append(popOrg().repos, gh.Repo{Name: "new"})},
			popRoster, command.ExitRefused, "the listing shows new, which the declared population does not account for",
		},
		{
			"an unreadable listing", &popForge{listErr: errors.New("403 the credential cannot list")}, popRoster,
			command.ExitBlind, "403 the credential cannot list",
		},
		{
			"a forge that cannot list at all",
			struct{ gh.Forge }{},
			popRoster, command.ExitBlind,
			"this forge cannot list acme",
		},
		{
			"an empty listing under the default predicate", &popForge{}, "", command.ExitBlind,
			"holds no repository the population admits",
		},
		{"only archives and forks under the default predicate", &popForge{repos: []gh.Repo{
			{Name: "attic", Archived: true}, {Name: "mirror", Fork: true},
		}}, "", command.ExitBlind, "holds no repository the population admits"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := popEnv(t, tt.forge)

			run := derivePop(t, e, "--policy", popPolicy(t, tt.section), "--org", "acme")
			if run.code != tt.code || !strings.Contains(run.stderr, tt.want) {
				t.Fatalf("code = %d, stderr %q — want %d and %q", run.code, run.stderr, tt.code, tt.want)
			}
		})
	}
}

// TestDerivePopulationPrintsTheDisagreement: a refused reconciliation
// still prints both directions, and no members.
func TestDerivePopulationPrintsTheDisagreement(t *testing.T) {
	e := popEnv(t, &popForge{repos: []gh.Repo{{Name: "canon"}, {Name: "lab"}, {Name: "new"}}})

	run := derivePop(t, e, "--policy", popPolicy(t, popRoster), "--org", "acme")
	if run.code != command.ExitRefused {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	doc := decodePop(t, run.stdout)
	if len(doc.Members) != 0 || !slices.Equal(doc.Reconciliation.Undeclared, []string{"new"}) ||
		!slices.Equal(doc.Reconciliation.Unlisted, []string{"signer"}) {
		t.Fatalf("document = %+v", doc)
	}
}

// TestDerivePopulationOneRepository: the --repo question's pass and its
// refusals by name.
func TestDerivePopulationOneRepository(t *testing.T) {
	e := popEnv(t, popOrg())

	declared := popPolicy(t, popRoster)
	undeclared := popPolicy(t, "")

	tests := []struct {
		name   string
		policy string
		repo   string
		tracks string
		code   int
		want   string
	}{
		{"a member stating its declared tracks", declared, "acme/signer", "source", command.ExitOK, ""},
		{"a member whose roster names no tracks, stating some", declared, "acme/canon", "build,source", command.ExitOK, ""},
		{"stated in any order and separator", declared, "acme/canon", "dependency build\tsource", command.ExitOK, ""},
		{"no declaration: the default predicate admits it", undeclared, "acme/canon", "build", command.ExitOK, ""},
		{
			"not a member", declared, "acme/stranger", "build", command.ExitRefused,
			"derive population: acme/stranger is not in the declared population — the organisation has not said it bears" +
				" evidence, and a repository nobody declared is asked nothing\n",
		},
		{"no tracks stated", declared, "acme/signer", "", command.ExitRefused, "no tracks stated"},
		{
			"a mismatch with the roster", declared, "acme/signer", "build source", command.ExitRefused,
			"acme/signer states the tracks [build source], but the roster declares [source]",
		},
		{
			"an exclusion stating any track", declared, "acme/lab", "build", command.ExitRefused,
			"but the roster declares []",
		},
		{
			"an unknown track", declared, "acme/canon", "release", command.ExitRefused,
			`the stated track "release" is no track`,
		},
		{
			"a track named twice", declared, "acme/canon", "build,build", command.ExitRefused,
			`the stated track "build" is named twice`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := derivePop(t, e, "--policy", tt.policy, "--repo", tt.repo, "--tracks", tt.tracks)
			if run.code != tt.code || !strings.Contains(run.stderr, tt.want) {
				t.Fatalf("code = %d, stderr %q — want %d and %q", run.code, run.stderr, tt.code, tt.want)
			}

			if tt.code == command.ExitOK {
				doc := decodePop(t, run.stdout)
				if len(doc.Members) != 1 || "acme/"+doc.Members[0].Repo != tt.repo {
					t.Fatalf("document = %+v, want the one member", doc)
				}
			}
		})
	}
}

// TestDerivePopulationUsage: the flag surface's refusals.
func TestDerivePopulationUsage(t *testing.T) {
	e := popEnv(t, popOrg())

	policy := popPolicy(t, popRoster)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no policy", []string{"--org", "acme"}, "--policy is required"},
		{"no scope", []string{"--policy", policy}, "--org or --repo is required"},
		{"both scopes", []string{"--policy", policy, "--org", "acme", "--repo", "acme/canon"}, "exclusive"},
		{"a repo that is not owner/name", []string{"--policy", policy, "--repo", "canon"}, "owner/name"},
		{
			"tracks for an organisation",
			[]string{"--policy", policy, "--org", "acme", "--tracks", "build"},
			"--tracks is stated for one repository",
		},
		{"an unreadable policy", []string{"--policy", "/nonexistent", "--org", "acme"}, "nonexistent"},
		{"an unknown flag", []string{"--nope"}, "flag provided but not defined"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := derivePop(t, e, tt.args...)
			if run.code != command.ExitUsage || !strings.Contains(run.stderr, tt.want) {
				t.Fatalf("code = %d, stderr %q — want %q", run.code, run.stderr, tt.want)
			}
		})
	}
}

// TestDerivePopulationWritesWhereAsked: --out writes the document; a
// path that cannot be written is the stream failure's code.
func TestDerivePopulationWritesWhereAsked(t *testing.T) {
	e := popEnv(t, popOrg())

	policy := popPolicy(t, popRoster)
	out := filepath.Join(t.TempDir(), "population.json")

	if run := derivePop(
		t, e, "--policy", policy, "--org", "acme", "--out", out,
	); run.code != command.ExitOK || run.stdout != "" {
		t.Fatalf("run = %+v", run)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	decodePop(t, string(b))

	run := derivePop(t, e, "--policy", policy, "--org", "acme", "--out", filepath.Join(t.TempDir(), "no", "such", "x"))
	if run.code != command.ExitIO {
		t.Fatalf("code = %d, want %d", run.code, command.ExitIO)
	}
}

// popTagsSection declares the tag obligation: release tags are the
// ones tags.tagPattern selects.
const popTagsSection = `"tags": {"tagPattern": "^v[0-9]", "taggerName": "mint[bot]",
    "identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"}},`

// popTagWorld serves the three members as real repositories: canon
// tagged v1.0.0, lab tagged only "nightly" (no release tag), signer
// untagged. The listing names each one's visibility.
func popTagWorld(t *testing.T) map[string]*gittest.Repo {
	t.Helper()

	canon, lab, signer := gittest.New(t), gittest.New(t), gittest.New(t)

	canon.Lightweight("v1.0.0", canon.Commit("feat: one"))
	lab.Lightweight("nightly", lab.Commit("chore: build"))
	signer.Commit("feat: sign")

	return map[string]*gittest.Repo{"acme/canon": canon, "acme/lab": lab, "acme/signer": signer}
}

func popVisibleOrg() *popForge {
	return &popForge{repos: []gh.Repo{
		{Name: "canon", Visibility: "public"},
		{Name: "lab", Visibility: "private"},
		{Name: "signer", Visibility: "public"},
	}}
}

// TestDerivePopulationReleaseTagsAndVisibility (stele#388): each
// member's visibility is the listing's word, and releaseTags says
// whether it carries a tag tags.tagPattern selects.
func TestDerivePopulationReleaseTagsAndVisibility(t *testing.T) {
	e := popEnv(t, popVisibleOrg())
	e.NewGitSession = clitest.GitRemotes(t, popTagWorld(t))

	run := derivePop(t, e, "--policy", popPolicy(t, popTagsSection+popRoster), "--org", "acme")
	if run.code != command.ExitOK {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	var got []string

	for _, m := range decodePop(t, run.stdout).Members {
		tagged := "absent"
		if m.ReleaseTags != nil {
			tagged = strconv.FormatBool(*m.ReleaseTags)
		}

		got = append(got, m.Repo+":"+m.Visibility+":"+tagged)
	}

	if !slices.Equal(got, []string{"canon:public:true", "lab:private:false", "signer:public:false"}) {
		t.Fatalf("members = %v", got)
	}
}

// TestDerivePopulationLeavesNoFetchBehind: what the walk fetched is gone
// when it ends.
func TestDerivePopulationLeavesNoFetchBehind(t *testing.T) {
	e := popEnv(t, popVisibleOrg())
	e.NewGitSession = clitest.GitRemotes(t, popTagWorld(t))
	policy := popPolicy(t, popTagsSection+popRoster)

	clitest.LeavesNothing(t, func() {
		if run := derivePop(t, e, "--policy", policy, "--org", "acme"); run.code != command.ExitOK {
			t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
		}
	})
}

// TestDerivePopulationNoTagsSectionAsksNoTags: with no tags section the
// field is absent — never false — and no repository is fetched.
func TestDerivePopulationNoTagsSectionAsksNoTags(t *testing.T) {
	e := popEnv(t, popVisibleOrg())
	e.NewGitSession = clitest.GitRemotes(t, nil) // every fetch would fail

	run := derivePop(t, e, "--policy", popPolicy(t, popRoster), "--org", "acme")
	if run.code != command.ExitOK {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	for _, m := range decodePop(t, run.stdout).Members {
		if m.ReleaseTags != nil {
			t.Fatalf("member %+v — no tags section, so no release-tag answer", m)
		}
	}
}

// TestDerivePopulationUnreadableTags: a member whose tags cannot be
// read makes the run exit 4 with the member named — whether it has
// released is unknown, not no.
func TestDerivePopulationUnreadableTags(t *testing.T) {
	e := popEnv(t, popVisibleOrg())

	world := popTagWorld(t)
	delete(world, "acme/lab")
	e.NewGitSession = clitest.GitRemotes(t, world)

	run := derivePop(t, e, "--policy", popPolicy(t, popTagsSection+popRoster), "--org", "acme")
	if run.code != command.ExitBlind ||
		!strings.Contains(run.stderr, "the tags of acme/lab could not be read — whether it has released is unknown, not no") {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	if run.stdout != "" {
		t.Fatalf("a run that could not look printed %q", run.stdout)
	}
}

// TestDerivePopulationUnusableGit: a machine whose git cannot fetch is
// CANNOT_JUDGE for the release-tag answer.
func TestDerivePopulationUnusableGit(t *testing.T) {
	e := popEnv(t, popVisibleOrg())

	e.NewGitSession = func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return &gitfetch.Session{Fetcher: &gitfetch.Fetcher{Git: "/nonexistent/git"}, Want: want, Log: log}
	}

	run := derivePop(t, e, "--policy", popPolicy(t, popTagsSection+popRoster), "--org", "acme")
	if run.code != command.ExitBlind || !strings.Contains(run.stderr, "release tags cannot be read") {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}
}

// TestDerivePopulationOneRepositoryFetchesNothing: the --repo question
// is answered without reading any tag.
func TestDerivePopulationOneRepositoryFetchesNothing(t *testing.T) {
	e := popEnv(t, popVisibleOrg())
	e.NewGitSession = clitest.GitRemotes(t, nil)

	policy := popPolicy(t, popTagsSection+popRoster)

	run := derivePop(t, e, "--policy", policy, "--repo", "acme/signer", "--tracks", "source")
	if run.code != command.ExitOK {
		t.Fatalf("code = %d, stderr %q", run.code, run.stderr)
	}

	if m := decodePop(t, run.stdout).Members[0]; m.ReleaseTags != nil || m.Visibility != "" {
		t.Fatalf("member = %+v — the single-repository answer reads no listing and no tag", m)
	}
}

// TestDerivePopulationStreamGuards sweeps the writes of the two runs
// that say something on stderr: a refusal after the document, and a
// member whose tags cannot be read.
func TestDerivePopulationStreamGuards(t *testing.T) {
	t.Run("a disagreement", func(t *testing.T) {
		e := popEnv(t, &popForge{repos: []gh.Repo{{Name: "canon"}}})
		e.sweep(t, []string{"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme"})
	})

	t.Run("unreadable tags", func(t *testing.T) {
		e := popEnv(t, popVisibleOrg())
		e.NewGitSession = clitest.GitRemotes(t, nil)
		e.sweep(t, []string{
			"derive", "population", "--policy", popPolicy(t, popTagsSection+popRoster), "--org", "acme",
		})
	})
}

// TestDerivePopulationOutsideTheCoverage: a member the listing was never
// going to show is not an empty answer, alone or beside one it shows.
func TestDerivePopulationOutsideTheCoverage(t *testing.T) {
	t.Parallel()

	policy := popPolicy(t, `"population": {"coverage": {"visibility": ["public"]}, "repositories": [
    {"repo": "canon", "visibility": "public"}, {"repo": "vault", "visibility": "private"}]},`)
	hidden := popPolicy(t, `"population": {"coverage": {"visibility": ["public"]}, "repositories": [
    {"repo": "vault", "visibility": "private"}]},`)

	for _, tt := range []struct {
		name, policy string
		listed       []gh.Repo
		members      int
	}{
		{"one of two", policy, []gh.Repo{{Name: "canon", Visibility: "public"}}, 1},
		{"the only one", hidden, nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			run := derivePop(t, popEnv(t, &popForge{repos: tt.listed}), "--policy", tt.policy, "--org", "acme")
			if run.code != command.ExitOK {
				t.Fatalf("%+v, want exit %d", run, command.ExitOK)
			}

			doc := decodePop(t, run.stdout)
			if len(doc.Members) != tt.members || !slices.Equal(doc.Reconciliation.Unexercised, []string{"vault"}) {
				t.Errorf("document = %+v, want %d member(s) and vault unexercised", doc, tt.members)
			}
		})
	}
}

// TestStatedTracks: each separator parts two names, and nothing else
// does.
func TestStatedTracks(t *testing.T) {
	t.Parallel()

	for _, sep := range []string{",", " ", "\t", "\n", ", \t\n"} {
		if got, err := statedTracks("source" + sep + "build"); err != nil || !slices.Equal(got, []string{"build", "source"}) {
			t.Errorf("statedTracks parted by %q = %q, %v", sep, got, err)
		}
	}

	const want = `the stated track "source+build" is no track this release judges`
	if got, err := statedTracks("source+build"); got != nil || err == nil || err.Error() != want {
		t.Errorf("statedTracks = %q, %v, want %q", got, err, want)
	}
}
