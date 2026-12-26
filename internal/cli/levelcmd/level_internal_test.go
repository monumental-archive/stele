package levelcmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/pkgtime"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/workflow"
)

// levelForge is a scripted release: the assets it lists, and the bytes
// of each.
type levelForge struct {
	gh.Forge

	repos  []string
	tags   []string
	assets []string
	files  map[string][]byte
	// stated is the digest the listing states for an asset in place of
	// its bytes' own, and "" one it states none for.
	stated   map[string]string
	released time.Time
	err      error
	// listErr is the listing refusing ALONE — the credential a
	// repository's own run holds, which can read that repository and
	// cannot enumerate the organisation it sits in.
	listErr error
}

func (f *levelForge) ListRepos(context.Context, string) ([]gh.Repo, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}

	out := make([]gh.Repo, 0, len(f.repos))
	for _, name := range f.repos {
		out = append(out, gh.Repo{Name: name})
	}

	return out, f.err
}

func (f *levelForge) ReleaseTags(_ context.Context, _, _ string) ([]string, error) {
	return f.tags, f.err
}

func (f *levelForge) ReleaseAssets(_ context.Context, _, _, _ string) ([]gh.ReleaseAsset, error) {
	listing := ghtest.Listing(f.assets, f.files)

	for i := range listing {
		if digest, scripted := f.stated[listing[i].Name]; scripted {
			listing[i].SHA256 = digest
		}
	}

	return listing, f.err
}

func (f *levelForge) ReleaseDate(_ context.Context, _, _, _ string) (time.Time, error) {
	if f.released.IsZero() {
		return time.Time{}, errors.New("this fixture serves no release date")
	}

	return f.released, nil
}

func (f *levelForge) Asset(_ context.Context, _, _, _, name string) ([]byte, error) {
	if got, ok := f.files[name]; ok {
		return got, nil
	}

	return nil, errors.New("no such asset")
}

func (f *levelForge) AssetHead(ctx context.Context, owner, repo, tag, name string, n int64) ([]byte, error) {
	raw, err := f.Asset(ctx, owner, repo, tag, name)

	return ghtest.Head(raw, n), err
}

func (f *levelForge) AssetSHA256(
	ctx context.Context, owner, repo, tag string, asset gh.ReleaseAsset,
) (string, error) {
	raw, err := f.Asset(ctx, owner, repo, tag, asset.Name)

	return chain.SHA256Hex(raw), err
}

func (f *levelForge) Attestations(_ context.Context, _, _, _ string) ([]jsonx.Raw, error) {
	return nil, nil
}

// scriptedPkgTime answers publication times without a network.
type scriptedPkgTime struct {
	when map[string]time.Time
	// torn are the packages whose registry fails.
	torn map[string]bool
}

func (s scriptedPkgTime) Published(_ context.Context, purl string) (time.Time, bool, error) {
	if s.torn[purl] {
		return time.Time{}, false, errors.New("registry torn")
	}

	got, ok := s.when[purl]

	return got, ok, nil
}

// oneFinding is a scan that found one advisory against the inventory's
// package.
const oneFinding = `{"results":[{"packages":[{` +
	`"package":{"name":"example.com/dep","version":"v1.0.0"},` +
	`"vulnerabilities":[{"id":"GHSA-xxxx"}]}]}]}`

// scriptedVerifier stands in for the cryptographic boundary: it proves
// nothing, so a subject reads as carrying no provenance. That is the
// right shape for these tests, which are about which assets become
// subjects at all.
type scriptedVerifier struct{ verify.BundleVerifier }

func (scriptedVerifier) MeasureBlob([]byte, string) (*trust.Verified, error) {
	return nil, errScriptedVerifier
}

func (scriptedVerifier) MeasureAttestation([]byte, string) (*trust.Verified, error) {
	return nil, errScriptedVerifier
}

var errScriptedVerifier = errors.New("this fixture proves nothing")

// levelWorld is an environment pointed at a scripted world, including the
// trust material, so no test reaches the network.
func levelWorld(t *testing.T, f gh.Forge, times map[string]time.Time) *levelEnv {
	t.Helper()

	e := newLevelEnv(clitest.NewEnv(t))

	e.NewForge = func() gh.Forge { return f }
	e.Clock = func() time.Time { return time.Unix(0, 0).UTC() }
	e.newPkgTime = func() pkgtime.Resolver { return scriptedPkgTime{when: times} }
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: oneFinding})
	e.ResolveTrustedRoot = func(context.Context, trust.RootPlan) ([]byte, error) { return []byte("{}"), nil }
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return scriptedVerifier{}, nil }

	return e
}

// withoutTrust leaves the run with no trust root to be had.
func (e *levelEnv) withoutTrust() {
	e.ResolveTrustedRoot = func(context.Context, trust.RootPlan) ([]byte, error) { return nil, errors.New("no root") }
}

// TestLevelUsage covers the dispatch guards, on both forms of the verb:
// one that cannot tell which track or which subject it was asked about
// must say so rather than measure something.
func TestLevelUsage(t *testing.T) {
	t.Parallel()

	const (
		slug = "--repo must be owner/repo"
		two  = "--repo and --org name two different populations — choose one"

		published = "--at-least asks a question of a run, and a published cell is a measurement:" +
			" it carries none, so neither --out-dir nor --published goes with it"
	)

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "no track",
			want: "stele level: a track is required: build, source or dependency\n" +
				"stele level: or --repo <owner>/<name> to judge every track, with --out-dir <dir> to publish each" +
				" as its own document",
		},
		{
			name: "unknown track", args: []string{"provenance"},
			want: `stele level: unknown track "provenance" (build, source, dependency)`,
		},
		{
			name: "no subject", args: []string{"source"},
			want: "stele level source: --repo or --org is required",
		},
		{name: "a repo with no owner", args: []string{"source", "--repo", "widget"}, want: "stele level source: " + slug},
		{name: "an empty owner", args: []string{"source", "--repo", "/widget"}, want: "stele level source: " + slug},
		{name: "an empty name", args: []string{"source", "--repo", "acme/"}, want: "stele level source: " + slug},
		{name: "neither half", args: []string{"source", "--repo", "/"}, want: "stele level source: " + slug},
		{
			name: "two populations", args: []string{"source", "--repo", "acme/widget", "--org", "acme"},
			want: "stele level source: " + two,
		},
		{
			name: "a declared population over one repository",
			args: []string{"build", "--repo", "acme/widget", "--policy", "any.json"},
			want: "stele level build: --policy declares a population and --repo already is one" +
				" — the declaration cannot apply",
		},
		{
			name: "an unknown flag", args: []string{"source", "--repo", "acme/widget", "--out-dir", "board"},
			want: "stele level source: flag provided but not defined: -out-dir",
		},
		{
			name: "a board of nobody's", args: []string{"--out-dir", "board"},
			want: "stele level: --out-dir publishes a board, so --org or --repo is required",
		},
		{
			name: "a board of two populations", args: []string{"--org", "acme", "--repo", "acme/widget", "--out-dir", "board"},
			want: "stele level: " + two,
		},
		{
			name: "a board with nowhere to go", args: []string{"--org", "acme"},
			want: "stele level: a track is required: build, source or dependency\n" +
				"stele level: or --out-dir <dir> to publish every track as its own document",
		},
		{
			name: "a board of a repo with no owner", args: []string{"--repo", "widget", "--out-dir", "board"},
			want: "stele level: " + slug,
		},
		{
			name: "a board compared with itself",
			args: []string{"--org", "acme", "--out-dir", "board", "--published", "./board/"},
			want: "stele level: --published and --out-dir are one directory — a board compared with itself never drifts",
		},
		{
			name: "every track of nobody's", args: []string{"--json"},
			want: "stele level: --repo is required, or --org with --out-dir",
		},
		{
			name: "a published board and nowhere to measure over it",
			args: []string{"--repo", "acme/widget", "--published", "board"},
			want: "stele level: --published is a board to measure against, so --out-dir is required",
		},
		{
			name: "a declared population over one repository's every track",
			args: []string{"--repo", "acme/widget", "--policy", "any.json"},
			want: "stele level: --policy declares a population and --repo already is one" +
				" — the declaration cannot apply",
		},
		{
			name: "a board printed", args: []string{"--repo", "acme/widget", "--out-dir", "board", "--json"},
			want: "stele level: --json prints the reports and --out-dir writes them — choose one",
		},
		{
			name: "a minimum above the track's top", args: []string{"build", "--repo", "acme/widget", "--at-least", "5"},
			want: `stele level build: invalid value "5" for flag -at-least: the build track has levels 1 to 3`,
		},
		{
			name: "a minimum above one track's top",
			args: []string{"--repo", "acme/widget", "--at-least", "4"},
			want: `stele level: invalid value "4" for flag -at-least: the build track has levels 1 to 3`,
		},
		{
			name: "a minimum of zero", args: []string{"--repo", "acme/widget", "--at-least", "source=0"},
			want: `stele level: invalid value "source=0" for flag -at-least: the source track has levels 1 to 4`,
		},
		{
			name: "a minimum that is no number", args: []string{"--repo", "acme/widget", "--at-least", "source="},
			want: `stele level: invalid value "source=" for flag -at-least: the source track has levels 1 to 4`,
		},
		{
			name: "a minimum no number holds",
			args: []string{"build", "--repo", "acme/widget", "--at-least", "99999999999999999999"},
			want: `stele level build: invalid value "99999999999999999999" for flag -at-least:` +
				" the build track has levels 1 to 3",
		},
		{
			name: "a minimum of a track not judged",
			args: []string{"build", "--repo", "acme/widget", "--at-least", "source=3"},
			want: `stele level build: invalid value "source=3" for flag -at-least: this run does not judge "source", only build`,
		},
		{
			name: "a minimum of no track", args: []string{"--repo", "acme/widget", "--at-least", "platform=1"},
			want: `stele level: invalid value "platform=1" for flag -at-least: this run does not judge "platform",` +
				" only build, source, dependency",
		},
		{
			name: "a minimum of a board",
			args: []string{"--repo", "acme/widget", "--at-least", "1", "--out-dir", "board"}, want: "stele level: " + published,
		},
		{
			name: "a minimum of a board and of a published one",
			args: []string{"--repo", "acme/widget", "--at-least", "1", "--out-dir", "board", "--published", "other"},
			want: "stele level: " + published,
		},
		{
			name: "a minimum of a published board",
			args: []string{"--repo", "acme/widget", "--at-least", "1", "--published", "board"},
			want: "stele level: " + published,
		},
		{
			name: "an unknown flag of the board's", args: []string{"--org", "acme", "--out-dir", "board", "--tag", "v1.0.0"},
			want: "stele level: flag provided but not defined: -tag",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := newLevelEnv(clitest.NewEnv(t))

			got := clitest.RanIn(t.Context(), e.Env, e.over, append([]string{"level"}, tt.args...))
			if got.Code != command.ExitUsage || got.Stdout != "" || got.Stderr != tt.want+"\n" {
				t.Errorf("exit = %d, stdout %q, stderr %q, want %d and %q",
					got.Code, got.Stdout, got.Stderr, command.ExitUsage, tt.want+"\n")
			}
		})
	}
}

// TestLevelDependencyFromAScriptedRelease drives the whole verb: it
// tells the release's artifacts from its documents BY CONTENT, matches
// inventories to artifacts, resolves publication times, and seals a report — with no
// policy, no clone and no trusted root anywhere in the invocation.
func TestLevelDependencyFromAScriptedRelease(t *testing.T) {
	const (
		artifact = "widget_linux_amd64"
		purl     = "pkg:golang/example.com/dep@v1.0.0?repository_url=https://github.com/acme/mirror"
	)

	released := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	e := levelWorld(t, &levelForge{
		tags: []string{"v0.9.0", "v1.0.0"},
		assets: []string{
			artifact, "checksums.txt", artifact + ".spdx.json", "decisions.openvex.json",
		},
		released: released,
		files: map[string][]byte{
			artifact:        []byte("\x7fELF"),
			"checksums.txt": []byte(chain.SHA256Hex([]byte("\x7fELF")) + "  " + artifact + "\n"),
			artifact + ".spdx.json": []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[` +
				`{"referenceLocator":"` + purl + `"}],` +
				`"downloadLocation":"https://mirror.example/acme/widget/dep"}]}`),
			"decisions.openvex.json": []byte(`{"@context":"https://openvex.dev/ns/v0.2.0",` +
				`"timestamp":"2026-01-01T00:00:00Z",` +
				`"statements":[{"vulnerability":{"name":"GHSA-xxxx"},` +
				`"products":[{"@id":"` + purl + `"}],` +
				`"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`),
		},
	}, map[string]time.Time{
		// Published a month before the release: a real quarantine floor.
		purl: released.AddDate(0, -1, 0),
	})

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{"level", "dependency", "--repo", "acme/widget", "--json"}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d — level three is established, and blindness above a floor is not a refusal\n"+
			"stdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := stdout.String()

	// Levels one to three established from the release's own published
	// artifacts: an inventory, a scan of it, a decision for the finding,
	// a producer-controlled source. Level four is UNDETERMINED on
	// purpose: a positive quarantine floor is indistinguishable from a
	// slow release cadence, so the scalar is three and the boundary
	// above it is honestly blind rather than confidently either way.
	for _, want := range []string{
		`"level","value":"SLSA_DEPENDENCY_LEVEL_3"`,
		`"specStatus","value":"draft"`,
		"UNDETERMINED: no dependency shipped sooner than",
		"HELD: all 1 advisory finding(s) carry a published triage decision",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the report does not carry %s:\n%s", want, doc)
		}
	}

	// The newest release by semver, never whichever the listing
	// happened to return first.
	if !strings.Contains(stderr.String(), "v1.0.0") {
		t.Errorf("stderr does not name the release measured:\n%s", stderr.String())
	}
}

// TestLevelWithNoReleaseCannotJudge: a repository that has published
// nothing supports no claim, and the verb says so rather than
// answering zero.
func TestLevelWithNoReleaseCannotJudge(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)

	var stdout, stderr bytes.Buffer

	if got := e.run(
		t.Context(), []string{"level", "build", "--repo", "acme/widget"}, &stdout, &stderr,
	); got != command.ExitBlind {
		t.Errorf("Run = %d, want %d (could-not-judge)\nstderr: %s", got, command.ExitBlind, stderr.String())
	}
}

// TestLevelOrgFoldsThePopulation: --org measures the forge's own
// listing, which is evidence, and folds to the weakest member.
func TestLevelOrgFoldsThePopulation(t *testing.T) {
	e := levelWorld(t, &levelForge{repos: []string{"widget", "gadget"}}, nil)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{"level", "build", "--org", "acme", "--json"}, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want could-not-judge\nstderr: %s", code, stderr.String())
	}

	if !strings.Contains(stdout.String(), "2 repositories") {
		t.Errorf("the report does not name the population:\n%s", stdout.String())
	}
}

// TestLevelOrgDeclaredPopulation: --policy decides WHO IS ASKED, per
// repository and per track. A repository declared outside a track is
// absent from that board — not measured, not counted, not a grey cell
// — while the track it does bear evidence on still names it.
func TestLevelOrgDeclaredPopulation(t *testing.T) {
	e := levelWorld(t, &levelForge{repos: []string{"widget", "signer"}}, nil)

	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	policy := `{
	  "issuer": "https://token.example.com",
	  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
	  "population": {"repositories": [
	    {"repo": "widget"},
	    {"repo": "signer", "tracks": ["source"], "reason": "publishes no releases"}
	  ]},
	  "evidence": {
	    "sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {"go-binary": {"bundles": ["attestations-go-binaries.intoto.jsonl"]}}
	  }
	}`

	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}

	for _, tc := range []struct {
		track string
		want  string
	}{
		{"build", "1 repositories"},
		{"source", "2 repositories"},
	} {
		t.Run(tc.track, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			e.run(t.Context(), []string{"level", tc.track, "--org", "acme", "--policy", path, "--json"}, &stdout, &stderr)

			if !strings.Contains(stdout.String(), tc.want) {
				t.Errorf("the %s board does not carry %q:\n%s", tc.track, tc.want, stdout.String())
			}
		})
	}
}

// TestLevelPolicyRefusals: the declaration's guard branches at the
// command surface — a population over the one repository a caller
// named could only veto the question, and a policy that will not load
// is a refusal, never a walk over whatever arrived.
func TestLevelPolicyRefusals(t *testing.T) {
	e := levelWorld(t, &levelForge{repos: []string{"widget"}}, nil)

	// A policy with a key this build does not have: the decode leg of the
	// same guard, which fails with the file already open.
	unread := filepath.Join(t.TempDir(), "unread-policy.json")
	if err := os.WriteFile(unread, []byte(`{"surprise": true}`), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
		want int
		doc  string
	}{
		{
			name: "a declared population cannot apply to one repository",
			args: []string{"level", "build", "--repo", "acme/widget", "--policy", "any.json"},
			want: command.ExitUsage,
		},
		{
			name: "a policy that is not there is not a population",
			args: []string{"level", "build", "--org", "acme", "--policy", "absent.json"},
			want: command.ExitBlind,
			// The cause rides IN the document: a board consumer must be
			// able to tell "nobody could look" from "nobody is here".
			// Attributed to the verb that ran — the loader is shared with
			// `derive vex-subjects`, and it once lent that verb's name to
			// this report (stele#260).
			doc: "level: reading the policy (--policy): open absent.json",
		},
		{
			name: "a policy this build cannot read is not a population",
			args: []string{"level", "build", "--org", "acme", "--policy", unread},
			want: command.ExitBlind,
			// The decode leg of the same guard: the loader owns the path,
			// the caller owns the verb.
			doc: "level: " + unread + ": policy:",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if got := e.run(t.Context(), append(tc.args, "--json"), &stdout, &stderr); got != tc.want {
				t.Errorf("Run = %d, want %d\nstderr: %s", got, tc.want, stderr.String())
			}

			if tc.doc != "" && !strings.Contains(stdout.String(), tc.doc) {
				t.Errorf("the report does not carry the cause %q:\n%s", tc.doc, stdout.String())
			}
		})
	}
}

// TestLevelShieldWritesBesideTheReport: the endpoint document comes
// from the same seal, so no copy of the level can drift from another.
func TestLevelShieldWritesBesideTheReport(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)

	path := filepath.Join(t.TempDir(), "shield.json")

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "source", "--repo", "acme/widget", "--shield", path}, &stdout, &stderr)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the shield was not written: %v", err)
	}

	for _, want := range []string{`"schemaVersion":1`, `"label":"SLSA Source"`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("the shield does not carry %s: %s", want, got)
		}
	}
}

// TestLevelShieldRefusesAnUnwritablePath: a verb that cannot write
// what it was asked for must not report success.
func TestLevelShieldRefusesAnUnwritablePath(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)
	path := filepath.Join(t.TempDir(), "no-such-dir", "shield.json")

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"level", "source", "--repo", "acme/widget",
		"--shield", path,
	}, &stdout, &stderr)

	want := "--shield: open " + path + ": no such file or directory\n"
	if code != command.ExitIO || stderr.String() != want {
		t.Errorf("Run = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, want)
	}
}

// TestLevelDependencyDegradedReads: each fetch the dependency track
// makes can fail on its own, and each failure must leave its
// requirement unevaluated rather than failing the run or, worse,
// passing it.
func TestLevelDependencyDegradedReads(t *testing.T) {
	for _, tt := range []struct {
		name  string
		forge *levelForge
		want  string
		code  int
	}{
		{
			name:  "the release listing is unreadable",
			forge: &levelForge{err: errors.New("the forge is down")},
			want:  "releases unreadable",
			code:  command.ExitBlind,
		},
		{
			name: "no asset is an artifact",
			forge: &levelForge{
				tags: []string{"v1.0.0"}, assets: []string{"checksums.txt"},
				files: map[string][]byte{"checksums.txt": []byte(strings.Repeat("a", 64) + "  widget\n")},
			},
			want: "release v1.0.0 publishes no artifact",
			code: command.ExitBlind,
		},
		{
			name: "the release carries no publication date",
			forge: &levelForge{
				tags: []string{"v1.0.0"}, assets: []string{"widget"},
				files: map[string][]byte{"widget": []byte("\x7fELF")},
			},
			// An artifact with no inventory beside it is a confident
			// level zero, not a blindness: the tool looked, and a
			// measured zero is an answer.
			want: "publication date unreadable",
			code: command.ExitOK,
		},
	} {
		e := levelWorld(t, tt.forge, nil)

		var stdout, stderr bytes.Buffer

		if code := e.run(
			t.Context(), []string{"level", "dependency", "--repo", "acme/widget"}, &stdout, &stderr,
		); code != tt.code {
			t.Errorf("%s: Run = %d, want %d", tt.name, code, tt.code)
		}

		if !strings.Contains(stdout.String()+stderr.String(), tt.want) {
			t.Errorf("%s: output does not name the failed read %q:\n%s%s",
				tt.name, tt.want, stdout.String(), stderr.String())
		}
	}
}

// TestLevelSourceWithoutAChain: a repository whose branch carries no
// notes is Source Level 0, and the verb says which requirement settled
// it rather than reporting a bare number.
func TestLevelSourceWithoutAChain(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "source", "--repo", "acme/widget", "--json"}, &stdout, &stderr)

	if !strings.Contains(stdout.String(), "SLSA_SOURCE_SCS_REPO_ID") {
		t.Errorf("the report does not name the requirements it judged:\n%s", stdout.String())
	}
}

// TestEvidenceDocumentsAreNotBuildSubjects: a release ships evidence
// beside its artifacts, and a bundle cannot carry provenance about
// itself. Judged from the bytes — measured against a real release,
// its attestation bundle read as an
// artifact shipped unattested and refuted the whole build track.
func TestEvidenceDocumentsAreNotBuildSubjects(t *testing.T) {
	const digest = "1111111111111111111111111111111111111111111111111111111111111111"

	for _, tt := range []struct {
		name    string
		content string
		subject bool
	}{
		{name: "an attestation bundle", content: `{"verificationMaterial":{},"dsseEnvelope":{"payload":"e30="}}`},
		{name: "an inventory", content: `{"spdxVersion":"SPDX-2.3","packages":[]}`},
		{name: "a cyclonedx inventory", content: `{"bomFormat":"CycloneDX"}`},
		{name: "a triage decision", content: `{"@context":"https://openvex.dev/ns/v0.2.0"}`},
		{name: "a digest manifest", content: digest + "  widget\n"},
		{name: "an actual artifact", content: "\x7fELF binary bytes", subject: true},
	} {
		e := levelWorld(t, &levelForge{
			tags: []string{"v1.0.0"}, assets: []string{"thing"},
			files: map[string][]byte{"thing": []byte(tt.content)},
		}, nil)

		var stdout, stderr bytes.Buffer

		e.run(t.Context(), []string{"level", "build", "--repo", "acme/widget", "--json"}, &stdout, &stderr)

		// A subject with no provenance refutes; an evidence document
		// leaves the population empty, which cannot be judged.
		refuted := strings.Contains(stdout.String(), "carry no provenance identifying them")
		if refuted != tt.subject {
			t.Errorf("%s: judged as a build subject = %v, want %v\n%s",
				tt.name, refuted, tt.subject, stdout.String())
		}
	}
}

// TestTheReleasesOwnModuleIsNotADependency: an inventory names the
// artifact's own module beside what it depends on, and its publication
// time IS the release's — counting it would put every quarantine floor
// at zero and refute a producer that quarantines properly.
func TestTheReleasesOwnModuleIsNotADependency(t *testing.T) {
	const (
		own = "pkg:golang/github.com/acme/widget@v1.0.0"
		dep = "pkg:golang/example.com/dep@v1.0.0"
	)

	released := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	e := levelWorld(t, &levelForge{
		tags:     []string{"v1.0.0"},
		assets:   []string{"widget", "widget.spdx.json"},
		released: released,
		files: map[string][]byte{
			"widget": []byte("\x7fELF"),
			"widget.spdx.json": []byte(`{"spdxVersion":"SPDX-2.3","packages":[` +
				`{"externalRefs":[{"referenceLocator":"` + own + `"}]},` +
				`{"externalRefs":[{"referenceLocator":"` + dep + `"}]}]}`),
		},
	}, map[string]time.Time{
		own: released,                   // published with the release
		dep: released.AddDate(0, -1, 0), // a real dependency, quarantined
	})

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "dependency", "--repo", "acme/widget", "--json"}, &stdout, &stderr)

	// The own module's zero interval must not appear: were it counted,
	// the rung would read CONTRADICTED ("taken at or before its
	// publication time") instead of the honest positive-floor report.
	if !strings.Contains(stdout.String(), "UNDETERMINED: no dependency shipped sooner than") {
		t.Errorf("the release's own module was counted as a dependency:\n%s", stdout.String())
	}
}

// TestUnionInventoryCoversEveryArtifact: the draft asks a producer to
// inventory the dependencies of every version they RELEASE, so one
// complete document covers each of that release's artifacts.
func TestUnionInventoryCoversEveryArtifact(t *testing.T) {
	e := levelWorld(t, &levelForge{
		tags:     []string{"v1.0.0"},
		assets:   []string{"widget_linux", "widget_darwin", "widget.spdx.json"},
		released: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		files: map[string][]byte{
			"widget_linux":  []byte("\x7fELF"),
			"widget_darwin": []byte("\xcf\xfa\xed\xfe"),
			"widget.spdx.json": []byte(`{"spdxVersion":"SPDX-2.3","packages":[` +
				`{"externalRefs":[{"referenceLocator":"pkg:golang/example.com/dep@v1.0.0"}]}]}`),
		},
	}, nil)

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "dependency", "--repo", "acme/widget", "--json"}, &stdout, &stderr)

	if !strings.Contains(stdout.String(), "a published inventory covers all 2 published artifact(s)") {
		t.Errorf("one union inventory did not cover the release's artifacts:\n%s", stdout.String())
	}
}

// TestSplitWorkflowURI: the certificate names the workflow that held
// the signing capability, and the boundary check has to find it.
func TestSplitWorkflowURI(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		uri  string
		want workflow.Ref
		ok   bool
	}{
		{
			uri: "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			want: workflow.Ref{
				Owner: "acme", Repo: "signer", Path: ".github/workflows/sign.yml", Version: "refs/heads/main",
			},
			ok: true,
		},
		{
			// No scheme, and a ref that is a tag rather than a branch.
			uri: "github.com/acme/signer/.github/workflows/sign.yml@refs/tags/v1.0.0",
			want: workflow.Ref{
				Owner: "acme", Repo: "signer", Path: ".github/workflows/sign.yml", Version: "refs/tags/v1.0.0",
			},
			ok: true,
		},
		{uri: "https://github.com/acme@refs/heads/main"},
		{uri: "https://github.com/acme/signer@refs/heads/main"},
		{uri: "https://github.com//signer/.github/workflows/sign.yml@refs/heads/main"},
		{uri: "https://github.com/acme//.github/workflows/sign.yml@refs/heads/main"},
		{uri: "https://github.com/acme/signer/@refs/heads/main"},
		{uri: "https://github.com///sign.yml@refs/heads/main"},
		{uri: "https://github.com//signer@refs/heads/main"},
		{uri: "not a uri"},
		{uri: ""},
	} {
		got, ok := splitWorkflowURI(tt.uri)
		if ok != tt.ok || got != tt.want {
			t.Errorf("splitWorkflowURI(%q) = %+v, %v — want %+v, %v", tt.uri, got, ok, tt.want, tt.ok)
		}
	}
}

// TestRunsTenantCode is Build L3's capability boundary, and the
// distinction it draws is the one a first regex here got backwards.
func TestRunsTenantCode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		workflow string
		tenant   bool
	}{
		{
			// The recommended hardening: the caller's value reaches the
			// script as an environment variable, never as shell text. A
			// check that flagged this would refuse the workflows that
			// got it right.
			name: "a caller value passed through env is not tenant code",
			workflow: "jobs:\n  sign:\n    steps:\n      - env:\n" +
				"          UNTRUSTED: ${{ inputs.subjects }}\n        run: |\n          echo \"$UNTRUSTED\"\n",
		},
		{
			name: "a caller value expanded into the run body is",
			workflow: "jobs:\n  sign:\n    steps:\n      - run: |\n" +
				"          echo ${{ inputs.subjects }}\n",
			tenant: true,
		},
		{
			name:     "an action resolved from a caller value is",
			workflow: "jobs:\n  sign:\n    steps:\n      - uses: ${{ inputs.action }}\n",
			tenant:   true,
		},
		{
			name:     "an event value expanded into a run body is",
			workflow: "jobs:\n  sign:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
			tenant:   true,
		},
		{
			// No platform runs such a step, and nothing here clears it.
			name:     "a step that runs one caller value and uses another is",
			workflow: "jobs:\n  sign:\n    steps:\n      - run: ${{ inputs.a }}\n        uses: ${{ inputs.b }}\n",
			tenant:   true,
		},
		{
			name:     "a pinned action and a literal script is not",
			workflow: "jobs:\n  sign:\n    steps:\n      - uses: actions/checkout@v4\n      - run: make sign\n",
		},
		{
			// Unreadable is not safe: a workflow this check cannot parse
			// is one it cannot clear.
			name:     "a workflow that does not parse is not cleared",
			workflow: "jobs: [this is not: a mapping",
			tenant:   true,
		},
	} {
		if got := runsTenantCode([]byte(tt.workflow)); got != tt.tenant {
			t.Errorf("%s: runsTenantCode = %v, want %v", tt.name, got, tt.tenant)
		}
	}
}

// TestProvenanceShape reads what a build declared about itself, and
// refuses to read it off anything that is not build provenance.
func TestProvenanceShape(t *testing.T) {
	t.Parallel()

	const workflowType = "https://actions.github.io/buildtypes/workflow/v1"

	for _, tt := range []struct {
		name         string
		statement    string
		buildType    string
		unrecognised []string
		isProvenance bool
	}{
		{
			name: "provenance whose parameters match its buildType",
			statement: `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{` +
				`"buildType":"` + workflowType + `","externalParameters":{"workflow":{},"inputs":{},"vars":{}}}}}`,
			buildType: workflowType, isProvenance: true,
		},
		{
			name: "parameters outside the published schema are named in order",
			statement: `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{` +
				`"buildType":"` + workflowType + `","externalParameters":{"d":0,"b":0,"workflow":{},"a":0,"c":0}}}}`,
			buildType: workflowType, unrecognised: []string{"a", "b", "c", "d"}, isProvenance: true,
		},
		{
			name:         "provenance carrying no predicate declares nothing",
			statement:    `{"predicateType":"https://slsa.dev/provenance/v1"}`,
			isProvenance: true,
		},
		{name: "a statement naming no predicate type", statement: `{"predicate":{}}`},
		{
			name: "a parameter outside the published schema",
			statement: `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{` +
				`"buildType":"` + workflowType + `","externalParameters":{"workflow":{},"surprise":{}}}}}`,
			buildType: workflowType, unrecognised: []string{"surprise"}, isProvenance: true,
		},
		{
			name: "a buildType this tool has no schema for is unjudged",
			statement: `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{` +
				`"buildType":"https://example.invalid/buildtype/v1","externalParameters":{"anything":{}}}}}`,
			isProvenance: true,
		},
		{
			name:         "provenance carrying no build definition declares nothing",
			statement:    `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`,
			isProvenance: true,
		},
		{
			name: "a build definition naming no buildType declares nothing",
			statement: `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{` +
				`"externalParameters":{"surprise":{}}}}}`,
			isProvenance: true,
		},
		{
			// The verdict summarising the provenance is not the
			// provenance: reading the build track's facts off whichever
			// attestation verified first is how a verifier's identity
			// stood in for a builder's.
			name:      "a verification summary is not provenance",
			statement: `{"predicateType":"https://slsa.dev/verification_summary/v1","predicate":{}}`,
		},
		{name: "not a statement at all", statement: "{{{"},
	} {
		build, isProvenance := provenanceShape([]byte(tt.statement))
		if isProvenance != tt.isProvenance || build.buildType != tt.buildType {
			t.Errorf("%s: provenanceShape = %q, %v, %v — want %q, %v",
				tt.name, build.buildType, build.unrecognised, isProvenance, tt.buildType, tt.isProvenance)
		}

		if !slices.Equal(build.unrecognised, tt.unrecognised) {
			t.Errorf("%s: unrecognised = %v, want %v", tt.name, build.unrecognised, tt.unrecognised)
		}
	}
}

// TestCapabilityBoundaryReads: the boundary check fetches the workflow
// the certificate names, and each way that read can fail leaves the
// requirement unevaluated rather than cleared.
func TestCapabilityBoundaryReads(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		uri    string
		files  map[string][]byte
		err    string
		tenant bool
	}{
		{
			name:  "a clean signer clears the boundary",
			uri:   "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			files: map[string][]byte{".github/workflows/sign.yml": []byte("jobs:\n  s:\n    steps:\n      - run: sign\n")},
		},
		{
			name: "a signer running caller code does not",
			uri:  "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			files: map[string][]byte{
				".github/workflows/sign.yml": []byte("jobs:\n  s:\n    steps:\n      - run: echo ${{ inputs.x }}\n"),
			},
			tenant: true,
		},
		{
			name: "an identity that names no workflow",
			uri:  "https://github.com/acme@refs/heads/main",
			err:  `the signing identity "https://github.com/acme@refs/heads/main" does not name a workflow`,
		},
		{
			name:  "a workflow the forge does not serve",
			uri:   "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			files: map[string][]byte{},
			err:   "acme/signer carries no .github/workflows/sign.yml at 111111111111",
		},
		{
			name: "a forge that cannot be read",
			uri:  "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			err:  "the forge is unreachable",
		},
	} {
		const digest = "1111111111111111111111111111111111111111"

		signed := level.Subject{Name: "widget"}
		signed.Cert.BuildSignerURI, signed.Cert.BuildSignerDigest = tt.uri, digest

		boundary := capabilityBoundary(t.Context(), &fileForge{files: tt.files}, []level.Subject{signed})

		tenant, err := boundary(tt.uri, digest)

		var said string
		if err != nil {
			said = err.Error()
		}

		if tenant != tt.tenant || said != tt.err {
			t.Errorf("%s: tenant code = %v, %q, want %v, %q", tt.name, tenant, said, tt.tenant, tt.err)
		}
	}
}

// fileForge serves repository files and nothing else.
type fileForge struct {
	levelForge

	files map[string][]byte
	// reads counts the files asked for.
	reads int
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (f *fileForge) FileAt(_ context.Context, _, _, path, _ string) ([]byte, bool, error) {
	f.reads++

	if f.files == nil {
		return nil, false, errors.New("the forge is unreachable")
	}

	got, ok := f.files[path]

	return got, ok, nil
}

// TestLevelSourceWithoutItsHistoryIsUnevaluated: the source track
// fetches the history it reads (stele#384), so a history it could not
// fetch leaves the chain's requirements unevaluated — never a crash,
// and never a demand for a checkout.
func TestLevelSourceWithoutItsHistoryIsUnevaluated(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"level", "source", "--repo", "acme/widget", "--ref", "refs/heads/trunk", "--json",
	}, &stdout, &stderr)

	if code != command.ExitBlind {
		t.Errorf("Run = %d, want could-not-judge", code)
	}

	// The requirements needing no chain still hold, which is what makes
	// the tri-state per requirement rather than per run.
	if !strings.Contains(stdout.String(), "SLSA_SOURCE_SCS_REPO_ID") {
		t.Errorf("the report does not name what it did establish:\n%s", stdout.String())
	}
}

// TestLevelSourceNamesTheRefItCannotRead: a --ref that is not a branch
// ref, and one the repository does not have, each leave the chain
// unmeasured in words that say which.
func TestLevelSourceNamesTheRefItCannotRead(t *testing.T) {
	r := gittest.New(t)
	r.Commit("feat: the first")

	for _, tt := range []struct {
		name, ref string
		want      []string
	}{
		{
			name: "a bare branch name", ref: "main",
			want: []string{
				`level: main: history unreadable: verify: ref "main" is not a fully qualified branch ref`,
				`level: the source chain could not be measured: verify: ref "main" is not a fully qualified branch ref`,
			},
		},
		{
			name: "a branch the repository does not have", ref: "refs/heads/trunk",
			want: []string{"level: the source chain could not be measured: gitrepo: resolve refs/heads/trunk: "},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := levelWorld(t, &levelForge{}, nil)
			e.NewGitSession = clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": r})

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{"level", "source", "--repo", "acme/widget", "--ref", tt.ref, "--json"},
				&stdout, &stderr)
			if code != command.ExitBlind {
				t.Errorf("Run = %d, want could-not-judge", code)
			}

			for _, want := range tt.want {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("the run did not say %q:\n%s", want, stderr.String())
				}
			}
		})
	}
}

// TestLevelBuildWithoutTrustMaterial: a run that cannot obtain a trust
// root proves nothing, and must say so rather than reporting a level.
func TestLevelBuildWithoutTrustMaterial(t *testing.T) {
	e := levelWorld(t, &levelForge{tags: []string{"v1.0.0"}}, nil)

	e.withoutTrust()

	var stdout, stderr bytes.Buffer

	if code := e.run(
		t.Context(), []string{"level", "build", "--repo", "acme/widget"}, &stdout, &stderr,
	); code != command.ExitBlind {
		t.Errorf("Run = %d, want could-not-judge without trust material", code)
	}
}

// TestLevelOrgNamesWhatItCouldNotLookAt (stele#252): the single-track
// org form over a population whose declared coverage does not reach
// every member.
//
// The member outside the coverage is not folded — it was measured on
// nothing, and a fold over evidence nobody gathered is not a
// measurement — but it is counted against the population and named in
// the document, so the report cannot read as a population-wide answer
// when it covered less than the population. The declaration decides
// who is asked; it still reaches no rung.
func TestLevelOrgNamesWhatItCouldNotLookAt(t *testing.T) {
	e := levelWorld(t, &levelForge{repos: []string{"widget"}}, nil)

	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	policy := `{
	  "issuer": "https://token.example.com",
	  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
	  "population": {
	    "coverage": {"visibility": ["public"]},
	    "repositories": [
	      {"repo": "widget"},
	      {"repo": "vault", "visibility": "private"}
	    ]
	  },
	  "evidence": {
	    "sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {"go-binary": {"bundles": ["attestations-go-binaries.intoto.jsonl"]}}
	  }
	}`

	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "source", "--org", "acme", "--policy", path, "--json"}, &stdout, &stderr)

	for _, want := range []string{"1 repositories", "unexercised:acme/vault", `"size":0,"expected":2`} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the report does not carry %q:\n%s", want, stdout.String())
		}
	}

	if !strings.Contains(stderr.String(), "acme/vault: not looked at") {
		t.Errorf("the run does not say what it could not look at:\n%s", stderr.String())
	}
}

// TestLevelSourceReadsTheHistoryItFetched (stele#384): the source
// track fetches the measured branch and the ledger itself and reads
// them — the revisions reach the report's ladder, the chain walk runs
// over the fetched ledger (an unfounded one here: walked, none found),
// and the report counts the fetch.
func TestLevelSourceReadsTheHistoryItFetched(t *testing.T) {
	e := levelWorld(t, &levelForge{}, nil)

	r := gittest.New(t)
	r.Commit("feat: the first")
	r.Commit("fix: the second")
	e.NewGitSession = clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": r})

	var stdout, stderr bytes.Buffer

	e.run(t.Context(), []string{"level", "source", "--repo", "acme/widget", "--json"}, &stdout, &stderr)

	if strings.Contains(stderr.String(), "history unreadable") {
		t.Fatalf("the fetched history did not read:\n%s", stderr.String())
	}

	for _, want := range []string{"gitfetch: acme/widget fetched in "} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("the run did not say %q:\n%s", want, stderr.String())
		}
	}

	if !strings.Contains(stdout.String(), `{"name":"gitFilterIgnored","value":"0"}`) {
		t.Fatalf("the report does not count the fetch:\n%s", stdout.String())
	}
}
