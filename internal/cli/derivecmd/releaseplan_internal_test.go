// `derive release-plan` at the surface: the document, the preparation
// it names, and the refusals that stop both. The mode stands where the
// canon's three release scripts made their decisions, so a refusal
// that does not fire here is a release that proceeds on a tree state
// nobody judged.

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/release"
)

// planTree writes a single-crate tree with a changelog, the shape the
// release path runs against.
func planTree(t *testing.T, version string) string {
	t.Helper()

	dir := t.TempDir()

	files := map[string]string{
		"Cargo.toml":   "[package]\nname = \"demo\"\nversion = \"" + version + "\"\n",
		"CHANGELOG.md": "# Changelog\n",
	}

	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// planRun is one run of the mode, with the plan document it wrote to
// stdout, or nil when it wrote none.
type planRun struct {
	clitest.Ran

	plan *release.Plan
}

// runPlan invokes the mode and decodes whatever document it wrote.
func runPlan(t *testing.T, dir string, h deriveHistory, extra ...string) planRun {
	t.Helper()

	e := newDeriveTestEnv(t)
	withHistory(e, h, nil)

	got := planRun{Ran: e.ran(t, append([]string{verbDerive, "release-plan", "--git-dir", dir}, extra...))}

	if strings.HasPrefix(strings.TrimSpace(got.Stdout), "{") {
		plan, err := jsonx.DecodeBytes[release.Plan]([]byte(got.Stdout))
		if err != nil {
			t.Fatalf("the emitted plan does not decode: %v\n%s", err, got.Stdout)
		}

		got.plan = plan
	}

	return got
}

func TestReleasePlanEmitsTheDecisions(t *testing.T) {
	dir := planTree(t, "0.9.0")

	got := runPlan(t, dir, bumpHistory(), "--changelog", "CHANGELOG.md")
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	switch {
	case got.plan == nil:
		t.Fatal("no plan document reached stdout")
	case !got.plan.Release:
		t.Fatalf("plan does not release: %+v", got.plan.Refusals)
	case got.plan.Version != "0.10.0" || got.plan.Tag != "v0.10.0" || got.plan.Base != "0.9.0":
		t.Errorf("version/tag/base = %s/%s/%s", got.plan.Version, got.plan.Tag, got.plan.Base)
	case got.plan.Commit.Subject != "chore: release v0.10.0":
		t.Errorf("subject = %q", got.plan.Commit.Subject)
	case got.plan.Branch.Name != "release/next" || got.plan.Branch.Staging != "release-staging/next":
		t.Errorf("branch = %+v", got.plan.Branch)
	case !strings.Contains(got.plan.Notes, "add a thing"):
		t.Errorf("notes = %q, want the range's own section", got.plan.Notes)
	case strings.Join(got.plan.Commit.Additions, ",") != "CHANGELOG.md,Cargo.toml":
		t.Errorf("additions = %v", got.plan.Commit.Additions)
	}
}

// The plan is safe to compute twice, which is what lets the
// pull-request leg and the tag leg read one document rather than each
// deriving its own.
func TestReleasePlanWritesNothingWithoutPrepare(t *testing.T) {
	dir := planTree(t, "0.9.0")

	if got := runPlan(t, dir, bumpHistory(), "--changelog", "CHANGELOG.md"); got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	for name, want := range map[string]string{
		"Cargo.toml": "version = \"0.9.0\"", "CHANGELOG.md": "# Changelog\n",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(got), want) {
			t.Errorf("%s was written by a plan that only reads:\n%s", name, got)
		}
	}
}

// --prepare writes exactly what the plan names, and the notes it wrote
// are the notes it emitted: one rendering reaches the changelog a
// reviewer reads and the document a release is published from.
func TestReleasePlanPreparesTheTreeItNames(t *testing.T) {
	dir := planTree(t, "0.9.0")

	got := runPlan(t, dir, bumpHistory(), "--changelog", "CHANGELOG.md", "--prepare")
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatal(err)
	}

	changelog, err := os.ReadFile(filepath.Join(dir, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case !strings.Contains(string(cargo), "version = \"0.10.0\""):
		t.Errorf("the mirror did not move:\n%s", cargo)
	case !strings.Contains(string(changelog), strings.TrimRight(got.plan.Notes, "\n")):
		t.Errorf("the changelog does not carry the plan's own notes:\n%s", changelog)
	}
}

// A declared version reaches the plan by the same decision every other
// mode reads (stele#146), so the number is never spelled twice.
func TestReleasePlanCarriesADeclaredVersion(t *testing.T) {
	dir := planTree(t, "0.9.0")

	got := runPlan(t, dir, bumpHistory(), "--release-as", "1.0.0")
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	switch {
	case got.plan.Version != "1.0.0" || got.plan.Tag != "v1.0.0":
		t.Errorf("version/tag = %s/%s", got.plan.Version, got.plan.Tag)
	case !got.plan.Bump.Declared:
		t.Error("the plan does not report the version as declared")
	case got.plan.Bump.Applied != "major" || got.plan.Bump.Requested != "minor":
		t.Errorf("bump = %+v, want the move described and the range's vote kept", got.plan.Bump)
	}
}

// TestPlanFirstReleaseFromUntypedMirrors: before a first release a
// manifest carries a placeholder nobody released, so a tree nobody
// typed the next version into is planned, as `derive bump` rewrites it.
func TestPlanFirstReleaseFromUntypedMirrors(t *testing.T) {
	unreleased := bumpHistory()
	unreleased.tags = nil

	got := runPlan(t, planTree(t, "0.0.0"), unreleased)
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, want %d\nstderr: %s", got.Code, command.ExitOK, got.Stderr)
	}

	if got.plan == nil || !got.plan.Release || got.plan.Version != "0.1.0" {
		t.Errorf("plan = %+v, want the release of 0.1.0", got.plan)
	}
}

// Every refusal, and what a refused plan must NOT do: prepare a tree,
// or carry instructions.
func TestReleasePlanRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mirror  string
		history func() *stubHistory
		cause   string
	}{
		{
			name: "mirrors that moved on their own", mirror: "0.8.1",
			history: bumpHistory, cause: release.CauseMirrorDrift,
		},
		{
			name: "a name published on another line of history", mirror: "0.9.0",
			history: func() *stubHistory {
				h := bumpHistory()
				h.allTags = []string{"v0.9.0", "v0.10.0"}

				return h
			},
			cause: release.CauseTagTaken,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := planTree(t, tc.mirror)

			got := runPlan(t, dir, tc.history(), "--changelog", "CHANGELOG.md", "--prepare")
			if got.Code != command.ExitRefused {
				t.Fatalf("release-plan = %d, want %d\nstderr: %s", got.Code, command.ExitRefused, got.Stderr)
			}

			if got.plan == nil {
				t.Fatal("a refused run emitted no document — a refused plan is a document saying why")
			}

			if len(got.plan.Refusals) != 1 || got.plan.Refusals[0].Cause != tc.cause {
				t.Fatalf("refusals = %+v, want %s", got.plan.Refusals, tc.cause)
			}

			want := "refused=" + tc.cause + ": " + got.plan.Refusals[0].Detail
			if !strings.Contains(got.Stderr, want) {
				t.Errorf("progress stream does not say the refusal whole (%q):\n%s", want, got.Stderr)
			}

			if !strings.Contains(got.Stderr, "refused for 1 cause(s), the first "+tc.cause) {
				t.Errorf("the error does not count the refusals and name the first:\n%s", got.Stderr)
			}

			if got.plan.Commit != nil {
				t.Error("a refused plan carries instructions")
			}

			cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml"))
			if err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(string(cargo), "version = \""+tc.mirror+"\"") {
				t.Errorf("a refused plan prepared the tree anyway:\n%s", cargo)
			}
		})
	}
}

// A plan refused for two causes says both whole, in the plan's order,
// so an operator fixes both in one round rather than learning the
// second only after a release-workflow run spent on the first
// (stele#543).
func TestReleasePlanSaysEveryRefusal(t *testing.T) {
	dir := planTree(t, "0.8.1")
	h := bumpHistory()
	h.allTags = []string{"v0.9.0", "v0.10.0"}

	got := runPlan(t, dir, h, "--changelog", "CHANGELOG.md")
	if got.Code != command.ExitRefused {
		t.Fatalf("release-plan = %d, want %d\nstderr: %s", got.Code, command.ExitRefused, got.Stderr)
	}

	if got.plan == nil || len(got.plan.Refusals) != 2 {
		t.Fatalf("plan = %+v, want two refusals", got.plan)
	}

	at := -1

	for _, r := range got.plan.Refusals {
		line := "refused=" + r.Cause + ": " + r.Detail

		i := strings.Index(got.Stderr, line)
		if i < 0 {
			t.Fatalf("progress stream does not carry %q:\n%s", line, got.Stderr)
		}

		if i < at {
			t.Errorf("refusals not said in the plan's order:\n%s", got.Stderr)
		}

		at = i
	}

	want := "refused for 2 cause(s), the first " + got.plan.Refusals[0].Cause
	if !strings.Contains(got.Stderr, want) {
		t.Errorf("the error does not say %q:\n%s", want, got.Stderr)
	}
}

// A quiet range plans nothing and prepares nothing — and says so
// rather than exiting like a refusal.
func TestReleasePlanQuietRange(t *testing.T) {
	dir := planTree(t, "0.9.0")
	h := bumpHistory()
	h.messages = map[string]string{"c1": "chore: tidy"}

	got := runPlan(t, dir, h, "--changelog", "CHANGELOG.md", "--prepare")
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	switch {
	case got.plan.Release:
		t.Error("a quiet range planned a release")
	case len(got.plan.Refusals) != 0:
		t.Errorf("refusals = %+v, want none", got.plan.Refusals)
	}

	changelog, err := os.ReadFile(filepath.Join(dir, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}

	if string(changelog) != "# Changelog\n" {
		t.Errorf("a quiet range spliced a section:\n%s", changelog)
	}

	// Nor does it judge a splice it will not make.
	if absent := runPlan(t, dir, h, "--changelog", "absent.md"); absent.plan == nil || len(absent.plan.Refusals) != 0 {
		t.Errorf("%+v, want a plan with no refusal", absent)
	}
}

// The document goes where the caller says, and a plan that cannot be
// placed is an output failure rather than a silent success.
func TestReleasePlanOut(t *testing.T) {
	dir := planTree(t, "0.9.0")
	out := filepath.Join(dir, "plan.json")

	if got := runPlan(t, dir, bumpHistory(), "--out", out); got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the plan was not written: %v", err)
	}

	if _, derr := jsonx.DecodeBytes[release.Plan](body); derr != nil {
		t.Fatalf("the written plan does not decode: %v", derr)
	}

	code := runPlan(t, dir, bumpHistory(), "--out", filepath.Join(dir, "no-such-dir", "plan.json")).Code
	if code != command.ExitRefused {
		t.Errorf("an unwritable plan = %d, want %d", code, command.ExitRefused)
	}
}

// A subject template naming no version would leave the tag leg
// comparing candidate commits against a constant.
func TestReleasePlanSubjectMustNameTheVersion(t *testing.T) {
	dir := planTree(t, "0.9.0")

	got := runPlan(t, dir, bumpHistory(), "--subject", "chore: release")
	if got.Code != command.ExitRefused {
		t.Fatalf("release-plan = %d, want %d", got.Code, command.ExitRefused)
	}

	if !strings.Contains(got.Stderr, "{version}") {
		t.Errorf("stderr = %q, want it to name the missing token", got.Stderr)
	}
}

// changelogRefusal is one measured shape a changelog can be in that
// the prepare leg refuses (stele#261): the file's content, or its
// absence, and the message both legs must carry.
type changelogRefusal struct {
	name    string
	content string
	absent  bool
	detail  func(path string) string
}

// refuse runs one leg against this shape and returns its progress
// stream with the tree's path elided, so the two legs' refusals
// compare directly.
func (tc changelogRefusal) refuse(t *testing.T, prepare bool) string {
	t.Helper()

	dir := planTree(t, "0.9.0")
	path := filepath.Join(dir, "CHANGELOG.md")

	if tc.absent {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{"--changelog", "CHANGELOG.md"}
	if prepare {
		args = append(args, "--prepare")
	}

	got := runPlan(t, dir, bumpHistory(), args...)

	switch {
	case got.Code != command.ExitRefused:
		t.Fatalf("--prepare=%t = %d, want %d\nstderr: %s", prepare, got.Code, command.ExitRefused, got.Stderr)
	case got.plan != nil:
		t.Errorf("--prepare=%t emitted a plan over a splice it refuses: %+v", prepare, got.plan)
	case !strings.Contains(got.Stderr, tc.detail(path)):
		t.Errorf("--prepare=%t stderr = %q, want it to carry %q", prepare, got.Stderr, tc.detail(path))
	// A refused splice leaves the mirrors alone: they are the evidence
	// of what was last released, and rewriting them on the way to a
	// refusal destroys it.
	case !strings.Contains(clitest.MustRead(t, filepath.Join(dir, "Cargo.toml")), `version = "0.9.0"`):
		t.Errorf("--prepare=%t prepared the tree it refused", prepare)
	}

	return strings.ReplaceAll(got.Stderr, dir, "<tree>")
}

// The changelog refusals must be reachable WITHOUT --prepare
// (stele#261). A gate runs the plain derive; a splice only the prepare
// leg judges is a release that burns on main, which is the most
// expensive place to learn it. Both measured shapes, both legs, one
// message and one exit — and no document claiming an edit to a
// changelog state the prepare leg would refuse.
func TestReleasePlanRefusesTheChangelogWithoutPrepare(t *testing.T) {
	for _, tc := range []changelogRefusal{
		{
			name: "a changelog the tree does not have", absent: true,
			detail: func(path string) string {
				return "derive notes: reading the changelog (--changelog): open " + path + ": no such file or directory"
			},
		},
		{
			name:    "an h2 whose prose merely names the version",
			content: "# Changelog\n\n## demo 0.10.0 ships next\n",
			detail: func(path string) string {
				return "derive notes: " + path + " already carries a section for 0.10.0"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Identical, not merely both refused: a gate reading one
			// message and a release reading another is the same defect
			// in a quieter form.
			if plain, prepared := tc.refuse(t, false), tc.refuse(t, true); plain != prepared {
				t.Errorf("the legs refuse differently:\nplain:   %q\nprepare: %q", plain, prepared)
			}
		})
	}
}

// A splice that stands derives the same document on both legs: judging
// the changelog on every run changed what a refused tree reports, and
// nothing about what a releasable one does.
func TestReleasePlanDerivesTheSameDocumentOnBothLegs(t *testing.T) {
	documents := map[bool]string{}

	for _, prepare := range []bool{false, true} {
		dir := planTree(t, "0.9.0")
		e := newDeriveTestEnv(t)
		withHistory(e, bumpHistory(), nil)

		args := []string{"release-plan", "--git-dir", dir, "--changelog", "CHANGELOG.md"}
		if prepare {
			args = append(args, "--prepare")
		}

		var stdout, stderr bytes.Buffer

		if code := runDeriveIn(t, e, args, &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("release-plan --prepare=%t = %d, stderr: %s", prepare, code, stderr.String())
		}

		documents[prepare] = stdout.String()
	}

	if documents[false] != documents[true] {
		t.Errorf("the legs emit different plans:\nplain:\n%s\nprepare:\n%s", documents[false], documents[true])
	}
}

// TestReleasePlanFinishesAnInterruptedPrepare: some mirrors at the last
// release and the rest at the one being cut is what an interrupted
// --prepare leaves, so it is planned, and the leg that writes completes
// it. Before a first release the placeholder stands where the last
// release would. Mirrors that disagree in any other way are refused with
// no file changed. Both legs answer every tree with one document (stele#261).
func TestReleasePlanFinishesAnInterruptedPrepare(t *testing.T) {
	unreleased := bumpHistory()
	unreleased.tags = nil

	quiet := bumpHistory()
	quiet.messages = map[string]string{"c1": "chore: tidy"}

	for _, tt := range []struct {
		name            string
		cargo, citation string
		hist            *stubHistory
		code            int
		// prepared is the tree --prepare leaves, nil when it writes
		// nothing.
		prepared  map[string]string
		additions string
		drift     string
		stderr    string
	}{
		{
			name:  "the last release and the next",
			cargo: "0.9.0", citation: "0.10.0", hist: bumpHistory(), code: command.ExitOK,
			prepared:  mirrors("0.10.0", "0.10.0", "2026-08-18"),
			additions: "CITATION.cff Cargo.toml",
		},
		{
			// A release step must be safe to repeat.
			name:  "every mirror already at the next",
			cargo: "0.10.0", citation: "0.10.0", hist: bumpHistory(), code: command.ExitOK,
			prepared:  mirrors("0.10.0", "0.10.0", "2026-08-18"),
			additions: "CITATION.cff Cargo.toml",
		},
		{
			name:  "a third version",
			cargo: "0.10.0", citation: "0.4.7", hist: bumpHistory(), code: command.ExitRefused,
			drift: `the mirrors carry CITATION.cff version = "0.4.7" but the last release is 0.9.0; ` +
				"a mirror that moved on its own is evidence",
		},
		{
			name:  "before a first release, a version that is not the one being cut",
			cargo: "0.0.1", citation: "0.1.0", hist: unreleased, code: command.ExitOK,
			prepared:  mirrors("0.1.0", "0.1.0", "2026-08-18"),
			additions: "CITATION.cff Cargo.toml",
		},
		{
			name:  "before a first release, two versions, neither the one being cut",
			cargo: "0.0.1", citation: "0.0.2", hist: unreleased, code: command.ExitRefused,
			drift: `the mirrors carry Cargo.toml package.version = "0.0.1", CITATION.cff version = "0.0.2" ` +
				"before any release in this namespace, and they do not agree with each other",
		},
		{
			// Nothing is being cut, so no rewrite can be pending.
			name:  "a range that releases nothing",
			cargo: "0.9.0", citation: "0.10.0", hist: quiet, code: command.ExitRefused,
			stderr: `manifest: mirrors disagree — Cargo.toml package.version = "0.9.0", ` +
				`but CITATION.cff version = "0.10.0"; ` +
				"a disagreeing mirror is evidence of a broken earlier release, not something to repair here",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := mirrors(tt.cargo, tt.citation, "2026-01-01")

			leg := func(after map[string]string, args ...string) *release.Plan {
				dir := newTree(t, before)

				got := runPlan(t, dir, tt.hist, args...)
				if got.Code != tt.code || !strings.Contains(got.Stderr, tt.stderr) {
					t.Errorf("release-plan %v = %d, want %d\nstderr: %s", args, got.Code, tt.code, got.Stderr)
				}

				wantFiles(t, dir, after)

				return got.plan
			}

			after := before
			if tt.prepared != nil {
				after = tt.prepared
			}

			planned, prepared := leg(before), leg(after, "--prepare")
			if !reflect.DeepEqual(planned, prepared) {
				t.Errorf("the legs answer one tree differently:\nplain:     %+v\n--prepare: %+v", planned, prepared)
			}

			switch {
			case tt.additions != "":
				if planned == nil || planned.Commit == nil || strings.Join(planned.Commit.Additions, " ") != tt.additions {
					t.Errorf("plan = %+v, want the additions %q", planned, tt.additions)
				}
			case tt.drift != "":
				want := &release.Plan{Refusals: []release.Refusal{
					{Cause: release.CauseMirrorDrift, Detail: tt.drift},
				}}
				if !reflect.DeepEqual(planned, want) {
					t.Errorf("plan = %+v, want %+v", planned, want)
				}
			case planned != nil:
				t.Errorf("plan = %+v, want no document", planned)
			}
		})
	}
}

// TestReleasePlanSaysWhatItDid: the progress stream of a run, whole
// from its verdict on, on both legs. The tree's own path is elided.
func TestReleasePlanSaysWhatItDid(t *testing.T) {
	const planned = "release=true\nversion=0.10.0\ntag=v0.10.0\ndeclared=false\n"

	quiet := bumpHistory()
	quiet.messages = map[string]string{"c1": "chore: tidy"}

	crate := map[string]string{
		"Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.9.0\"\n", "CHANGELOG.md": "# Changelog\n",
	}

	for _, tt := range []struct {
		name  string
		files map[string]string
		hist  *stubHistory
		args  []string
		says  string
	}{
		{name: "a plan", files: crate, hist: bumpHistory(), says: planned + "files=Cargo.toml\n"},
		{
			name: "a prepared tree", files: crate, hist: bumpHistory(),
			args: []string{"--prepare", "--changelog", "CHANGELOG.md"},
			says: planned + "files=CHANGELOG.md Cargo.toml\nprepared mirrors: Cargo.toml\n" +
				"wrote the 0.10.0 section to <tree>/CHANGELOG.md\nprepared changelog: CHANGELOG.md\n",
		},
		{
			name: "a prepared tree with mirrors in two files", files: mirrors("0.9.0", "0.9.0", "2026-01-01"),
			hist: bumpHistory(), args: []string{"--prepare"},
			says: planned + "files=CITATION.cff Cargo.toml\nprepared mirrors: CITATION.cff Cargo.toml\n",
		},
		{
			name: "a prepared tree with no mirrors and no changelog", hist: bumpHistory(),
			args: []string{"--prepare"}, says: planned + "files=\n",
		},
		{name: "a quiet range with no mirrors", hist: quiet, args: []string{"--prepare"}, says: "release=false\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := newTree(t, tt.files)

			got := runPlan(t, dir, tt.hist, tt.args...)
			if got.Code != command.ExitOK {
				t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
			}

			said := strings.ReplaceAll(got.Stderr, dir, "<tree>")
			if from := strings.Index(said, "release="); from < 0 || said[from:] != tt.says {
				t.Errorf("stderr = %q, want it to end %q", said, tt.says)
			}
		})
	}
}

// TestReleasePlanNamesASkippedTag: a tag the names-taken check could
// not read is said, not dropped.
func TestReleasePlanNamesASkippedTag(t *testing.T) {
	h := bumpHistory()
	h.allTags = []string{"v0.9.0", "v0.9-pre-import"}

	got := runPlan(t, planTree(t, "0.9.0"), h)
	if want := `skipped "v0.9-pre-import": in the "v" namespace but not a version`; !strings.Contains(got.Stderr, want) {
		t.Errorf("stderr = %q, want %q", got.Stderr, want)
	}
}

// dateOnce is a history that dates its ref once and then cannot.
type dateOnce struct {
	*stubHistory

	asked bool
}

func (h *dateOnce) CommitTime(ctx context.Context, ref string) (string, error) {
	if h.asked {
		return "", errors.New("the date went away")
	}

	h.asked = true

	return h.stubHistory.CommitTime(ctx, ref)
}

// TestReleasePlanCarriesEachFailure: a step that cannot go on stops the
// run with its own words, and no document describes what did not happen.
func TestReleasePlanCarriesEachFailure(t *testing.T) {
	undated := bumpHistory()
	undated.timeErr = errors.New("no committer date")

	untagged := bumpHistory()
	untagged.allTagsErr = errors.New("no tag listing")

	for _, tt := range []struct {
		name string
		hist deriveHistory
		args []string
		// spoil makes the tree one the run cannot finish on.
		spoil func(t *testing.T, dir string)
		says  string
	}{
		{name: "notes with no date", hist: undated, says: "no committer date"},
		{
			name: "a manifest that does not parse", hist: bumpHistory(),
			spoil: func(t *testing.T, dir string) {
				t.Helper()
				write(t, filepath.Join(dir, "Cargo.toml"), "[package\n")
			},
			says: "manifest: parsing Cargo.toml",
		},
		{name: "names taken that cannot be listed", hist: untagged, says: "no tag listing"},
		{
			name: "a citation with no date to write", hist: &dateOnce{stubHistory: bumpHistory()},
			args: []string{"--prepare"}, says: "the date went away",
		},
		{
			name: "a date the citation cannot hold", hist: bumpHistory(),
			args: []string{"--prepare", "--date", "2026-01-01 # comment"},
			spoil: func(t *testing.T, dir string) {
				t.Helper()

				for name, content := range mirrors("0.9.0", "0.9.0", "2026-01-01") {
					write(t, filepath.Join(dir, name), content)
				}
			},
			says: "reads back",
		},
		{
			name: "a changelog that cannot be written", hist: bumpHistory(),
			args: []string{"--prepare", "--changelog", "CHANGELOG.md"},
			spoil: func(t *testing.T, dir string) {
				t.Helper()

				if err := os.Chmod(filepath.Join(dir, "CHANGELOG.md"), 0o400); err != nil {
					t.Fatal(err)
				}
			},
			says: "derive notes: writing the changelog: --changelog: open ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := planTree(t, "0.9.0")
			if tt.spoil != nil {
				tt.spoil(t, dir)
			}

			got := runPlan(t, dir, tt.hist, tt.args...)
			if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, tt.says) {
				t.Errorf("release-plan = %d, want %d saying %q\nstderr: %s", got.Code, command.ExitRefused, tt.says, got.Stderr)
			}

			if got.plan != nil {
				t.Errorf("plan = %+v, want no document", got.plan)
			}
		})
	}
}

// TestReleasePlanDatesTheCitation: --date reaches the prepared mirrors,
// and no clock or ref is read in its place.
func TestReleasePlanDatesTheCitation(t *testing.T) {
	dir := newTree(t, mirrors("0.9.0", "0.9.0", "2026-01-01"))

	got := runPlan(t, dir, bumpHistory(), "--prepare", "--date", "2026-12-01")
	if got.Code != command.ExitOK {
		t.Fatalf("release-plan = %d, stderr: %s", got.Code, got.Stderr)
	}

	wantFiles(t, dir, mirrors("0.10.0", "0.10.0", "2026-12-01"))
}

// unpublishedParagraph is what a section says of a base, v0.28.0, that
// never published.
const unpublishedParagraph = "\n`v0.28.0` was tagged and never published. This release carries what it held.\n"

// afterTag is a repository released as v0.27.0 and tagged v0.28.0, with
// one commit since. It is the history stele itself had when v0.28.0's
// publish run failed (stele#522).
func afterTag(t *testing.T, message string) *gittest.Repo {
	t.Helper()

	src := gittest.New(t)
	land(t, src, "feat: the first release", nil)
	src.Git("tag", "-a", "v0.27.0", "-m", "v0.27.0")
	land(t, src, "feat: a thing", map[string]string{
		"Cargo.toml": "[package]\nname = \"widget\"\nversion = \"0.28.0\"\n",
	})
	src.Git("tag", "-a", "v0.28.0", "-m", "v0.28.0")
	land(t, src, message, nil)

	return src
}

// A tag that never published is not a release anyone holds, so a range
// measured from one always releases, and the plan says why.
func TestReleasePlanOverAnUnpublishedBase(t *testing.T) {
	t.Parallel()

	const silent = "chore(canon): update the pin"

	patched := release.Bump{Applied: "patch", Requested: "none", UnpublishedBase: true}

	for _, tc := range []struct {
		name    string
		message string
		args    []string
		version string // empty where nothing is released
		bump    release.Bump
	}{
		{
			name: "a silent range", message: silent, args: []string{"--unpublished", "v0.28.0"},
			version: "0.28.1", bump: patched,
		},
		{
			name: "one of several", message: silent, args: []string{"--unpublished", "v0.27.0, v0.28.0"},
			version: "0.28.1", bump: patched,
		},
		{
			name: "a range that votes", message: "feat: another", args: []string{"--unpublished", "v0.28.0"},
			version: "0.29.0", bump: release.Bump{Applied: "minor", Requested: "minor", UnpublishedBase: true},
		},
		{
			name: "a declared version", message: silent,
			args:    []string{"--unpublished", "v0.28.0", "--release-as", "1.0.0"},
			version: "1.0.0",
			bump:    release.Bump{Applied: "major", Requested: "none", Declared: true, UnpublishedBase: true},
		},
		{name: "no statement", message: silent},
		{name: "a tag that is not the base", message: silent, args: []string{"--unpublished", "v0.27.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := deriveIn(t, afterTag(t, tc.message), deriveReleasePlan, tc.args...)
			if got.code != command.ExitOK {
				t.Fatalf("release-plan = %d, stderr: %s", got.code, got.stderr)
			}

			plan, err := jsonx.DecodeBytes[release.Plan]([]byte(got.stdout))
			if err != nil {
				t.Fatalf("the emitted plan does not decode: %v\n%s", err, got.stdout)
			}

			if tc.version == "" {
				if plan.Release || plan.Bump != nil || plan.Notes != "" {
					t.Errorf("plan = %s, want no release", got.stdout)
				}

				return
			}

			if !plan.Release || plan.Version != tc.version || plan.Bump == nil || *plan.Bump != tc.bump {
				t.Errorf("plan = %s, want %s by %+v", got.stdout, tc.version, tc.bump)
			}

			heading, rest, _ := strings.Cut(plan.Notes, "\n")
			if !strings.HasPrefix(heading, "## "+tc.version) || !strings.HasPrefix(rest, unpublishedParagraph) {
				t.Errorf("notes =\n%s\nwant the paragraph under the heading", plan.Notes)
			}
		})
	}

	// The key is absent, not false, where the base published.
	if got := deriveIn(t, afterTag(t, "fix: a thing"), deriveReleasePlan); !strings.Contains(got.stdout,
		`"bump":{"applied":"patch","requested":"patch","declared":false}`) {
		t.Errorf("plan = %s, want a bump that says nothing of its base", got.stdout)
	}
}

// Every mode reads the statement in one place, so none can cut a
// release the plan does not.
func TestDeriveModesAgreeOnAnUnpublishedBase(t *testing.T) {
	t.Parallel()

	for mode, want := range map[string]string{
		deriveVersion: "bump=patch (requested none; v0.28.0 was tagged and never published)\n" +
			"declared=false\nrelease=true\nversion=0.28.1\ntag=v0.28.1\n",
		deriveBump:  "release=true\nversion=0.28.1\ntag=v0.28.1\nfiles=Cargo.toml\n",
		deriveNotes: unpublishedParagraph,
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			got := deriveIn(t, afterTag(t, "chore(canon): update the pin"), mode, "--unpublished", "v0.28.0")
			if got.code != command.ExitOK || !strings.HasSuffix(got.stdout, want) {
				t.Errorf("derive %s = %d\n%s\nwant it to end\n%s\nstderr: %s",
					mode, got.code, got.stdout, want, got.stderr)
			}
		})
	}
}

// The release commit is where a tag job and a mirror check derive again,
// and its own type is silent. With the statement both still see the
// release being cut; without it the mirrors are ahead of the last tag,
// which is drift.
func TestUnpublishedBaseAtTheReleaseCommit(t *testing.T) {
	t.Parallel()

	src := afterTag(t, "chore(canon): update the pin")
	stated := []string{"--unpublished", "v0.28.0"}

	planned := func(args ...string) *release.Plan {
		t.Helper()

		got := deriveIn(t, src, deriveReleasePlan, append(args, stated...)...)

		plan, err := jsonx.DecodeBytes[release.Plan]([]byte(got.stdout))
		if err != nil || got.code != command.ExitOK || !plan.Release || plan.Version != "0.28.1" {
			t.Fatalf("release-plan = %d, %v\n%s\nwant the release of 0.28.1\nstderr: %s",
				got.code, err, got.stdout, got.stderr)
		}

		return plan
	}

	land(t, src, planned("--prepare").Commit.Subject, nil)

	mirror := clitest.MustRead(t, filepath.Join(src.Dir, "Cargo.toml"))
	if !strings.Contains(mirror, `version = "0.28.1"`) {
		t.Fatalf("the release commit carries\n%s\nwant the mirror at 0.28.1", mirror)
	}

	planned()

	pending := deriveIn(t, src, deriveBump, append([]string{"--check"}, stated...)...)
	if pending.code != command.ExitOK || !strings.Contains(pending.stdout, "\ncheck=pending\n") {
		t.Errorf("bump --check = %d\n%s\nwant check=pending\nstderr: %s", pending.code, pending.stdout, pending.stderr)
	}

	const drift = `manifest: mirrors do not carry "0.28.0": Cargo.toml package.version = "0.28.1"` + "\n"

	if got := deriveIn(t, src, deriveBump, "--check"); got.code != command.ExitRefused || got.stderr != drift {
		t.Errorf("bump --check with no statement = %d, %q; want %d and %q",
			got.code, got.stderr, command.ExitRefused, drift)
	}
}

// A typing error must never read as "none unpublished": the run refuses
// by the entry's name and derives nothing.
func TestUnpublishedRefuses(t *testing.T) {
	t.Parallel()

	src := afterTag(t, "chore(canon): update the pin")

	for stated, want := range map[string]string{
		"nonsense":        `--unpublished: derive: tag "nonsense" is not in the "v" namespace`,
		"v0.28.0, v9.9.9": `--unpublished: derive: tag "v9.9.9" is not in this repository`,
	} {
		t.Run(stated, func(t *testing.T) {
			t.Parallel()

			got := deriveIn(t, src, deriveReleasePlan, "--unpublished", stated)
			if got.code != command.ExitRefused || got.stdout != "" || got.stderr != want+"\n" {
				t.Errorf("release-plan = %d, %q, %q; want %d and %q", got.code, got.stdout, got.stderr,
					command.ExitRefused, want)
			}
		})
	}

	t.Run("tags that cannot be listed", func(t *testing.T) {
		t.Parallel()

		h := bumpHistory()
		h.allTagsErr = errors.New("git cannot list tags")

		got := runPlan(t, planTree(t, "0.9.0"), h, "--unpublished", "v0.9.0")
		if want := "git cannot list tags\n"; got.Code != command.ExitRefused || got.Stderr != want {
			t.Errorf("release-plan = %d, %q; want %d and %q", got.Code, got.Stderr, command.ExitRefused, want)
		}
	})
}
