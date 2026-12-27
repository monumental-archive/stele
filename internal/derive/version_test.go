package derive_test

import (
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/convcommit"
	"github.com/monumental-archive/stele/internal/derive"
)

// The conventions these tests measure against. Kept here rather than in
// the package: they are one project's judgement, and the engine holds
// none of its own.
func testRules(t *testing.T, zeroMajorBumpsMinor bool) derive.Rules {
	t.Helper()

	// The org's cliff.toml, as measured: features raise the minor, and
	// no_increment_regex names the silent types. Everything else patches.
	rules, err := derive.NewRules(
		[]string{"feat"},
		[]string{"chore", "ci", "docs", "style", "test"},
		zeroMajorBumpsMinor,
	)
	if err != nil {
		t.Fatalf("NewRules: %v", err)
	}

	return rules
}

func mustVersion(t *testing.T, s string) *semver.Version {
	t.Helper()

	v, err := semver.StrictNewVersion(s)
	if err != nil {
		t.Fatalf("StrictNewVersion(%q): %v", s, err)
	}

	return v
}

// baseAt is a published base at one version.
func baseAt(t *testing.T, version string) derive.Base {
	t.Helper()

	return derive.Base{Version: mustVersion(t, version)}
}

func parseAll(t *testing.T, messages ...string) []convcommit.Commit {
	t.Helper()

	out := make([]convcommit.Commit, 0, len(messages))

	for _, m := range messages {
		c, err := convcommit.Parse(m)
		if err != nil {
			t.Fatalf("Parse(%q): %v", m, err)
		}

		out = append(out, c)
	}

	return out
}

// The prefix is git's, not SemVer's. These rows are the seam between the
// two spellings — the only place the conversion happens.
func TestParseTag(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prefix  string
		in      string
		want    string
		refusal string
	}{
		{name: "plain tag", prefix: derive.DefaultTagPrefix, in: "v1.2.3", want: "1.2.3"},
		{name: "prerelease tag", prefix: "v", in: "v1.0.0-rc.1", want: "1.0.0-rc.1"},
		{name: "build metadata tag", prefix: "v", in: "v1.0.0+exp.sha.5114f8", want: "1.0.0+exp.sha.5114f8"},
		// A real monorepo namespace, from a repository carrying seven.
		{name: "component namespace", prefix: "edtf-core-v", in: "edtf-core-v1.0.0", want: "1.0.0"},
		{
			name: "no prefix at all", prefix: "v", in: "1.2.3",
			refusal: `derive: tag "1.2.3" is not in the "v" namespace`,
		},
		{
			name: "uppercase V is a different ref", prefix: "v", in: "V1.2.3",
			refusal: `derive: tag "V1.2.3" is not in the "v" namespace`,
		},
		{name: "prefix alone", prefix: "v", in: "v", refusal: `derive: tag "v": `},
		{name: "partial version", prefix: "v", in: "v1.2", refusal: `derive: tag "v1.2": `},
		{name: "leading zero", prefix: "v", in: "v01.2.3", refusal: `derive: tag "v01.2.3": `},
		{name: "not a version at all", prefix: "v", in: "vlatest", refusal: `derive: tag "vlatest": `},
		// Both real, from monument-legacy.
		{
			name: "pre-adoption debris in the namespace", prefix: "v", in: "v0.9-pre-import",
			refusal: `derive: tag "v0.9-pre-import": `,
		},
		{
			name: "another component's tag", prefix: "v", in: "edtf-cli-v1.0.0",
			refusal: `derive: tag "edtf-cli-v1.0.0" is not in the "v" namespace`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := derive.ParseTag(tc.prefix, tc.in)
			if tc.refusal != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tc.refusal) {
					t.Fatalf("ParseTag(%q, %q) = %s, %v; want %q", tc.prefix, tc.in, got, err, tc.refusal)
				}

				return
			}

			if err != nil {
				t.Fatalf("ParseTag(%q, %q): %v", tc.prefix, tc.in, err)
			}

			if got.String() != tc.want {
				t.Errorf("ParseTag(%q, %q) = %q, want %q", tc.prefix, tc.in, got.String(), tc.want)
			}

			if derive.Tag(tc.prefix, got) != tc.in {
				t.Errorf("Tag round trip = %q, want %q", derive.Tag(tc.prefix, got), tc.in)
			}
		})
	}
}

// Selecting the base out of a real tag list. The rows are the shapes
// measured in the corpus, not invented ones.
func TestLatestTag(t *testing.T) {
	// One history, seven namespaces — the edtf shape, abbreviated.
	monorepo := []string{
		"v1.2.2", "v1.2.3",
		"edtf-core-v1.0.0", "edtf-core-v1.1.0",
		"edtf-cli-v0.9.0",
	}

	for _, tc := range []struct {
		name        string
		prefix      string
		tags        []string
		wantVersion string
		wantTag     string
		wantSkipped []string
	}{
		{
			name:   "workspace namespace ignores component tags",
			prefix: "v", tags: monorepo, wantVersion: "1.2.3", wantTag: "v1.2.3",
		},
		{
			name:   "component namespace ignores the workspace and its siblings",
			prefix: "edtf-core-v", tags: monorepo, wantVersion: "1.1.0", wantTag: "edtf-core-v1.1.0",
		},
		{
			name:   "a namespace nothing has released is empty, not zero",
			prefix: "edtf-wasm-v", tags: monorepo,
		},
		{
			name:   "no tags at all",
			prefix: "v",
		},
		// The trap a string sort walks into: "1.10.0" sorts below
		// "1.9.0" lexically, and the org has releases past .9.
		{
			name:   "ordering is by version, not by string",
			prefix: "v", tags: []string{"v1.9.0", "v1.10.0", "v1.8.0"},
			wantVersion: "1.10.0", wantTag: "v1.10.0",
		},
		{
			name:   "a release outranks its own candidate",
			prefix: "v", tags: []string{"v1.0.0-rc.1", "v1.0.0", "v1.0.0-rc.2"},
			wantVersion: "1.0.0", wantTag: "v1.0.0",
		},
		// monument-legacy, exactly as it is on disk.
		{
			name:   "pre-adoption debris is skipped and named",
			prefix: "v", tags: []string{"style-v1", "v0.9-pre-import"},
			wantSkipped: []string{"v0.9-pre-import"},
		},
		{
			name:   "debris does not hide a real release",
			prefix: "v", tags: []string{"v0.9-pre-import", "v1.0.0"},
			wantVersion: "1.0.0", wantTag: "v1.0.0", wantSkipped: []string{"v0.9-pre-import"},
		},
		// One namespace's name is another's leading substring: "vault-v"
		// begins with "v". A sibling's tags are outside the namespace,
		// not debris inside it, and must not be named on a clean run.
		{
			name:   "a sibling namespace sharing the prefix is not debris",
			prefix: "v", tags: []string{"vault-v1.2.3", "vlatest", "vx1.0.0", "v1.0.0"},
			wantVersion: "1.0.0", wantTag: "v1.0.0",
		},
		{
			name:   "a version may begin with the last digit",
			prefix: "v", tags: []string{"v8.0.0", "v9.0.0"},
			wantVersion: "9.0.0", wantTag: "v9.0.0",
		},
		// The tag is REPORTED, not recomposed. edtf published its
		// extension under a per-crate scheme before the import, and the
		// build metadata a tag may carry is the case where the two
		// spellings could part company (stele#250).
		{
			name:   "the tag a version was read from travels with it",
			prefix: "edtf-postgres-v", tags: []string{"v1.2.3", "edtf-postgres-v1.2.3"},
			wantVersion: "1.2.3", wantTag: "edtf-postgres-v1.2.3",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := derive.LatestTag(tc.prefix, tc.tags)

			switch {
			case tc.wantVersion == "":
				if got.Version != nil {
					t.Errorf("Version = %s, want nil for an unreleased namespace", got.Version)
				}
			case got.Version == nil:
				t.Errorf("Version = nil, want %s", tc.wantVersion)
			case got.Version.String() != tc.wantVersion:
				t.Errorf("Version = %s, want %s", got.Version, tc.wantVersion)
			}

			// Empty exactly when there is no version: an unreleased
			// namespace has no tag to name, and naming one would be the
			// first release inventing its own predecessor.
			if got.Tag != tc.wantTag {
				t.Errorf("Tag = %q, want %q", got.Tag, tc.wantTag)
			}

			if len(got.Skipped) != len(tc.wantSkipped) {
				t.Fatalf("Skipped = %v, want %v", got.Skipped, tc.wantSkipped)
			}

			for i, want := range tc.wantSkipped {
				if got.Skipped[i] != want {
					t.Errorf("Skipped[%d] = %q, want %q", i, got.Skipped[i], want)
				}
			}
		})
	}
}

func TestNewRulesRefuses(t *testing.T) {
	for _, tc := range []struct {
		name          string
		minor, silent []string
		want          string
	}{
		{name: "empty type in minor", minor: []string{""}, want: "derive: an empty commit type cannot vote"},
		{name: "empty type in silent", silent: []string{""}, want: "derive: an empty commit type cannot vote"},
		{
			name: "type listed twice across lists", minor: []string{"feat"}, silent: []string{"feat"},
			want: `derive: commit type "feat" is listed twice`,
		},
		{
			name: "type listed twice in one list", minor: []string{"feat", "feat"},
			want: `derive: commit type "feat" is listed twice`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := derive.NewRules(tc.minor, tc.silent, false); err == nil || err.Error() != tc.want {
				t.Fatalf("NewRules() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDecideRefuses(t *testing.T) {
	candidate, err := semver.StrictNewVersion("1.2.0-rc.1")
	if err != nil {
		t.Fatalf("StrictNewVersion: %v", err)
	}

	for _, tc := range []struct {
		name  string
		rules derive.Rules
		base  *semver.Version
		want  string
	}{
		{
			name: "rules not built by NewRules", base: mustVersion(t, "1.0.0"),
			want: "derive: rules were not built by NewRules",
		},
		{
			name: "no base", rules: testRules(t, false),
			want: "derive: no base version to measure the range from",
		},
		// Also the one input where the library's IncPatch means "promote
		// the candidate" rather than "increment the patch": refusing it
		// keeps that ambiguity unreachable instead of resolved by accident.
		{
			name: "a prerelease base", rules: testRules(t, false), base: candidate,
			want: "derive: base 1.2.0-rc.1 is a prerelease; promote or pin it before deciding a bump",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.rules.Decide(derive.Base{Version: tc.base}, nil, nil); err == nil || err.Error() != tc.want {
				t.Errorf("Decide() = %v, want %q", err, tc.want)
			}
		})
	}
}

// A record that lost a line is a vote like a commit's, and the largest
// one there is: every rule after the vote treats the two alike.
func TestDecideTakesARecordsVote(t *testing.T) {
	kept := derive.Record{Path: "api/a.txt", Recorded: 3}
	lost := derive.Record{Path: "api/b.txt", Recorded: 3, Lost: 1}

	for _, tc := range []struct {
		name      string
		base      string
		records   []derive.Record
		declare   string
		requested derive.Bump
		applied   derive.Bump
		next      string
	}{
		{
			name: "a lost line is a major over a fix", base: "1.2.3", records: []derive.Record{lost, kept},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "2.0.0",
		},
		{
			name: "an added line votes nothing", base: "1.2.3",
			records:   []derive.Record{derive.CompareRecord("api/a.txt", []byte("one\n"), []byte("one\ntwo\n"))},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
		{
			name: "a lost line below 1.0.0 is absorbed into the minor", base: "0.4.2", records: []derive.Record{lost},
			requested: derive.BumpMajor, applied: derive.BumpMinor, next: "0.5.0",
		},
		{
			name: "a declared version reports the vote as requested", base: "1.2.3", records: []derive.Record{lost},
			declare: "1.3.0", requested: derive.BumpMajor, applied: derive.BumpMinor, next: "1.3.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testRules(t, true).Decide(baseAt(t, tc.base), parseAll(t, "fix: repair it"), tc.records)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}

			if tc.declare != "" {
				if got, err = got.Declare(mustVersion(t, tc.declare), nil); err != nil {
					t.Fatalf("Declare: %v", err)
				}
			}

			next, releases := got.Next()
			if !releases || next.String() != tc.next || got.Requested() != tc.requested || got.Applied() != tc.applied {
				t.Errorf("Decide() = %v (%v), requested %s, applied %s; want %s, %s, %s",
					next, releases, got.Requested(), got.Applied(), tc.next, tc.requested, tc.applied)
			}
		})
	}
}

// The range decides by its LARGEST change, whatever order the commits
// arrive in. Ordering the enum is what makes that a max rather than a
// precedence table, so the ordering is what these rows measure.
func TestDecideTakesTheLargestChange(t *testing.T) {
	for _, tc := range []struct {
		name      string
		base      string
		messages  []string
		requested derive.Bump
		applied   derive.Bump
		next      string
	}{
		{
			name: "nothing to release", base: "1.2.3",
			messages:  []string{"chore: tidy", "docs: fix a typo", "ci: bump an action"},
			requested: derive.BumpNone, applied: derive.BumpNone,
		},
		{
			name: "empty range", base: "1.2.3",
			requested: derive.BumpNone, applied: derive.BumpNone,
		},
		{
			name: "patch only", base: "1.2.3",
			messages:  []string{"fix: a thing", "chore: tidy"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
		{
			name: "a feature outvotes fixes regardless of order", base: "1.2.3",
			messages:  []string{"fix: a thing", "feat: a feature", "fix: another"},
			requested: derive.BumpMinor, applied: derive.BumpMinor, next: "1.3.0",
		},
		{
			name: "a feature first still outvotes later fixes", base: "1.2.3",
			messages:  []string{"feat: a feature", "fix: a thing"},
			requested: derive.BumpMinor, applied: derive.BumpMinor, next: "1.3.0",
		},
		{
			name: "a break outvotes everything", base: "1.2.3",
			messages:  []string{"feat: a feature", "fix!: a breaking fix", "fix: another"},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "2.0.0",
		},
		// §13 puts the marker on any type: a chore that removed a flag
		// is a breaking change whatever noun it chose.
		{
			name: "a breaking chore is still a break", base: "1.2.3",
			messages:  []string{"chore!: drop a flag"},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "2.0.0",
		},
		{
			name: "a breaking footer on a silent type outranks silence", base: "1.2.3",
			messages:  []string{"docs: rewrite the guide\n\nBREAKING CHANGE: the old flag is gone"},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "2.0.0",
		},
		// The deny-list default: a type nobody classified still ships.
		// A revert that repairs a live bug must not vanish.
		{
			name: "an unclassified type patches", base: "1.2.3",
			messages:  []string{"refactor: move a file"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
		{
			name: "a revert patches", base: "1.2.3",
			messages:  []string{"revert: undo the broken change"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
		{
			name: "a type invented tomorrow patches", base: "1.2.3",
			messages:  []string{"deps: bump a pin"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
		{
			name: "silent types beside a real change do not lower it", base: "1.2.3",
			messages:  []string{"docs: a typo", "perf: speed it up", "chore: tidy"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "1.2.4",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testRules(t, false).Decide(baseAt(t, tc.base), parseAll(t, tc.messages...), nil)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}

			if got.Requested() != tc.requested {
				t.Errorf("Requested() = %s, want %s", got.Requested(), tc.requested)
			}

			if got.Applied() != tc.applied {
				t.Errorf("Applied() = %s, want %s", got.Applied(), tc.applied)
			}

			if got.Base().String() != tc.base {
				t.Errorf("Base() = %s, want %s", got.Base(), tc.base)
			}

			next, releases := got.Next()
			if releases != (tc.next != "") {
				t.Fatalf("Next() releases = %v, want %v", releases, tc.next != "")
			}

			if releases && next.String() != tc.next {
				t.Errorf("Next() = %s, want %s", next, tc.next)
			}
		})
	}
}

// A base nobody received always releases: what it held is still to be
// carried. The rule adds a patch where the range asked for nothing, says
// the range asked for nothing, and leaves every vote as it was cast.
func TestDecideOverAnUnpublishedBase(t *testing.T) {
	for _, tc := range []struct {
		name      string
		message   string
		requested derive.Bump
		applied   derive.Bump
		next      string
	}{
		{
			name: "no vote is a patch nobody requested", message: "chore(canon): update the pin",
			requested: derive.BumpNone, applied: derive.BumpPatch, next: "0.28.1",
		},
		{
			name: "a patch stays a patch", message: "fix: repair it",
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "0.28.1",
		},
		{
			name: "a feature stays a minor", message: "feat: a thing",
			requested: derive.BumpMinor, applied: derive.BumpMinor, next: "0.29.0",
		},
		{
			name: "a break is still absorbed below 1.0.0", message: "chore!: drop a flag",
			requested: derive.BumpMajor, applied: derive.BumpMinor, next: "0.29.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := derive.Base{Version: mustVersion(t, "0.28.0"), Tag: "v0.28.0", Unpublished: true}

			got, err := testRules(t, true).Decide(base, parseAll(t, tc.message), nil)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}

			next, releases := got.Next()
			if !releases || next.String() != tc.next {
				t.Errorf("Next() = %s, %t; want %s", next, releases, tc.next)
			}

			if got.Requested() != tc.requested || got.Applied() != tc.applied || got.Declared() {
				t.Errorf("requested %s, applied %s, declared %t; want %s, %s, false",
					got.Requested(), got.Applied(), got.Declared(), tc.requested, tc.applied)
			}
		})
	}
}

// Which tags never published is the caller's statement, and every entry
// of it is judged, the ones that are not the base's included.
func TestMarkUnpublished(t *testing.T) {
	tags := []string{"v0.27.0", "v0.28.0", "core-v1.0.0"}

	for _, tc := range []struct {
		name   string
		base   derive.Base
		stated []string
		want   bool
		refuse string
	}{
		{name: "the base's tag", base: derive.LatestTag("v", tags), stated: []string{"v0.27.0", "v0.28.0"}, want: true},
		{name: "an earlier tag alone", base: derive.LatestTag("v", tags), stated: []string{"v0.27.0"}},
		{name: "none stated", base: derive.LatestTag("v", tags)},
		{name: "no base, and a tag of another line", stated: []string{"v0.28.0"}},
		{
			name: "no version tag", base: derive.LatestTag("v", tags), stated: []string{"v0.28.0", "nonsense"},
			refuse: `derive: tag "nonsense" is not in the "v" namespace`,
		},
		{
			name: "another component's tag", base: derive.LatestTag("v", tags), stated: []string{"core-v1.0.0"},
			refuse: `derive: tag "core-v1.0.0" is not in the "v" namespace`,
		},
		{
			name: "no such tag", base: derive.LatestTag("v", tags), stated: []string{"v9.9.9"},
			refuse: `derive: tag "v9.9.9" is not in this repository`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.base.MarkUnpublished("v", tc.stated, tags)
			if tc.refuse != "" {
				if err == nil || err.Error() != tc.refuse {
					t.Fatalf("MarkUnpublished() = %+v, %v; want %q", got, err, tc.refuse)
				}

				return
			}

			if err != nil || got.Unpublished != tc.want || got.Tag != tc.base.Tag {
				t.Errorf("MarkUnpublished() = %+v, %v; want the same base, unpublished %t", got, err, tc.want)
			}
		})
	}
}

// The zero-major rule: below 1.0.0 the major is not yet a compatibility
// promise, so a break raises the minor rather than declaring 1.0.0 by
// accident. Requested still reports the break — a changelog that reads
// Applied as the requested bump tells its reader nothing broke.
func TestZeroMajorRule(t *testing.T) {
	for _, tc := range []struct {
		name      string
		on        bool
		base      string
		messages  []string
		requested derive.Bump
		applied   derive.Bump
		next      string
	}{
		{
			name: "on: a break below 1.0.0 raises the minor", on: true, base: "0.4.2",
			messages:  []string{"feat!: change the shape"},
			requested: derive.BumpMajor, applied: derive.BumpMinor, next: "0.5.0",
		},
		{
			name: "on: a feature below 1.0.0 is unaffected", on: true, base: "0.4.2",
			messages:  []string{"feat: add a thing"},
			requested: derive.BumpMinor, applied: derive.BumpMinor, next: "0.5.0",
		},
		{
			name: "on: a fix below 1.0.0 is unaffected", on: true, base: "0.4.2",
			messages:  []string{"fix: a thing"},
			requested: derive.BumpPatch, applied: derive.BumpPatch, next: "0.4.3",
		},
		{
			name: "on: at 1.0.0 and above the rule does not apply", on: true, base: "1.0.0",
			messages:  []string{"feat!: change the shape"},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "2.0.0",
		},
		{
			name: "off: a break below 1.0.0 declares 1.0.0", on: false, base: "0.4.2",
			messages:  []string{"feat!: change the shape"},
			requested: derive.BumpMajor, applied: derive.BumpMajor, next: "1.0.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testRules(t, tc.on).Decide(baseAt(t, tc.base), parseAll(t, tc.messages...), nil)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}

			if got.Requested() != tc.requested {
				t.Errorf("Requested() = %s, want %s", got.Requested(), tc.requested)
			}

			if got.Applied() != tc.applied {
				t.Errorf("Applied() = %s, want %s", got.Applied(), tc.applied)
			}

			next, releases := got.Next()
			if !releases {
				t.Fatal("Next() released nothing")
			}

			if next.String() != tc.next {
				t.Errorf("Next() = %s, want %s", next, tc.next)
			}
		})
	}
}

func TestBumpString(t *testing.T) {
	for _, tc := range []struct {
		bump derive.Bump
		want string
	}{
		{derive.BumpNone, "none"},
		{derive.BumpPatch, "patch"},
		{derive.BumpMinor, "minor"},
		{derive.BumpMajor, "major"},
		{derive.Bump(99), "Bump(99)"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			if got := tc.bump.String(); got != tc.want {
				t.Errorf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The ordering is the contract: max() over these values is what makes
// "the largest change decides" true, so a reordering of the constants
// must fail here rather than silently change every version decision.
func TestBumpOrderingIsTheContract(t *testing.T) {
	ascending := []derive.Bump{derive.BumpNone, derive.BumpPatch, derive.BumpMinor, derive.BumpMajor}
	for i := 1; i < len(ascending); i++ {
		if ascending[i-1] >= ascending[i] {
			t.Errorf("%s is not ordered below %s", ascending[i-1], ascending[i])
		}
	}
}

// A project that has never released measures its first range from here,
// so the rules decide the first version rather than a constant asserting
// it. Fresh each call: a shared pointer could be mutated by any caller,
// and every project's first release would move together.
func TestUnreleased(t *testing.T) {
	first := derive.Unreleased()
	if first.String() != "0.0.0" {
		t.Errorf("Unreleased() = %s, want 0.0.0", first)
	}

	if second := derive.Unreleased(); second == first {
		t.Error("Unreleased() returned a shared pointer")
	}

	start := derive.Base{Version: derive.Unreleased()}

	got, err := testRules(t, true).Decide(start, parseAll(t, "feat: the first thing"), nil)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	next, releases := got.Next()
	if !releases || next.String() != "0.1.0" {
		t.Errorf("first release = %v/%v, want 0.1.0", next, releases)
	}
}

// versions parses a namespace's carried versions for the collision
// half of Declare's judgment.
func versions(t *testing.T, ss ...string) []*semver.Version {
	t.Helper()

	out := make([]*semver.Version, 0, len(ss))
	for _, s := range ss {
		out = append(out, mustVersion(t, s))
	}

	return out
}

// Declare is the caller declaring and the tool judging (stele#146).
// Every refusal is a row, because a refusal that does not fire is a
// published version overwritten or a namespace walked backwards —
// both discovered after the tag exists.
func TestDeclare(t *testing.T) {
	for _, tc := range []struct {
		name      string
		base      string
		commits   []string
		declare   string
		taken     []string
		want      string
		wantBump  derive.Bump
		wantReq   derive.Bump
		wantRefus string
	}{
		{
			name: "a major nothing broke, which is the whole point",
			base: "0.9.3", commits: []string{"fix: repair it"}, declare: "1.0.0",
			want: "1.0.0", wantBump: derive.BumpMajor, wantReq: derive.BumpPatch,
		},
		{
			name: "a product-line number the commits could never reach",
			base: "1.4.2", commits: []string{"feat: a thing"}, declare: "25.1.0",
			want: "25.1.0", wantBump: derive.BumpMajor, wantReq: derive.BumpMinor,
		},
		{
			name: "a range that voted for nothing still releases when a human declares",
			base: "0.9.3", commits: []string{"chore: tidy"}, declare: "1.0.0",
			want: "1.0.0", wantBump: derive.BumpMajor, wantReq: derive.BumpNone,
		},
		{
			name: "a declared patch is a patch",
			base: "1.4.2", commits: []string{"feat: a thing"}, declare: "1.4.3",
			want: "1.4.3", wantBump: derive.BumpPatch, wantReq: derive.BumpMinor,
		},
		{
			name: "the base itself is not an increase",
			base: "1.4.2", commits: []string{"fix: repair it"}, declare: "1.4.2",
			wantRefus: "derive: declared version 1.4.2 is not an increase over the derived base 1.4.2;" +
				" a declaration chooses the next release, never a published one",
		},
		{
			name: "a walk backwards is refused, naming the base",
			base: "1.4.2", commits: []string{"fix: repair it"}, declare: "1.0.0",
			wantRefus: "derive: declared version 1.0.0 is not an increase over the derived base 1.4.2;" +
				" a declaration chooses the next release, never a published one",
		},
		{
			// The maintenance branch: v2.0.0 is published on another
			// line, so it is above this base and the increase test alone
			// would mint a name twice.
			name: "a name the namespace already carries is refused",
			base: "1.4.2", commits: []string{"fix: repair it"}, declare: "2.0.0",
			taken: []string{"1.4.2", "2.0.0"},
			wantRefus: "derive: the namespace already carries 2.0.0 (derived base 1.4.2);" +
				" a released version is a name, and a name is taken once",
		},
		{
			name: "a prerelease of a taken version is its own name",
			base: "1.4.2", commits: []string{"fix: repair it"}, declare: "2.0.0-rc.1",
			taken: []string{"1.4.2", "2.0.0"},
			want:  "2.0.0-rc.1", wantBump: derive.BumpMajor, wantReq: derive.BumpPatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decided, err := testRules(t, true).Decide(baseAt(t, tc.base), parseAll(t, tc.commits...), nil)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}

			got, err := decided.Declare(mustVersion(t, tc.declare), versions(t, tc.taken...))

			if tc.wantRefus != "" {
				if err == nil || err.Error() != tc.wantRefus {
					t.Fatalf("Declare(%s) = %v, want %q", tc.declare, err, tc.wantRefus)
				}

				return
			}

			if err != nil {
				t.Fatalf("Declare(%s): %v", tc.declare, err)
			}

			next, releases := got.Next()
			switch {
			case !releases:
				t.Fatal("a declared version releases nothing")
			case next.String() != tc.want:
				t.Errorf("version = %s, want %s", next, tc.want)
			case !got.Declared():
				t.Error("Declared() is false after a declaration")
			case got.Applied() != tc.wantBump:
				t.Errorf("Applied() = %s, want %s — the bump describes what moved", got.Applied(), tc.wantBump)
			case got.Requested() != tc.wantReq:
				t.Errorf("Requested() = %s, want %s — the range still said what it said", got.Requested(), tc.wantReq)
			case got.Base().String() != tc.base:
				t.Errorf("Base() = %s, want the derived base %s", got.Base(), tc.base)
			}
		})
	}
}

// A decision that never derived a base, and a declaration of nothing:
// both are callers holding it wrong, and both refuse rather than
// reaching through a nil.
func TestDeclareRefusesWithoutInputs(t *testing.T) {
	var undecided derive.Decision

	want := "derive: no derived base to judge a declared version against"
	if _, err := undecided.Declare(mustVersion(t, "1.0.0"), nil); err == nil || err.Error() != want {
		t.Errorf("Declare() on no decision = %v, want %q", err, want)
	}

	decided, err := testRules(t, true).Decide(baseAt(t, "1.0.0"), parseAll(t, "fix: repair it"), nil)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	want = "derive: no version was declared"
	if _, err := decided.Declare(nil, nil); err == nil || err.Error() != want {
		t.Errorf("Declare(nil) = %v, want %q", err, want)
	}
}

// The derived decision reports declared=false: the state is a fact
// about how the number was reached, not a flag only the declaring path
// remembers to set.
func TestDerivedDecisionIsNotDeclared(t *testing.T) {
	decided, err := testRules(t, true).Decide(baseAt(t, "1.0.0"), parseAll(t, "feat: a thing"), nil)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	if decided.Declared() {
		t.Error("a derived decision reports as declared")
	}
}

// ReadNamespace is the one reading of a namespace: LatestTag folds it,
// and Declare compares against its versions. A second membership rule
// is how the two come to disagree about which tags are the namespace's.
func TestVersions(t *testing.T) {
	tags := []string{"v1.0.0", "v0.9-pre-import", "core-v2.0.0", "vault-v3.0.0", "v2.1.0", "v"}

	namespace := derive.ReadNamespace("v", tags)
	got, skipped := namespace.Versions(), namespace.Skipped

	// "core-v2.0.0" and "vault-v3.0.0" never claimed this namespace —
	// one namespace's name is routinely another's leading substring —
	// and a bare "v" names no version at all.
	if len(got) != 2 {
		t.Fatalf("Versions = %v, want the two v-namespace versions", got)
	}

	if len(skipped) != 1 || skipped[0] != "v0.9-pre-import" {
		t.Fatalf("skipped = %v, want only the unreadable claim", skipped)
	}

	base := derive.LatestTag("v", tags)
	if base.Version.String() != "2.1.0" {
		t.Errorf("LatestTag = %s, want the highest member of the same set", base.Version)
	}

	if len(base.Skipped) != len(skipped) {
		t.Errorf("LatestTag skipped %v, Versions skipped %v — one namespace, two answers", base.Skipped, skipped)
	}
}
