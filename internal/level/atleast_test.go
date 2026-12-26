package level_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/report"
)

// sealed is what a reader of a level report sees of a minimum.
type sealed struct {
	Verdict    report.Verdict `json:"verdict"`
	Population struct {
		Size   int    `json:"size"`
		Detail string `json:"detail"`
	} `json:"population"`
	Facts    []report.Fact    `json:"facts"`
	Findings []report.Finding `json:"findings"`
}

// read decodes the one document a judgment encodes.
func read(t *testing.T, a *level.Assessment) *sealed {
	t.Helper()

	var buf bytes.Buffer
	if err := a.Report().Encode(&buf); err != nil {
		t.Fatalf("Encode = %v", err)
	}

	doc, err := jsonx.DecodeForeign[sealed](buf.Bytes())
	if err != nil {
		t.Fatalf("%v in %s", err, buf.String())
	}

	return doc
}

// fact is the value of the fact of that name, "" where there is none.
func (s *sealed) fact(name string) string {
	for _, f := range s.Facts {
		if f.Name == name {
			return f.Value
		}
	}

	return ""
}

// TestAtLeast: a minimum adds a finding or a could-not-judge, and never
// moves the level the same ladder has without one.
func TestAtLeast(t *testing.T) {
	t.Parallel()

	const three = "at least SLSA_BUILD_LEVEL_3"

	for _, tt := range []struct {
		name    string
		track   level.Track
		build   func(*level.Ladder)
		minimum int
		want    report.Verdict
		finding *report.Finding
		asked   string
		unseen  string
	}{
		{
			name: "above the minimum", track: level.TrackBuild, minimum: 1, want: report.VerdictPass,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Hold(2, "r"); l.Refute(3, "tenant code") },
			asked: "at least SLSA_BUILD_LEVEL_1",
		},
		{
			name: "at the minimum, blind above it", track: level.TrackBuild, minimum: 2, want: report.VerdictPass,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Hold(2, "r"); l.Blind(3, "unread") },
			asked: "at least SLSA_BUILD_LEVEL_2",
		},
		{
			name: "refuted at the minimum", track: level.TrackBuild, minimum: 3, want: report.VerdictFail,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Hold(2, "r"); l.Refute(3, "tenant code") },
			asked: three,
			finding: &report.Finding{
				Subject: "acme/widget", Assertion: "at-least", Expected: three, Actual: "SLSA_BUILD_LEVEL_2",
				Detail: "level 3 does not hold: tenant code",
			},
		},
		{
			name: "refuted below the minimum, above a rung nobody saw", track: level.TrackBuild, minimum: 3,
			build: func(l *level.Ladder) { l.Blind(1, "unread"); l.Refute(2, "a workstation"); l.Blind(3, "unread") },
			want:  report.VerdictFail, asked: three,
			finding: &report.Finding{
				Subject: "acme/widget", Assertion: "at-least", Expected: three, Actual: "SLSA_BUILD_LEVEL_0",
				Detail: "level 2 does not hold: a workstation",
			},
		},
		{
			name: "undetermined at the minimum", track: level.TrackBuild, minimum: 3, want: report.VerdictCannotJudge,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Hold(2, "r"); l.Blind(3, "unread") },
			asked: three, unseen: "level 3: unread",
		},
		{
			name: "undetermined at the minimum, refuted above it", track: level.TrackBuild, minimum: 2,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Blind(2, "unread"); l.Refute(3, "tenant code") },
			want:  report.VerdictCannotJudge, asked: "at least SLSA_BUILD_LEVEL_2", unseen: "level 2: unread",
		},
		{
			name: "nothing asked at the minimum, and nothing unseen", track: level.TrackBuild, minimum: 2,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Unclaimed(2, "no obligation"); l.Hold(3, "r") },
			want:  report.VerdictFail, asked: "at least SLSA_BUILD_LEVEL_2",
			finding: &report.Finding{
				Subject: "acme/widget", Assertion: "at-least", Expected: "at least SLSA_BUILD_LEVEL_2",
				Actual: "SLSA_BUILD_LEVEL_1", Detail: "level 2 does not hold: no obligation",
			},
		},
		{
			name: "nothing asked below the minimum, and undetermined at it", track: level.TrackBuild, minimum: 3,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Unclaimed(2, "no obligation"); l.Blind(3, "unread") },
			want:  report.VerdictCannotJudge, asked: three, unseen: "level 3: unread",
		},
		{
			name: "refuted twice", track: level.TrackBuild, minimum: 3, want: report.VerdictFail,
			build: func(l *level.Ladder) { l.Hold(1, "r"); l.Refute(2, "the first"); l.Refute(3, "the second") },
			asked: three,
			finding: &report.Finding{
				Subject: "acme/widget", Assertion: "at-least", Expected: three, Actual: "SLSA_BUILD_LEVEL_1",
				Detail: "level 2 does not hold: the first",
			},
		},
		{
			name: "the draft track", track: level.TrackDependency, minimum: 1, want: report.VerdictFail,
			build: func(l *level.Ladder) { l.Refute(1, "no inventory") },
			asked: "at least SLSA_DEPENDENCY_LEVEL_1",
			finding: &report.Finding{
				Subject: "acme/widget", Assertion: "at-least", Expected: "at least SLSA_DEPENDENCY_LEVEL_1",
				Actual: "SLSA_DEPENDENCY_LEVEL_0",
				Detail: "level 1 does not hold: no inventory; the dependency track is a draft, which SLSA v1.2 does not approve",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lad := level.NewLadder(tt.track)
			tt.build(lad)

			plain := level.Seal(tt.track, lad, &level.Inputs{
				Subject: "acme/widget", InScope: 1, Determined: 1, PopulationDetail: "subjects", Now: epoch,
			})
			held := plain.AtLeast(tt.minimum)
			got, without := read(t, held), read(t, plain)

			var findings []report.Finding
			if tt.finding != nil {
				findings = []report.Finding{*tt.finding}
			}

			if got.Verdict != tt.want || !slices.Equal(got.Findings, findings) {
				t.Errorf("sealed %s with %+v, want %s with %+v", got.Verdict, got.Findings, tt.want, findings)
			}

			if got.fact("atLeast") != tt.asked || got.fact("atLeastUnseen") != tt.unseen {
				t.Errorf("facts = %+v, want %q asked and %q unseen", got.Facts, tt.asked, tt.unseen)
			}

			if want := "subjects up to " + tt.track.Level(tt.minimum); got.Population.Detail != want {
				t.Errorf("the population is %q, want %q", got.Population.Detail, want)
			}

			if got.fact("level") != without.fact("level") || held.Shield() != plain.Shield() {
				t.Errorf("the minimum moved the level from %s to %s", without.fact("level"), got.fact("level"))
			}

			if without.fact("atLeast") != "" {
				t.Error("a run that asked nothing says it did")
			}
		})
	}
}

// TestShortfalls: every requirement above the level that did not hold,
// each with the specification's sentence, and none at the top.
func TestShortfalls(t *testing.T) {
	t.Parallel()

	tenant := buildEvidence()
	tenant.SignerRunsTenantCode = func(string, string) (bool, error) { return true, nil }

	whole := buildEvidence()
	if got := level.Assess(level.TrackBuild, whole).Shortfalls(); got != nil {
		t.Errorf("a track at its top falls short of %+v", got)
	}

	one := level.Assess(level.TrackBuild, tenant).Shortfalls()
	if len(one) != 1 {
		t.Fatalf("shortfalls = %+v, want the one refuted requirement", one)
	}

	s := one[0]
	if s.Subject != tenant.Owner+"/"+tenant.Repo || s.Requirement.ID != "build/unforgeable" ||
		s.Requirement.Level != 3 || s.Determination != level.Refuted || s.Reason == "" ||
		!strings.Contains(s.Requirement.Text, "forgery by tenants") {
		t.Errorf("shortfall = %+v, want build/unforgeable refuted, with its reason and its sentence", s)
	}

	fold := level.AssessPopulation(level.TrackBuild, []*level.Evidence{whole, tenant}, nil, epoch)
	if got := fold.Shortfalls(); !slices.Equal(got, one) {
		t.Errorf("a population's shortfalls = %+v, want its member's %+v", got, one)
	}
}

// TestSubjectNamesTheBranchMeasured: the one track that measures a branch
// says which, and no other names one.
func TestSubjectNamesTheBranchMeasured(t *testing.T) {
	t.Parallel()

	ev := buildEvidence()
	if got := level.Assess(level.TrackBuild, ev).Subject(); got != "acme/widget" {
		t.Errorf("subject = %q, want the repository", got)
	}

	ev.Ref = "refs/heads/trunk"
	if got := level.Assess(level.TrackSource, ev).Subject(); got != "acme/widget@refs/heads/trunk" {
		t.Errorf("subject = %q, want the repository and its branch", got)
	}
}

// TestRungReasonsCountTheirRequirements: what each rung says of its
// requirements, and in which order a report lists them.
func TestRungReasonsCountTheirRequirements(t *testing.T) {
	t.Parallel()

	ev := buildEvidence()
	ev.Subjects[0].Verified = false
	ev.Subjects[0].Cert.BuildSignerDigest = ""

	a := level.Assess(level.TrackBuild, ev)

	var reasons, listed []string
	for _, r := range a.Rungs() {
		reasons = append(reasons, r.Reason)
	}

	for _, f := range read(t, a).Facts {
		if strings.HasPrefix(f.Name, "build/") {
			listed = append(listed, f.Name)
		}
	}

	if want := []string{
		"0/2 requirement(s) established; contradicted: [build/provenance-distributed build/provenance-exists]",
		"1/2 requirement(s) established; contradicted: [build/provenance-authentic]",
		"2/3 requirement(s) established; unevaluated: [build/unforgeable]",
	}; !slices.Equal(reasons, want) {
		t.Errorf("the rungs say %q, want %q", reasons, want)
	}

	if want := []string{
		"build/provenance-distributed", "build/provenance-exists", "build/hosted", "build/provenance-authentic",
		"build/external-parameters-complete", "build/isolated", "build/unforgeable",
	}; !slices.Equal(listed, want) {
		t.Errorf("the report lists %q, want %q", listed, want)
	}
}

// TestAPopulationNamesItsWeakest: the first of the lowest, wherever it
// stands, and no other fact is before it but the shared ones.
func TestAPopulationNamesItsWeakest(t *testing.T) {
	t.Parallel()

	member := func(name string, verified bool) *level.Evidence {
		ev := buildEvidence()
		ev.Repo, ev.Subjects[0].Verified = name, verified

		return ev
	}

	fold := read(t, level.AssessPopulation(level.TrackBuild, []*level.Evidence{
		member("whole", true), member("low", false), member("lower", false), member("other", true),
	}, nil, epoch))
	if got := fold.fact("weakest"); got != "acme/low" {
		t.Errorf("weakest = %q, want acme/low", got)
	}
}
