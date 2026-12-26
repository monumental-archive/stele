package assert_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
)

// TestJudgedFrom: the one definition every walk over releases asks. The
// pattern says which tags are release tags, and a repository's start
// bounds those.
func TestJudgedFrom(t *testing.T) {
	t.Parallel()

	var (
		versions = &assert.TagsPolicy{TagPattern: new("^v[0-9]")}
		nightly  = &assert.TagsPolicy{TagPattern: new("^(v[0-9]|nightly)")}
		starts   = assert.ReleaseStarts{"widget": "v1.10.0"}
	)

	for _, tt := range []struct {
		name      string
		tags      *assert.TagsPolicy
		starts    assert.ReleaseStarts
		repo, tag string
		want      bool
	}{
		{"no entry for the repository", nil, starts, "gadget", "v0.0.1", true},
		{"no entry, and a tag that is no version", nil, starts, "gadget", "nightly", true},
		{"a tag before the start", nil, starts, "widget", "v1.9.3", false},
		{"a prerelease of the start", nil, starts, "widget", "v1.10.0-rc.1", false},
		{"the start tag itself", nil, starts, "widget", "v1.10.0", true},
		{"a tag after the start", nil, starts, "widget", "v2.0.0", true},
		{"a tag spelled without the v", nil, starts, "widget", "1.9.3", false},
		{"a tag that is no version", nil, starts, "widget", "nightly", true},
		{"a start that is no version", nil, assert.ReleaseStarts{"widget": "soon"}, "widget", "v1.0.0", true},
		{"no start and no pattern declared", nil, nil, "widget", "v0.0.1", true},
		{"a tag no pattern bounds", nil, nil, "widget", "pkg-v1.0.0", true},
		{"a tag outside the pattern, with a start", versions, starts, "widget", "pkg-v2.0.0", false},
		{"a tag outside the pattern, without a start", versions, nil, "widget", "pkg-v2.0.0", false},
		{"a tag outside the pattern and before the start", versions, starts, "widget", "1.9.3", false},
		{"a tag the pattern selects, before the start", versions, starts, "widget", "v1.9.3", false},
		{"a tag the pattern selects, at the start", versions, starts, "widget", "v1.10.0", true},
		{"a tag the pattern selects that is no version", nightly, starts, "widget", "nightly", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pol := &assert.Policy{Tags: tt.tags, ReleasesFrom: tt.starts}
			if got := pol.ReleaseTags().Judged(tt.repo, tt.tag); got != tt.want {
				t.Errorf("Judged(%s, %s) = %t, want %t", tt.repo, tt.tag, got, tt.want)
			}
		})
	}
}

// TestStartThatIsNoVersion: a start that could exclude nothing is
// refused where the policy loads, naming the repository.
func TestStartThatIsNoVersion(t *testing.T) {
	t.Parallel()

	const want = `releasesFrom[widget] "soon" is not a release version: `

	if _, err := loadPolicy(startingAt("soon")); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Load = %v, want the refusal %q", err, want)
	}
}
