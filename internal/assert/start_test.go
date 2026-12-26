package assert_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
)

// TestJudgedFrom: the one reading of a repository's declared start.
func TestJudgedFrom(t *testing.T) {
	t.Parallel()

	starts := assert.ReleaseStarts{"widget": "v1.10.0"}

	for _, tt := range []struct {
		name, repo, tag string
		want            bool
	}{
		{"no entry for the repository", "gadget", "v0.0.1", true},
		{"no entry, and a tag that is no version", "gadget", "nightly", true},
		{"a tag before the start", "widget", "v1.9.3", false},
		{"a prerelease of the start", "widget", "v1.10.0-rc.1", false},
		{"the start tag itself", "widget", "v1.10.0", true},
		{"a tag after the start", "widget", "v2.0.0", true},
		{"a tag spelled without the v", "widget", "1.9.3", false},
		{"a tag that is no version", "widget", "nightly", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := starts.Judged(tt.repo, tt.tag); got != tt.want {
				t.Errorf("Judged(%s, %s) = %t, want %t", tt.repo, tt.tag, got, tt.want)
			}
		})
	}

	if !(assert.ReleaseStarts{"widget": "soon"}).Judged("widget", "v1.0.0") {
		t.Error("a start that is no version excluded a release")
	}

	if !assert.ReleaseStarts(nil).Judged("widget", "v0.0.1") {
		t.Error("a policy declaring no start excluded a release")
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
