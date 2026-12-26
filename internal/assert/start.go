// Which releases are judged (stele#677): the one definition of a
// release tag, and one declared start per repository, read here and
// nowhere else. A tag tags.tagPattern does not select is no release
// tag. A release before its repository's start is an exclusion in the
// population's sense: it produces no finding, no count and no cell. A
// release at or after it owes everything the policy declares, in the
// one shape this build reads.
//
// What the policy asks for changes over an organisation's life, and a
// published release does not. The start says from which release the two
// are held together, so an organisation that adds an obligation moves
// each start to the first release that carries it.

package assert

import (
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/Masterminds/semver/v3"
)

// ReleaseStarts maps a repository to the tag of its first judged
// release: the policy's releasesFrom. A repository it does not name is
// judged from its first release.
type ReleaseStarts map[string]string

// reached reports whether a release tag sits at or after its
// repository's start in version order. A tag that is no version cannot
// prove it is older, so it does. So does every tag of a repository with
// no start: an absent entry is no version.
func (s ReleaseStarts) reached(repo, tag string) bool {
	version, terr := semver.NewVersion(tag)
	start, serr := semver.NewVersion(s[repo])

	return terr != nil || serr != nil || !version.LessThan(start)
}

// clause names the declaration an exclusion count came from. Zero
// excluded means "the start is the first tag" and "no start bounds this
// listing at all", which are different claims about the same number.
func (s ReleaseStarts) clause(repo string) string {
	if start, bounded := s[repo]; bounded {
		return "before its start " + start
	}

	return "(releasesFrom declares no start)"
}

// validate refuses a start that is no version: it could exclude
// nothing, and would read as a declaration that did.
func (s ReleaseStarts) validate() error {
	for _, repo := range slices.Sorted(maps.Keys(s)) {
		if _, err := semver.NewVersion(s[repo]); err != nil {
			return fmt.Errorf("releasesFrom[%s] %q is not a release version: %w", repo, s[repo], err)
		}
	}

	return nil
}

// ReleaseTags answers, for every walk over releases or release tags,
// which tags are release tags and which of those are judged. A judged
// tag is always a release tag.
type ReleaseTags struct {
	// pattern is tags.tagPattern, nil where the policy declares no tags
	// section: it then states no pattern, and every tag is a release
	// tag.
	pattern *regexp.Regexp
	starts  ReleaseStarts
}

// ReleaseTags builds the definition from a policy that has loaded:
// Validate has proven the pattern compiles.
func (p *Policy) ReleaseTags() ReleaseTags {
	r := ReleaseTags{starts: p.ReleasesFrom}
	if p.Tags != nil {
		r.pattern = regexp.MustCompile(*p.Tags.TagPattern)
	}

	return r
}

// Selects reports whether a tag is a release tag.
func (r ReleaseTags) Selects(tag string) bool {
	return r.pattern == nil || r.pattern.MatchString(tag)
}

// Judged reports whether one release, or release tag, is judged: a
// release tag at or after its repository's start.
func (r ReleaseTags) Judged(repo, tag string) bool {
	return r.Selects(tag) && r.starts.reached(repo, tag)
}

// Published is how a walk over published releases reads one
// repository's listing: it picks the judged ones, in listing order, and
// logs under the walk's name how many the pattern left out. The count
// is logged when it is zero too, and not at all where the policy
// declares no pattern, which are different claims about a listing.
func (r ReleaseTags) Published(walk string, log Logf) func(repo string, published []string) []string {
	return func(repo string, published []string) []string {
		var judged []string

		outside := 0

		for _, tag := range published {
			switch {
			case !r.Selects(tag):
				outside++
			case r.starts.reached(repo, tag):
				judged = append(judged, tag)
			}
		}

		if r.pattern != nil {
			log("%s: %s: %d published release(s) outside tags.tagPattern, not judged", walk, repo, outside)
		}

		return judged
	}
}
