// When a repository's releases begin to be judged (stele#677): one
// declared start per repository, read here and nowhere else. A release
// before it is an exclusion in the population's sense: it produces no
// finding, no count and no cell. A release at or after it owes
// everything the policy declares, in the one shape this build reads.
//
// What the policy asks for changes over an organisation's life, and a
// published release does not. The start says from which release the two
// are held together, so an organisation that adds an obligation moves
// each start to the first release that carries it.

package assert

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Masterminds/semver/v3"
)

// ReleaseStarts maps a repository to the tag of its first judged
// release: the policy's releasesFrom. A repository it does not name is
// judged from its first release.
type ReleaseStarts map[string]string

// Judged reports whether one release, or release tag, is judged: it
// sits at or after its repository's start in version order. A tag that
// is no version cannot prove it is older, so it is judged. So is every
// tag of a repository with no start: an absent entry is no version.
func (s ReleaseStarts) Judged(repo, tag string) bool {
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
