package population

import (
	"context"

	"github.com/monumental-archive/stele/internal/gh"
)

// Resolve enumerates a walk's population once, through the
// one component allowed to enumerate one (stele#153). The forge is
// asked for its listing here and nowhere else: a forge that
// cannot list an organisation can still serve a single-repository
// scope, and saying so by name beats a walk that quietly covers
// nothing.
func Resolve(
	ctx context.Context, scope Scope, forge gh.Forge, d *Declaration,
) (*Set, error) {
	lister, ok := forge.(gh.RepoLister)
	if !ok {
		// Not an error here: a single-repository scope needs no
		// listing at all, and the population says so by name when one
		// is actually required.
		return scope.Resolve(ctx, nil, d)
	}

	return scope.Resolve(ctx, lister, d)
}
