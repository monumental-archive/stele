// The compatibility records a release is measured against (stele#665):
// the files a repository declares with --compat-record, read at the last
// release and at the ref being released. What a line lost means is
// internal/derive's; here is which files are read, and where from.

package cli

import (
	"context"
	"slices"

	"github.com/monumental-archive/stele/internal/derive"
)

// readRecords measures every record the base release holds under the
// declared pathspecs, in path order. It is nil where none is declared,
// and empty where the declaration matches nothing or nothing has been
// released: a caller that asked is told so.
func readRecords(ctx context.Context, history deriveHistory, from string, da *deriveArgs) ([]derive.Record, error) {
	//mutants:equivalent conditional_binary 5 == <= no length is negative
	if len(da.records) == 0 {
		return nil, nil
	}

	records := []derive.Record{}

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if from == "" {
		return records, nil
	}

	held, err := history.PathsBetween(ctx, "", from, da.records...)
	if err != nil {
		return nil, err
	}

	changed, err := history.PathsBetween(ctx, from, da.ref, da.records...)
	if err != nil {
		return nil, err
	}

	for _, path := range held {
		recorded, found, err := history.FileAt(ctx, from, path)
		if err != nil {
			return nil, err
		}

		// What the base holds here is no file (a symlink, a submodule),
		// so it recorded no line.
		if !found {
			continue
		}

		// A path no longer held, or held as something other than a file,
		// holds no line.
		now := recorded

		//mutants:equivalent branch_condition 3 slices.Contains(changed,\spath) true an unchanged file reads the same
		if slices.Contains(changed, path) {
			if now, _, err = history.FileAt(ctx, da.ref, path); err != nil {
				return nil, err
			}
		}

		records = append(records, derive.CompareRecord(path, recorded, now))
	}

	return records, nil
}
