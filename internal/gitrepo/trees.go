// What a revision's tree holds (stele#665): which paths two trees
// disagree on, and one file's bytes at a revision. A release measured
// against the one before it asks both, and git answers both from the
// object store, so neither needs a checkout.
//
// The matcher is git's: a pathspec's own rules decide which paths a
// caller's pattern names, never a second reading of the pattern here.
// `diff-tree` and not `ls-tree`, which refuses a glob ("pathspec magic
// not supported by this command", git 2.50.1). -z on every read: without
// it git quotes a name outside ASCII, and a read at the quoted name finds
// nothing.

package gitrepo

import (
	"context"
	"fmt"
	"strings"
)

// PathsBetween lists the paths under pathspecs on which the trees of two
// revisions disagree, in path order and from the repository's root: every
// path one of them holds and the other does not, or holds as something
// else, a file replaced by a symlink included. An empty `from` is the
// empty tree, so the answer is every path `to` holds.
//
// A rename is a path gone and a path come: following one would say that a
// path still stands where it does not.
func (r *Repo) PathsBetween(ctx context.Context, from, to string, pathspecs ...string) ([]string, error) {
	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if from == "" {
		empty, err := r.emptyTree(ctx)
		if err != nil {
			return nil, err
		}

		from = empty
	}

	out, err := r.diffTree(ctx, "--name-only", from, to, pathspecs...)
	if err != nil {
		return nil, err
	}

	// No path is empty, so the paths are what stands between the NULs.
	//mutants:equivalent conditional_binary 68 == <= no rune is negative
	return strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 }), nil
}

// FileAt reads one file as rev's tree holds it. path is from the
// repository's root and is read literally. found is false when the tree
// has no regular file there: nothing at all, or a directory, a symlink or
// a submodule, whose object is not a file's contents. A revision git does
// not know is an error, never an absence.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (r *Repo) FileAt(ctx context.Context, rev, path string) ([]byte, bool, error) {
	empty, err := r.emptyTree(ctx)
	if err != nil {
		return nil, false, err
	}

	out, err := r.diffTree(ctx, "--raw", empty, rev, ":(top,literal)"+path)
	if err != nil {
		return nil, false, err
	}

	// One entry is ":<old mode> <mode> <old object> <object> A" and the
	// path, each ended by a NUL. Asked for a directory, git answers with
	// the files beneath it: the path says whether this is the one asked
	// for, and the mode whether it is a regular file.
	entry, name, _ := strings.Cut(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if name != path {
		return nil, false, nil
	}

	const mode, object = 1, 3

	columns := strings.Fields(entry)
	if !strings.HasPrefix(columns[mode], "100") {
		return nil, false, nil
	}

	content, err := r.git(ctx, "cat-file", "blob", columns[object])
	if err != nil {
		return nil, false, fmt.Errorf("gitrepo: %s at %s: %w", path, rev, err)
	}

	return content, true, nil
}

// diffTree compares two trees path by path, in the format asked for.
func (r *Repo) diffTree(ctx context.Context, format, from, to string, pathspecs ...string) ([]byte, error) {
	args := []string{"diff-tree", "-r", "--no-renames", "--no-abbrev", "-z", format, from, to, "--"}

	out, err := r.git(ctx, append(args, pathspecs...)...)
	if err != nil {
		return nil, fmt.Errorf("gitrepo: comparing the trees of %s and %s: %w", from, to, err)
	}

	return out, nil
}

// emptyTree names the tree that holds nothing, in the repository's own
// object format. git knows it without its being stored.
func (r *Repo) emptyTree(ctx context.Context) (string, error) {
	out, err := r.gitIn(ctx, []byte{}, "hash-object", "-t", "tree", "--stdin")
	if err != nil {
		return "", fmt.Errorf("gitrepo: naming the empty tree: %w", err)
	}

	return strings.TrimSpace(string(out)), nil
}
