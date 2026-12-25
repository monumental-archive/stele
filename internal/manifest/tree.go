// The tree: the directory the operator named, opened as an os.Root.
// Every read and write in this package goes through it, so a path that
// would leave the tree — by "..", or by a symlink — is refused by the
// call that would follow it, and no caller has a boundary to check.

package manifest

import (
	"cmp"
	"fmt"
	"os"

	"github.com/monumental-archive/stele/internal/rootdir"
)

// workingDir is the tree when the operator named none.
const workingDir = "."

// openTree opens the directory at root; "" is the working directory.
func openTree(root string) (*os.Root, error) {
	tree, err := os.OpenRoot(cmp.Or(root, workingDir))
	if err != nil {
		return nil, fmt.Errorf("opening the tree: %w", err)
	}

	return tree, nil
}

// readIn reads one file by its path inside the tree at root. A tree
// that is not there holds no files, so an absent tree and an absent
// file are one answer: both satisfy os.ErrNotExist.
func readIn(root, name string) ([]byte, error) {
	return rootdir.ReadFile(cmp.Or(root, workingDir), name)
}
