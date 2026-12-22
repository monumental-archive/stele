// The tree: the directory the operator named, opened as an os.Root.
// Every read and write in this package goes through it, so a path that
// would leave the tree — by "..", or by a symlink — is refused by the
// call that would follow it, and no caller has a boundary to check.

package manifest

import (
	"fmt"
	"os"
)

// openTree opens the directory at root; "" is the working directory.
func openTree(root string) (*os.Root, error) {
	if root == "" {
		root = "."
	}

	tree, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("opening the tree: %w", err)
	}

	return tree, nil
}

// readIn reads one file by its path inside the tree at root. A tree
// that is not there holds no files, so an absent tree and an absent
// file are one answer: both satisfy os.ErrNotExist.
func readIn(root, name string) ([]byte, error) {
	tree, err := openTree(root)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	defer tree.Close() //nolint:errcheck // read-only close

	data, err := tree.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}

	return data, nil
}
