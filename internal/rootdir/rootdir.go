// Package rootdir reads one file inside a directory somebody named.
//
// The directory is opened as an os.Root, so a name that would leave it
// — by "..", or by a symlink — is refused by the call that would follow
// it, and no caller has a boundary to check. It is for a single read: a
// caller with several files to read or write under one directory opens
// the os.Root itself, once, and closes it once.
package rootdir

import (
	"errors"
	"fmt"
	"os"
)

// ReadFile reads the file name inside dir. A directory that is not
// there holds no files, so an absent directory and an absent file are
// one answer: both satisfy os.ErrNotExist.
func ReadFile(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}

	data, err := root.ReadFile(name)
	if err = errors.Join(err, root.Close()); err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}

	return data, nil
}
