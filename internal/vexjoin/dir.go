package vexjoin

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// ReadDir parses every committed OpenVEX document in the directory.
// An empty or absent directory decides NOTHING (the package's law); a
// malformed statement refuses, because a reviewed decision that parses
// as nothing decides nothing silently. The error names no command and
// no flag: each caller refuses in its own name.
func ReadDir(dir string) (*Decisions, error) {
	decisions := &Decisions{}

	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return decisions, nil
	}

	if err == nil {
		entries, lerr := fs.ReadDir(root.FS(), ".")
		err = errors.Join(lerr, parseEntries(root, entries, decisions), root.Close())
	}

	if err != nil {
		return nil, err
	}

	return decisions, nil
}

// parseEntries parses every decision among a directory's entries into
// decisions, up to the first that will not read.
func parseEntries(root *os.Root, entries []fs.DirEntry, decisions *Decisions) error {
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".openvex.json") {
			continue
		}

		doc, err := root.ReadFile(e.Name())
		if err == nil {
			err = Parse(decisions, doc, e.Name())
		}

		if err != nil {
			return err
		}
	}

	return nil
}
