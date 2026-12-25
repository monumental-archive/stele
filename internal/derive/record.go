// Compatibility records: tracked files in which a repository writes what
// it promises, one promise a line (stele#665). An API listing, a schema
// dump and a file of recorded outputs are all one. A commit claims what
// it broke; a record shows it, so a release that loses one of its lines
// is a break whatever its commits were typed for.
//
// A record is read as lines and never parsed. Which files are records,
// and how one lays a promise out on a line, is the repository's to say.

package derive

import "strings"

// Record is one compatibility record measured between two releases: how
// many lines the last release recorded, and how many of those the next
// one no longer holds.
type Record struct {
	Path     string `json:"path"`
	Recorded int    `json:"recorded"`
	Lost     int    `json:"lost"`
}

// CompareRecord measures the record at path: what the base release
// recorded in it against what stands there now, nil where nothing does.
//
// The comparison is of sets of lines. Order promises nothing, and nor
// does a line added: what a new one means is the commit's to say. A
// changed line is the old one lost.
func CompareRecord(path string, base, now []byte) Record {
	recorded, standing := recordLines(base), recordLines(now)
	record := Record{Path: path, Recorded: len(recorded)}

	for line := range recorded {
		if !standing[line] {
			record.Lost++
		}
	}

	return record
}

// recordLines is the set of lines a record holds. How a line ends is not
// part of it, and an empty one is no promise.
func recordLines(content []byte) map[string]bool {
	lines := make(map[string]bool)

	for line := range strings.FieldsFuncSeq(string(content), func(r rune) bool { return r == '\n' || r == '\r' }) {
		lines[line] = true
	}

	return lines
}

// broken reports whether the record lost a line.
func (r *Record) broken() bool {
	//mutants:equivalent conditional_binary 9 > != no fewer than none is lost
	return r.Lost > 0
}
