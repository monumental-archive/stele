// Package sha256sum reads and writes the checksum file sha256sum
// writes. It is the module's one answer to what a checksum file is: a
// release's own, a build's manifest and a signer's subject list are all
// this one format.
package sha256sum

import (
	"fmt"
	"regexp"
	"strings"
)

// Record is one line of a checksum file: a file's sha256, lowercase
// hex, and the name it was hashed under.
type Record struct {
	SHA256 string
	Name   string
}

// String renders the record as sha256sum writes it in text mode.
func (r Record) String() string { return r.SHA256 + "  " + r.Name }

// recordForm is the line sha256sum writes: the digest, a space, the
// mode (a space for text, * for binary) and the name, which is the rest
// of the line. The line it writes for a name holding a backslash or a
// newline opens with a backslash and is not one of these: no forge's
// asset can carry such a name.
var recordForm = regexp.MustCompile(`^([0-9a-f]{64}) [ *](.+)$`)

// Parse reads a checksum file. Blank lines are skipped and a CR before
// the newline is tolerated. Any other line that is not a record refuses
// the document, by its position among the records and never by its text,
// which is whoever wrote the file's.
func Parse(text string) ([]Record, error) {
	var records []Record

	for raw := range strings.Lines(text) {
		line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		if line == "" {
			continue
		}

		m := recordForm.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %d is not a sha256sum record", len(records)+1)
		}

		records = append(records, Record{SHA256: m[1], Name: m[2]})
	}

	return records, nil
}
