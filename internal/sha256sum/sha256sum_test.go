package sha256sum_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/sha256sum"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

// TestParse: every line is a record or the document is refused, by the
// line's position among the records.
func TestParse(t *testing.T) {
	t.Parallel()

	const refused = " is not a sha256sum record"

	for _, tt := range []struct {
		name, text string
		want       []sha256sum.Record
		refusal    string
	}{
		{name: "a text-mode record", text: hexA + "  app.tgz\n", want: []sha256sum.Record{{hexA, "app.tgz"}}},
		{name: "a binary-mode record", text: hexB + " *app.tgz\n", want: []sha256sum.Record{{hexB, "app.tgz"}}},
		{name: "a name holding a space", text: hexA + "  my app.tgz\n", want: []sha256sum.Record{{hexA, "my app.tgz"}}},
		{name: "a last line with no newline", text: hexA + "  app.tgz", want: []sha256sum.Record{{hexA, "app.tgz"}}},
		{
			name: "CRLF and blank lines", text: "\r\n" + hexA + "  a.tgz\r\n\n" + hexB + " *b.tgz\r\n",
			want: []sha256sum.Record{{hexA, "a.tgz"}, {hexB, "b.tgz"}},
		},
		{name: "nothing", text: ""},
		{name: "one space", text: hexA + " app.tgz\n", refusal: "line 1" + refused},
		{name: "a tab", text: hexA + "\tapp.tgz\n", refusal: "line 1" + refused},
		{name: "an uppercase digest", text: strings.ToUpper(hexA) + "  app.tgz\n", refusal: "line 1" + refused},
		{name: "63 hex characters", text: hexA[:63] + "  app.tgz\n", refusal: "line 1" + refused},
		{name: "65 hex characters", text: "a" + hexA + "  app.tgz\n", refusal: "line 1" + refused},
		{name: "an empty name", text: hexA + "  \n", refusal: "line 1" + refused},
		{name: "an escaped name", text: `\` + hexA + `  a\\b.tgz` + "\n", refusal: "line 1" + refused},
		{
			name: "a line after records and a blank line", text: hexA + "  a.tgz\n\n" + hexB + "  b.tgz\n$(curl evil)\n",
			refusal: "line 3" + refused,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := sha256sum.Parse(tt.text)
			if tt.refusal != "" {
				if got != nil || err == nil || err.Error() != tt.refusal {
					t.Fatalf("Parse = %v, %v, want %q", got, err, tt.refusal)
				}

				return
			}

			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("Parse = %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}

// TestRecordString: a record is written as sha256sum writes it, and what
// is written reads back as the record.
func TestRecordString(t *testing.T) {
	t.Parallel()

	r := sha256sum.Record{SHA256: hexA, Name: "my app.tgz"}

	line := r.String()
	if want := hexA + "  my app.tgz"; line != want {
		t.Fatalf("String = %q, want %q", line, want)
	}

	if got, err := sha256sum.Parse(line); err != nil || !slices.Equal(got, []sha256sum.Record{r}) {
		t.Fatalf("Parse(String()) = %v, %v, want %v", got, err, r)
	}
}

// FuzzParse: whatever a checksum file holds, a document that is read
// says the same thing when its records are written back.
func FuzzParse(f *testing.F) {
	f.Add(hexA + "  app.tgz\n" + hexB + " *my app.tgz\r\n\n")
	f.Add(`\` + hexA + `  a\\b.tgz`)
	f.Add("")

	f.Fuzz(func(t *testing.T, text string) {
		records, err := sha256sum.Parse(text)
		if err != nil {
			return
		}

		var written strings.Builder
		for _, r := range records {
			written.WriteString(r.String() + "\n")
		}

		again, err := sha256sum.Parse(written.String())
		if err != nil || !slices.Equal(again, records) {
			t.Fatalf("Parse(%q) = %v, %v, want %v", written.String(), again, err, records)
		}
	})
}
