package chaintest_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/chain/chaintest"
)

// TestLine: the revisions named are the line, newest first, and the
// notes are the ledger, one off the line included.
func TestLine(t *testing.T) {
	t.Parallel()

	notes := map[string][]byte{"tip": []byte("t"), "off": []byte("o"), "root": []byte("r")}

	for _, tt := range []struct {
		name  string
		older []string
		want  map[string]string
	}{
		{name: "one revision", want: map[string]string{"tip": ""}},
		{
			name:  "three revisions",
			older: []string{"middle", "root"},
			want:  map[string]string{"tip": "middle", "middle": "root", "root": ""},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h, err := chaintest.Line(notes, "tip", tt.older...)
			if err != nil {
				t.Fatalf("Line = %v", err)
			}

			if h.Start() != "tip" {
				t.Errorf("Start = %q, want the first revision named", h.Start())
			}

			for rev, want := range tt.want {
				if got, perr := h.Parent(rev); perr != nil || got != want {
					t.Errorf("Parent(%s) = %q, %v, want %q", rev, got, perr, want)
				}
			}

			if got, perr := h.Parent("off"); perr == nil {
				t.Errorf("Parent(off) = %q, want a refusal: a note is no place on the line", got)
			}

			if got, want := h.Noted(), []string{"off", "root", "tip"}; !slices.Equal(got, want) {
				t.Errorf("Noted = %v, want %v", got, want)
			}

			for rev, want := range notes {
				if got := h.Note(rev); !bytes.Equal(got, want) {
					t.Errorf("Note(%s) = %q, want %q", rev, got, want)
				}
			}
		})
	}
}
