package chain_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
)

const (
	histRoot = "1111111111111111111111111111111111111111"
	histTip  = "2222222222222222222222222222222222222222"
	histSide = "3333333333333333333333333333333333333333"
)

// twoOnTheLine is histTip then histRoot, noted out of revision order,
// with a note off the line between them.
func twoOnTheLine(t *testing.T) *chain.History {
	t.Helper()

	h, err := chain.NewHistory(histTip, map[string]string{histTip: histRoot, histRoot: ""}, []chain.Noted{
		{Rev: histTip, Note: []byte("tip")},
		{Rev: histSide, Note: []byte("side")},
		{Rev: histRoot, Note: []byte("root")},
	})
	if err != nil {
		t.Fatalf("NewHistory = %v", err)
	}

	return h
}

// assertLedger requires a history to list exactly these notes, in this
// order, with these bytes.
func assertLedger(t *testing.T, h *chain.History, want ...chain.Noted) {
	t.Helper()

	revs := make([]string, 0, len(want))
	for _, n := range want {
		revs = append(revs, n.Rev)

		if got := h.Note(n.Rev); !bytes.Equal(got, n.Note) {
			t.Errorf("Note(%s) = %q, want %q", n.Rev, got, n.Note)
		}
	}

	if got := h.Noted(); !slices.Equal(got, revs) {
		t.Errorf("Noted = %v, want %v", got, revs)
	}
}

func TestNewHistory(t *testing.T) {
	t.Parallel()

	t.Run("a line with notes", func(t *testing.T) {
		t.Parallel()

		h := twoOnTheLine(t)

		if h.Start() != histTip {
			t.Errorf("Start = %s, want %s", h.Start(), histTip)
		}

		for rev, want := range map[string]string{histTip: histRoot, histRoot: ""} {
			if got, err := h.Parent(rev); err != nil || got != want {
				t.Errorf("Parent(%s) = %q, %v, want %q", rev, got, err, want)
			}
		}

		assertLedger(t, h,
			chain.Noted{Rev: histTip, Note: []byte("tip")},
			chain.Noted{Rev: histSide, Note: []byte("side")},
			chain.Noted{Rev: histRoot, Note: []byte("root")})

		if got := h.Note(revHex); got != nil {
			t.Errorf("Note(%s) = %q, want nil: it carries none", revHex, got)
		}
	})

	t.Run("a start off the line", func(t *testing.T) {
		t.Parallel()

		want := `chain: a history cannot start at "` + histSide + `": it is not on the first-parent line given`

		h, err := chain.NewHistory(histSide, map[string]string{histRoot: ""}, nil)
		if err == nil || h != nil || err.Error() != want {
			t.Fatalf("NewHistory = %v, %v, want %q", h, err, want)
		}
	})

	t.Run("the parent of a revision off the line", func(t *testing.T) {
		t.Parallel()

		// A note is no place on the line.
		want := "chain: " + histSide + " is not on the first-parent line of " + histTip

		if got, err := twoOnTheLine(t).Parent(histSide); err == nil || got != "" || err.Error() != want {
			t.Fatalf("Parent = %q, %v, want %q", got, err, want)
		}
	})

	t.Run("an answer is a copy", func(t *testing.T) {
		t.Parallel()

		h := twoOnTheLine(t)
		h.Note(histTip)[0] = 'X'
		h.Noted()[0] = "overwritten"

		assertLedger(t, h,
			chain.Noted{Rev: histTip, Note: []byte("tip")},
			chain.Noted{Rev: histSide, Note: []byte("side")},
			chain.Noted{Rev: histRoot, Note: []byte("root")})
	})

	t.Run("what it was given is copied", func(t *testing.T) {
		t.Parallel()

		parents := map[string]string{histRoot: ""}
		notes := []chain.Noted{{Rev: histRoot, Note: []byte("root")}}

		h, err := chain.NewHistory(histRoot, parents, notes)
		if err != nil {
			t.Fatalf("NewHistory = %v", err)
		}

		parents[histRoot] = histSide
		notes[0].Note[0] = 'X'

		if got, perr := h.Parent(histRoot); perr != nil || got != "" {
			t.Errorf("Parent = %q, %v, want the root it was built with", got, perr)
		}

		assertLedger(t, h, chain.Noted{Rev: histRoot, Note: []byte("root")})
	})
}

func TestHistoryWithNote(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, rev string
		want      []chain.Noted
	}{
		{
			name: "a revision with no note is listed last", rev: revHex,
			want: []chain.Noted{
				{Rev: histTip, Note: []byte("tip")},
				{Rev: histSide, Note: []byte("side")},
				{Rev: histRoot, Note: []byte("root")},
				{Rev: revHex, Note: []byte("new")},
			},
		},
		{
			name: "a noted revision keeps its place", rev: histSide,
			want: []chain.Noted{
				{Rev: histTip, Note: []byte("tip")},
				{Rev: histSide, Note: []byte("new")},
				{Rev: histRoot, Note: []byte("root")},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			before := twoOnTheLine(t)
			note := []byte("new")
			after := before.WithNote(tt.rev, note)

			// The note is a copy of the bytes given.
			note[0] = 'X'

			assertLedger(t, after, tt.want...)

			if after.Start() != histTip {
				t.Errorf("Start = %s, want %s", after.Start(), histTip)
			}

			if got, err := after.Parent(histTip); err != nil || got != histRoot {
				t.Errorf("Parent(%s) = %q, %v, want %q", histTip, got, err, histRoot)
			}

			// The receiver is unchanged.
			assertLedger(t, before,
				chain.Noted{Rev: histTip, Note: []byte("tip")},
				chain.Noted{Rev: histSide, Note: []byte("side")},
				chain.Noted{Rev: histRoot, Note: []byte("root")})
		})
	}
}
