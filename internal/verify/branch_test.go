package verify_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/policy"
)

// TestSecondProtectedBranchVerifies: two protected branches, each with
// its own notes ref and its own genesis, both verify — when one is a
// commit behind the other, and after they have diverged. A commit on
// both carries a link in each ledger.
func TestSecondProtectedBranchVerifies(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		// lines is each branch's first-parent line, newest first.
		lines map[string][]string
	}{
		{
			name:  "one commit behind",
			lines: map[string][]string{mainRef: {revC2, revC1}, stableRef: {revC1}},
		},
		{
			name:  "diverged",
			lines: map[string][]string{mainRef: {revC3, revC2, revC1}, stableRef: {revC9, revC1}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := twoBranchPolicy(t)

			for ref, revs := range tt.lines {
				oldestFirst := slices.Clone(revs)
				slices.Reverse(oldestFirst)

				h := line(t, chainWorld{t: t, ref: ref}.ledger(oldestFirst...), revs[0], revs[1:]...)

				verdict, err := runBranch(t, p, ref, h)
				if err != nil {
					t.Errorf("%s: %v", ref, err)

					continue
				}

				if verdict.Links() != len(revs) {
					t.Errorf("%s: %d link(s) verified, want %d", ref, verdict.Links(), len(revs))
				}

				tip, ok := verdict.Tip()
				if want := *branch(t, p, ref).NotesRef; !ok || !strings.Contains(tip.Halves()[0].URI, "@"+want+"#") {
					t.Errorf("%s: the tip is not addressed in its own ledger %s", ref, want)
				}
			}
		})
	}
}

// TestLinkMustAttestItsBranch: a link is evidence for the one branch it
// was signed for. Every link here is validly signed.
func TestLinkMustAttestItsBranch(t *testing.T) {
	t.Parallel()

	const at = "verify: link at " + revC1

	stable := chainWorld{ref: stableRef}

	for _, tt := range []struct {
		name string
		// edit changes the statements of an otherwise sound link for
		// stable; nil leaves them.
		edit func(prov, summary map[string]any)
		of   chainWorld
		want string
	}{
		{
			name: "another branch's link, copied into this ledger", of: chainWorld{ref: mainRef},
			want: at + " attests " + mainRef + ", not " + stableRef,
		},
		{
			name: "the provenance's sourceRefs name another branch", of: stable,
			edit: func(prov, _ map[string]any) { prov["subject"] = chainWorld{ref: mainRef}.subject(revC1) },
			want: at + " attests " + mainRef + ", not " + stableRef,
		},
		{
			name: "the summary's sourceRefs name another branch", of: stable,
			edit: func(_, summary map[string]any) { summary["subject"] = chainWorld{ref: mainRef}.subject(revC1) },
			want: at + " attests " + mainRef + ", not " + stableRef,
		},
		{
			name: "sourceRefs name this branch and another", of: stable,
			edit: func(prov, _ map[string]any) {
				subjectOf(prov)["annotations"] = map[string]any{"sourceRefs": []any{stableRef, mainRef}}
			},
			want: at + " attests " + stableRef + ", " + mainRef + ", not " + stableRef,
		},
		{
			name: "sourceRefs name nothing", of: stable,
			edit: func(prov, _ map[string]any) {
				subjectOf(prov)["annotations"] = map[string]any{"sourceRefs": []any{}}
			},
			want: at + " attests no ref, not " + stableRef,
		},
		{
			name: "no sourceRefs", of: stable,
			edit: func(prov, _ map[string]any) { delete(subjectOf(prov), "annotations") },
			want: at + ": the subject carries no sourceRefs",
		},
		{
			name: "no ref in the predicate", of: stable,
			edit: func(prov, _ map[string]any) { delete(asMap(prov["predicate"]), "ref") },
			want: at + " attests no ref, not " + stableRef,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := tt.of
			w.t = t

			prov := w.linkStmt(revC1, "ledgerPrev", nil, []string{"ORG_SOURCE_GATED"}, false)
			summary := w.vsaStmt(revC1, []any{"SLSA_SOURCE_LEVEL_3"})

			if tt.edit != nil {
				tt.edit(prov, summary)
			}

			h := line(t, map[string][]byte{revC1: w.note(3, prov, summary)}, revC1)

			if _, err := runBranch(t, twoBranchPolicy(t), stableRef, h); err == nil || err.Error() != tt.want {
				t.Fatalf("Chain = %v, want %q", err, tt.want)
			}
		})
	}
}

// leafPolicy is the two-branch policy with one legacy leaf enumerated
// under one branch's entry.
func leafPolicy(t *testing.T, repository, ref, rev string) *policy.Policy {
	t.Helper()

	reason := "a known fork"
	p := twoBranchPolicy(t)
	branch(t, p, ref).LegacyLeaves = []policy.LegacyLeaf{
		{Repository: &repository, Revision: &rev, Reason: &reason},
	}

	return p
}

// orphaned is the default chain with one more link on the ledger, off
// the first-parent line and named by no pointer: what a rewritten
// history leaves behind.
func orphaned(t *testing.T) *chain.History {
	t.Helper()

	return defaultChain(t).WithNote(leafRev, chainWorld{t: t}.ledger(leafRev)[leafRev])
}

// TestOrphanedLinkIsStillAFork: a link on the walked branch's ledger
// that the pointer walk does not reach is a fork, and passes only when
// the branch's own entry enumerates it for this repository.
func TestOrphanedLinkIsStillAFork(t *testing.T) {
	t.Parallel()

	const refused = "verify: link at " + leafRev + " is off the ledger and not enumerated in" +
		" source.protectedBranches[].legacyLeaves"

	for _, tt := range []struct {
		name   string
		policy func(t *testing.T) *policy.Policy
		want   string
	}{
		{name: "not enumerated", policy: twoBranchPolicy, want: refused},
		{
			name:   "enumerated under another branch's entry",
			policy: func(t *testing.T) *policy.Policy { t.Helper(); return leafPolicy(t, "acme/widget", stableRef, leafRev) },
			want:   refused,
		},
		{
			name:   "enumerated for another repository",
			policy: func(t *testing.T) *policy.Policy { t.Helper(); return leafPolicy(t, "acme/gadget", mainRef, leafRev) },
			want:   refused,
		},
		{
			name:   "enumerated",
			policy: func(t *testing.T) *policy.Policy { t.Helper(); return leafPolicy(t, "acme/widget", mainRef, leafRev) },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			verdict, err := runBranch(t, tt.policy(t), mainRef, orphaned(t))
			if tt.want != "" {
				if err == nil || err.Error() != tt.want {
					t.Fatalf("Chain = %v, want %q", err, tt.want)
				}

				return
			}

			// The leaf is a ledger member and no coverage link.
			if err != nil || verdict.Links() != 2 {
				t.Fatalf("Chain = %+v, %v, want the two links on the line", verdict, err)
			}
		})
	}
}

// TestStaleLegacyLeaf: an enumerated leaf that excuses nothing refuses
// the walk of its branch.
func TestStaleLegacyLeaf(t *testing.T) {
	t.Parallel()

	scaffolded := func(t *testing.T) *chain.History {
		t.Helper()

		return defaultChain(t).WithNote(leafRev, []byte("activation scaffolding"))
	}

	for _, tt := range []struct {
		name    string
		rev     string
		history func(t *testing.T) *chain.History
		want    string
	}{
		{
			name: "the revision carries no note", rev: leafRev, history: defaultChain,
			want: "verify: legacy leaf " + leafRev + " is stale — it carries no link in refs/notes/commits",
		},
		{
			name: "the revision's note is not a link", rev: leafRev, history: scaffolded,
			want: "verify: legacy leaf " + leafRev + " is stale — it carries no link in refs/notes/commits",
		},
		{
			name: "the walk reached the link", rev: revC1, history: defaultChain,
			want: "verify: legacy leaf " + revC1 + " is stale — the ledger walk reached its link",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := runBranch(t, leafPolicy(t, "acme/widget", mainRef, tt.rev), mainRef, tt.history(t))
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Chain = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestMalformedLinkIsRefused: a note that claims to be a link and is
// not a valid one refuses the walk, on the line or off it. Read as
// scaffolding it would be a hole, or a fork nobody is told of.
func TestMalformedLinkIsRefused(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ name, rev string }{
		{name: "at the tip", rev: revC2},
		{name: "off the line", rev: revC9},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := chainWorld{t: t}
			retired := w.note(2,
				w.linkStmt(tt.rev, "ledgerPrev", nil, []string{"ORG_SOURCE_GATED"}, false),
				w.vsaStmt(tt.rev, []any{"SLSA_SOURCE_LEVEL_3"}))

			want := "verify: the note on " + tt.rev + " is not a valid link: chain: version 2 is not 3" +
				" — earlier formats were retired whole with their ledgers"

			_, err := runChain(t, defaultChain(t).WithNote(tt.rev, retired))
			if err == nil || err.Error() != want {
				t.Errorf("Chain = %v, want %q", err, want)
			}
		})
	}
}
