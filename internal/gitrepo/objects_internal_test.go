package gitrepo

import (
	"bufio"
	"slices"
	"strings"
	"testing"
)

// The parse guards git itself never trips: each refuses a shape a
// healthy store does not produce, so each is driven here from the
// bytes alone (the table-test-per-guard rule).

const (
	oidA = "1111111111111111111111111111111111111111"
	oidB = "2222222222222222222222222222222222222222"
)

// TestParseTagRefsKinds: only an annotated tag is a tag object. A
// lightweight one names whatever it points at, a tree included.
func TestParseTagRefsKinds(t *testing.T) {
	t.Parallel()

	for kind, annotated := range map[string]bool{"tag": true, "commit": false, "tree": false, "blob": false} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			got, err := parseTagRefs([]byte(kind + " " + oidA + " refs/tags/v1\n"))
			if err != nil || !slices.Equal(got, []TagRef{{Name: "v1", ObjectSHA: oidA, Annotated: annotated}}) {
				t.Fatalf("parseTagRefs = %+v, %v, want annotated %v", got, err, annotated)
			}
		})
	}
}

// TestRefExistsAnswersNothingBesideAnError: a repository git cannot
// read says neither that a ref is there nor that it is not.
func TestRefExistsAnswersNothingBesideAnError(t *testing.T) {
	t.Parallel()

	found, err := (&Repo{dir: t.TempDir()}).refExists(t.Context(), "refs/notes/commits")
	if err == nil || found {
		t.Fatalf("refExists = %v, %v, want an error and nothing found", found, err)
	}
}

func TestParseTagRefsRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, out string }{
		{name: "too few fields", out: "tag " + oidA + "\n"},
		{name: "too many fields", out: "tag " + oidA + " refs/tags/v1 more\n"},
		{name: "not an object id", out: "tag abc refs/tags/v1\n"},
		{name: "not under refs/tags", out: "tag " + oidA + " refs/heads/main\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseTagRefs([]byte(tc.out)); err == nil ||
				!strings.Contains(err.Error(), "is not the requested format") {
				t.Fatalf("parseTagRefs = %v, want the format refusal", err)
			}
		})
	}
}

func TestParseFirstParents(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, line string }{
		{name: "an empty line", line: "\n"},
		{name: "a commit that is not a revision", line: "abc " + oidA + "\n"},
		{name: "a parent that is not a revision", line: oidA + " abc\n"},
		{name: "a second parent that is not one", line: oidA + " " + oidB + " abc\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			want := `gitrepo: rev-list line "` + strings.TrimSpace(tc.line) + `" is not a commit and its parents`

			if got, err := parseFirstParents([]byte(oidB + "\n" + tc.line)); err == nil || err.Error() != want {
				t.Fatalf("parseFirstParents = %v, %v, want %q", got, err, want)
			}
		})
	}
}

func TestParseTagObject(t *testing.T) {
	t.Parallel()

	const head = "object " + oidA + "\ntype commit\ntag v1\n"

	for _, tc := range []struct {
		name, raw, says string
		signed          bool
	}{
		{name: "no tagger", raw: head + "\nmessage\n", says: "missing tagger or target"},
		{name: "a tagger with no address", raw: head + "tagger nobody\n\nm\n", says: "missing tagger or target"},
		{name: "no target", raw: "type commit\ntag v1\ntagger a <a@b> 1 +0000\n\nm\n", says: "missing tagger or target"},
		{name: "a short target", raw: "object abc\ntagger a <a@b> 1 +0000\n\nm\n", says: "missing tagger or target"},
		{name: "unsigned", raw: head + "tagger a <a@b> 1 +0000\n\nm\n"},
		{
			// The LAST opening line starts the block: a marker quoted in
			// the message body is message, not signature.
			name: "a marker in the message before the real block",
			raw: head + "tagger a <a@b> 1 +0000\n\n-----BEGIN PGP SIGNATURE----- quoted\n" +
				"-----BEGIN SSH SIGNATURE-----\nsig\n-----END SSH SIGNATURE-----\n",
			signed: true,
		},
		{
			name:   "a block with no trailing newline",
			raw:    head + "tagger a <a@b> 1 +0000\n\nm\n-----BEGIN PGP MESSAGE-----",
			signed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			obj, err := parseTagObject(oidB, []byte(tc.raw))
			if tc.says != "" {
				if err == nil || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("parseTagObject = %v, want %q", err, tc.says)
				}

				return
			}

			if err != nil {
				t.Fatalf("parseTagObject = %v", err)
			}

			if (obj.Signature != nil) != tc.signed || string(obj.Payload)+string(obj.Signature) != tc.raw && tc.signed {
				t.Fatalf("parseTagObject = payload %q signature %q", obj.Payload, obj.Signature)
			}

			if tc.signed && !strings.HasPrefix(string(obj.Signature), "-----BEGIN") {
				t.Fatalf("signature = %q, want it to start at the last opening line", obj.Signature)
			}

			if tc.signed && strings.Contains(string(obj.Signature), "quoted") {
				t.Fatalf("signature = %q, took the quoted marker as the block", obj.Signature)
			}
		})
	}
}

func TestParseNotesListRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, out string }{
		{name: "one column", out: oidA + "\n"},
		{name: "three columns", out: oidA + " " + oidB + " more\n"},
		{name: "a short blob", out: "abc " + oidA + "\n"},
		{name: "a short revision", out: oidA + " abc\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, _, err := parseNotesList([]byte(tc.out)); err == nil ||
				!strings.Contains(err.Error(), "is not a blob and a revision") {
				t.Fatalf("parseNotesList = %v, want the format refusal", err)
			}
		})
	}
}

func TestBatchEntryRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, out, says string }{
		{name: "an empty batch", out: "", says: "the batch ended early"},
		{name: "a missing object", out: oidA + " missing\n", says: "the store answered"},
		{name: "another object first", out: oidB + " blob 1\nx\n", says: "the store answered"},
		{name: "an object sorted before it", out: strings.Repeat("0", 40) + " blob 1\nx\n", says: "the store answered"},
		{name: "a header with no size", out: oidA + " blob\nx\n", says: "the store answered"},
		{name: "a header with a column more", out: oidA + " blob 1 more\nx\n", says: "the store answered"},
		{name: "not a blob", out: oidA + " tree 1\nx\n", says: "the store answered"},
		{name: "a type git does not have", out: oidA + " a 1\nx\n", says: "the store answered"},
		{name: "an unreadable size", out: oidA + " blob many\nx\n", says: `size "many"`},
		{name: "a negative size", out: oidA + " blob -1\nx\n", says: `size "-1"`},
		{name: "content cut short", out: oidA + " blob 9\nx\n", says: "the batch ended early"},
		{name: "an unterminated record", out: oidA + " blob 1\nxy", says: "is not terminated"},
		{name: "a record ended by a tab", out: oidA + " blob 1\nx\t", says: "is not terminated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := batchEntry(bufio.NewReader(strings.NewReader(tc.out)), oidA)
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("batchEntry = %v, want %q", err, tc.says)
			}
		})
	}

	for out, want := range map[string]string{" blob 3\na\nb\n": "a\nb", " blob 0\n\n": ""} {
		got, err := batchEntry(bufio.NewReader(strings.NewReader(oidA+out)), oidA)
		if err != nil || string(got) != want {
			t.Fatalf("batchEntry = %q, %v, want %q — the content is read by size, newlines and all", got, err, want)
		}
	}
}
