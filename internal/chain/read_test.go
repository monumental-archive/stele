package chain_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/intoto"
)

// TestRead: a note is scaffolding unless it is a JSON object carrying
// `version`, and one that carries it is a valid link or an error.
func TestRead(t *testing.T) {
	t.Parallel()

	link := string(chaintest.Link(chaintest.Founding))
	provenanceAlone, _, _ := strings.Cut(link, `, "vsa"`)

	for _, tt := range []struct {
		name, note string
		link       bool
		want       string
	}{
		{name: "no note"},
		{name: "plain text", note: "activation scaffolding, not a link\n"},
		{name: "a JSON array", note: `[{"version": 3}]`},
		{name: "a JSON object with no version", note: `{"seed": true}`},
		{name: "an object and trailing text", note: `{"version": 3} and more`},
		{
			name: "version 2", note: strings.Replace(link, `"version": 3`, `"version": 2`, 1),
			want: "chain: version 2 is not 3 — earlier formats were retired whole with their ledgers",
		},
		{
			name: "version null", note: strings.Replace(link, `"version": 3`, `"version": null`, 1),
			want: "chain: version is absent",
		},
		{
			name: "version 3 with no summary half", note: provenanceAlone + "}",
			want: "chain: vsa is absent — a link is provenance and summary, never one alone",
		},
		{
			name: "a key the format does not have", note: strings.Replace(link, `{`, `{"surprise": true, `, 1),
			want: `chain: jsonx: decode: unknown object member name "surprise"`,
		},
		{
			name: "a key an envelope does not have",
			note: strings.Replace(link, `{"payloadType"`, `{"surprise": true, "payloadType"`, 1),
			want: `chain: jsonx: decode: unknown object member name "surprise" within "/provenance"`,
		},
		{name: "a valid note", note: link, link: true},
		{name: "a valid note as git stores it", note: link + "\n", link: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok, err := chain.Read([]byte(tt.note))

			if tt.want != "" {
				if err == nil || err.Error() != tt.want || ok || got != nil {
					t.Fatalf("Read = %v, %v, %v, want %q", got, ok, err, tt.want)
				}

				return
			}

			if err != nil || ok != tt.link || (got != nil) != tt.link {
				t.Fatalf("Read = %v, %v, %v, want a link: %v", got, ok, err, tt.link)
			}
		})
	}
}

// TestGenesis: the founding link is the one whose ledgerPrev is present
// and null, and a link that cannot say is an error, never a later link.
func TestGenesis(t *testing.T) {
	t.Parallel()

	const rev = "1111111111111111111111111111111111111111"

	// provenance is a link whose provenance half carries this text in
	// place of a statement.
	provenance := func(statement string) []byte {
		payloadType, encoded := chain.StatementType, base64.StdEncoding.EncodeToString([]byte(statement))
		half := `{"payloadType": "` + payloadType + `", "statement": "` + encoded + `", "bundle": {}}`

		return []byte(`{"version": 3, "provenance": ` + half + `, "vsa": ` + half + `}`)
	}

	for _, tt := range []struct {
		name    string
		note    []byte
		genesis bool
		want    string
	}{
		{name: "ledgerPrev null", note: chaintest.Link(chaintest.Founding), genesis: true},
		{name: "a later link", note: chaintest.Link(chaintest.Following(rev, []byte("the note before")))},
		{
			name: "no ledgerPrev", note: provenance(`{"predicate": {}}`),
			want: "chain: ledgerPrev is absent — absent and genesis-null are different facts",
		},
		{
			name: "a field the statement's specification does not name", genesis: true,
			note: provenance(`{"novel": {"any": 1}, "subject": [{"novel": 1}], "predicate": {"ledgerPrev": null}}`),
		},
		{
			name: "the predicate is not one", note: provenance(`{"predicate": {"surprise": true}}`),
			want: `chain: provenance predicate: jsonx: decode: unknown object member name "surprise"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			link, ok, err := chain.Read(tt.note)
			if err != nil || !ok {
				t.Fatalf("Read = %v, %v, want a link", ok, err)
			}

			got, err := link.Genesis()
			if tt.want != "" {
				if err == nil || err.Error() != tt.want || got {
					t.Fatalf("Genesis = %v, %v, want %q", got, err, tt.want)
				}

				return
			}

			if err != nil || got != tt.genesis {
				t.Fatalf("Genesis = %v, %v, want %v", got, err, tt.genesis)
			}
		})
	}

	// The cause's own words are the JSON library's, so only their
	// presence is held.
	for name, statement := range map[string]string{
		"the statement is not JSON":               "not json",
		"the statement repeats a key":             `{"predicate": {"ledgerPrev": null}, "predicate": {}}`,
		"the statement's predicate repeats a key": `{"predicate": {"ledgerPrev": null, "ledgerPrev": null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			link, ok, err := chain.Read(provenance(statement))
			if err != nil || !ok {
				t.Fatalf("Read = %v, %v, want a link", ok, err)
			}

			got, err := link.Genesis()
			if err == nil || got {
				t.Fatalf("Genesis = %v, %v, want a refusal", got, err)
			}

			cause, named := strings.CutPrefix(err.Error(), "chain: provenance statement: jsonx: decode: ")
			if !named || cause == "" {
				t.Fatalf("Genesis = %v, want the statement named and a cause after it", err)
			}
		})
	}
}

// TestLedgerOfAnUndecodableStatement: a note Validate never saw is
// still an error, never genesis.
func TestLedgerOfAnUndecodableStatement(t *testing.T) {
	t.Parallel()

	statement := "not base64!"

	_, genesis, err := (&chain.Note{Provenance: &chain.Envelope{Statement: &statement}}).Ledger()
	if err == nil || genesis || !strings.HasPrefix(err.Error(), "chain: provenance statement: ") {
		t.Fatalf("Ledger = %v, %v, want the statement named", genesis, err)
	}
}

// TestHistoryLink: a history reads the note on one revision as the one
// reader does, and an error names the revision.
func TestHistoryLink(t *testing.T) {
	t.Parallel()

	h, err := chaintest.Line(map[string][]byte{
		"tip": chaintest.Link(chaintest.Founding), "seed": []byte("scaffolding"), "bad": []byte(`{"version": 2}`),
	}, "tip", "seed", "bad", "bare")
	if err != nil {
		t.Fatalf("Line = %v", err)
	}

	for rev, want := range map[string]bool{"tip": true, "seed": false, "bare": false} {
		if link, ok, lerr := h.Link(rev); lerr != nil || ok != want || (link != nil) != want {
			t.Errorf("Link(%s) = %v, %v, %v, want a link: %v", rev, link, ok, lerr, want)
		}
	}

	want := "the note on bad is not a valid link: chain: version 2 is not 3" +
		" — earlier formats were retired whole with their ledgers"
	if link, ok, lerr := h.Link("bad"); lerr == nil || ok || link != nil || lerr.Error() != want {
		t.Errorf("Link(bad) = %v, %v, %v, want %q", link, ok, lerr, want)
	}
}

// TestAttestsRevision: a link's statement names exactly the revision it
// sits on, judged by content and never by position.
func TestAttestsRevision(t *testing.T) {
	t.Parallel()

	const (
		rev   = "1111111111111111111111111111111111111111"
		other = "2222222222222222222222222222222222222222"
	)

	commit := func(rev string) intoto.ResourceDescriptor {
		return intoto.ResourceDescriptor{Digest: map[string]string{intoto.AlgGitCommit: rev}}
	}
	file := intoto.ResourceDescriptor{Digest: map[string]string{intoto.AlgSHA256: strings.Repeat("a", 64)}}

	for _, tt := range []struct {
		name     string
		subjects []intoto.ResourceDescriptor
		want     string
	}{
		{name: "the revision", subjects: []intoto.ResourceDescriptor{commit(rev)}},
		{name: "the revision after another kind of subject", subjects: []intoto.ResourceDescriptor{file, commit(rev)}},
		{
			name: "another revision beside it", subjects: []intoto.ResourceDescriptor{commit(rev), commit(other)},
			want: "subject[1] attests revision " + other + ", the note sits on " + rev,
		},
		{
			name: "no revision", subjects: []intoto.ResourceDescriptor{file},
			want: "no subject carries a gitCommit digest — the link attests no revision",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := ""
			if err := chain.AttestsRevision(&intoto.Statement{Subject: tt.subjects}, rev); err != nil {
				got = err.Error()
			}

			if got != tt.want {
				t.Errorf("AttestsRevision = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestAttestsRef: a link speaks for one branch, and every place it says
// so agrees.
func TestAttestsRef(t *testing.T) {
	t.Parallel()

	const (
		rev    = "1111111111111111111111111111111111111111"
		main   = "refs/heads/main"
		stable = "refs/heads/stable"
	)

	about := func(annotations string) *intoto.Statement {
		return &intoto.Statement{Subject: []intoto.ResourceDescriptor{{Annotations: []byte(annotations)}}}
	}
	mains, stables := about(`{"sourceRefs": ["refs/heads/main"]}`), about(`{"sourceRefs": ["refs/heads/stable"]}`)

	for _, tt := range []struct {
		name  string
		ref   string // the predicate's; "" is absent
		stmts []*intoto.Statement
		want  string
	}{
		{name: "the branch", ref: main, stmts: []*intoto.Statement{mains, mains}},
		{name: "another ref", ref: stable, want: "link at " + rev + " attests " + stable + ", not " + main},
		{name: "no ref", want: "link at " + rev + " attests no ref, not " + main},
		{
			name: "a second statement about another branch", ref: main, stmts: []*intoto.Statement{mains, stables},
			want: "link at " + rev + " attests " + stable + ", not " + main,
		},
		{
			name: "no annotations", ref: main, stmts: []*intoto.Statement{about("")},
			want: "link at " + rev + ": the subject carries no sourceRefs",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pred := &chain.Predicate{}
			if tt.ref != "" {
				pred.Ref = &tt.ref
			}

			got := ""
			if err := chain.AttestsRef(rev, main, pred, tt.stmts...); err != nil {
				got = err.Error()
			}

			if got != tt.want {
				t.Errorf("AttestsRef = %q, want %q", got, tt.want)
			}
		})
	}
}
