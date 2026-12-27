package clitest

import (
	_ "embed"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/rootdir"
)

// Policy is a policy document that declares everything `stele verify`
// reads.
//
//go:embed policy.json
var Policy string

// MinimalMembers is what every policy document declares before the
// section a test is about.
//
//go:embed minimal-members.txt
var MinimalMembers string

// PolicyObject reads one policy document as its top-level members.
func PolicyObject(tb testing.TB, doc string) map[string]any {
	tb.Helper()

	v, err := jsonx.Value([]byte(doc))
	if err != nil {
		tb.Fatalf("the policy fixture is not JSON: %v\n%s", err, doc)
	}

	m, ok := v.(map[string]any)
	if !ok {
		tb.Fatalf("the policy fixture is not an object: %s", doc)
	}

	return m
}

// WithSections is the base document declaring the given sections too: a
// member list, written as a document writes it.
func WithSections(tb testing.TB, base, members string) string {
	tb.Helper()

	m := PolicyObject(tb, base)
	added := PolicyObject(tb, "{"+members+"}")

	for section := range added {
		if _, taken := m[section]; taken {
			tb.Fatalf("the base policy already declares %s — a section is stated once", section)
		}
	}

	maps.Copy(m, added)

	return string(MustMarshal(tb, m))
}

// WithoutSection is the document declaring everything but one section,
// written where a run reads it.
func WithoutSection(tb testing.TB, path, section string) string {
	tb.Helper()

	m := PolicyObject(tb, MustRead(tb, path))
	if _, declared := m[section]; !declared {
		tb.Fatalf("the policy fixture declares no %s to remove", section)
	}

	delete(m, section)

	return WritePolicy(tb, string(MustMarshal(tb, m)))
}

// UndecidedPolicy is Policy with no release decision declared, written
// where a run reads it.
func UndecidedPolicy(tb testing.TB) string {
	tb.Helper()

	m := PolicyObject(tb, Policy)
	trust := PolicyObject(tb, string(MustMarshal(tb, m["trust"])))
	delete(trust, "decision")
	m["trust"] = trust

	return WritePolicy(tb, string(MustMarshal(tb, m)))
}

// WritePolicy puts a rendered policy where a run reads it.
func WritePolicy(tb testing.TB, doc string) string {
	tb.Helper()

	path := filepath.Join(tb.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(doc), command.OwnerRW); err != nil {
		tb.Fatalf("%v", err)
	}

	return path
}

// MustMarshal renders a test document through jsonx.
func MustMarshal(tb testing.TB, v any) []byte {
	tb.Helper()

	out, err := jsonx.Marshal(v)
	if err != nil {
		tb.Fatalf("%v", err)
	}

	return out
}

// MustRead is the content of a file the test wrote or committed.
func MustRead(tb testing.TB, path string) string {
	tb.Helper()

	b, err := rootdir.ReadFile(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		tb.Fatalf("%v", err)
	}

	return string(b)
}
