package vexjoin_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/vexjoin"
)

// decisionFor is a document deciding one advisory on one package.
func decisionFor(advisory string) string {
	return `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
	  "vulnerability": {"name": "` + advisory + `"}, "status": "not_affected",
	  "timestamp": "2026-01-01T00:00:00Z",
	  "products": [{"@id": "pkg:cargo/widget@1.0.0"}]}]}`
}

// TestReadDir walks the decision directory's reads: each decision in it
// is parsed, what is not one is passed over, an absent directory decides
// nothing, and what cannot be read or parsed refuses.
func TestReadDir(t *testing.T) {
	t.Parallel()

	file := func(name, content string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()

			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	directory := func(name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()

			if err := os.Mkdir(filepath.Join(dir, name), 0o750); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The listing names a link to nothing, and the read cannot resolve
	// it. Skipping it would silently drop reviewed triage.
	gone := func(t *testing.T, dir string) {
		t.Helper()

		if err := os.Symlink("gone", filepath.Join(dir, "acme.openvex.json")); err != nil {
			t.Fatal(err)
		}
	}

	for _, tt := range []struct {
		name   string
		dir    string
		holds  []func(*testing.T, string)
		decide int
		refuse string
	}{
		{name: "an absent directory", dir: "absent"},
		{name: "an empty one"},
		{
			name: "two decisions, and what is not one",
			holds: []func(*testing.T, string){
				file("a.openvex.json", decisionFor("CVE-1")), file("README.md", "not a decision"),
				directory("b.openvex.json"), directory("docs"), file("c.openvex.json", decisionFor("CVE-2")),
			},
			decide: 2,
		},
		{
			name: "a file in its place", dir: "file", holds: []func(*testing.T, string){file("file", "")},
			refuse: "file: not a directory",
		},
		{
			name: "a decision that will not read", holds: []func(*testing.T, string){gone},
			refuse: "openat acme.openvex.json: no such file or directory",
		},
		{
			name:   "a decision that will not parse",
			holds:  []func(*testing.T, string){file("a.openvex.json", "{"), file("b.openvex.json", decisionFor("CVE-1"))},
			refuse: "vexjoin: a.openvex.json: ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			for _, hold := range tt.holds {
				hold(t, dir)
			}

			got, err := vexjoin.ReadDir(filepath.Join(dir, tt.dir))
			if tt.refuse != "" {
				if got != nil || err == nil || !strings.Contains(err.Error(), tt.refuse) {
					t.Fatalf("ReadDir = %v, %v, want %q", got, err, tt.refuse)
				}

				return
			}

			if err != nil || got.Len() != tt.decide {
				t.Fatalf("ReadDir = %+v, %v, want %d decision(s)", got, err, tt.decide)
			}
		})
	}
}
