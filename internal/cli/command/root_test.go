// The shared trusted-root surface: the plan the flags produce, the
// document the resolution hands back, and the record the report
// carries. The gate reaches nothing: a test that plans the TUF origin
// meets clitest's fence, and fails loudly instead of quietly depending
// on the live instance.

package command_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/trust"
)

func TestRootFlagsResolveFile(t *testing.T) {
	t.Parallel()

	// Stands in for a real trusted-root document. The resolution hands
	// bytes through untouched — LoadRoot is the only thing that
	// interprets them — so their content proves nothing here.
	const document = `{"any": "bytes — the resolution hands them through"}`

	path := place(t, "trusted-root.json", document)
	rf := parseRoot(t, "--trusted-root", path)

	if got := rf.Facts(); got != nil {
		t.Fatalf("facts before Resolve = %v, want none — nothing was trusted yet", got)
	}

	content, err := rf.Resolve(t.Context(), clitest.NewEnv(t).ResolveTrustedRoot)
	if err != nil {
		t.Fatalf("Resolve = %v", err)
	}

	if string(content) != document {
		t.Errorf("Resolve = %q, want the document's own bytes", content)
	}

	facts := rf.Facts()
	if len(facts) != 2 {
		t.Fatalf("facts = %v, want the origin and the digest", facts)
	}

	if facts[0].Name != "trustedRoot" || facts[0].Value != "file "+path {
		t.Errorf("facts[0] = %+v, want the file origin named", facts[0])
	}

	if facts[1].Name != "trustedRootSha256" || facts[1].Value != chain.SHA256Hex([]byte(document)) {
		t.Errorf("facts[1] = %+v, want the resolved document's sha256", facts[1])
	}
}

// A verb that names no root at all takes the TUF path — which the
// gate's fence refuses, proving the default is the network path and
// not a silent skip.
func TestRootFlagsDefaultsToTUF(t *testing.T) {
	t.Parallel()

	rf := parseRoot(t)

	_, err := rf.Resolve(t.Context(), clitest.NewEnv(t).ResolveTrustedRoot)
	if err == nil {
		t.Fatal("Resolve reached a root with nothing named — the default must be the TUF origin")
	}

	if !strings.Contains(err.Error(), "tuf "+trust.DefaultMirror) {
		t.Errorf("Resolve error = %v, want it to name the public-good instance", err)
	}

	if got := rf.Facts(); got != nil {
		t.Errorf("facts after a failed Resolve = %v, want none — nothing was trusted", got)
	}
}

func TestRootFlagsRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "a file beside a TUF instance names two sources",
			args:    []string{"--trusted-root", "/r.json", "--tuf-root", "/a.json", "--tuf-mirror", "https://m"},
			wantErr: "one root, named once",
		},
		{
			name:    "an anchor without its instance is half a declaration",
			args:    []string{"--tuf-root", "/a.json"},
			wantErr: "declared together or not at all",
		},
		{
			name:    "an instance without its anchor is half a declaration",
			args:    []string{"--tuf-mirror", "https://m"},
			wantErr: "declared together or not at all",
		},
		{
			name:    "an absent document is a refusal, not empty trust material",
			args:    []string{"--trusted-root", "/no/such/root.json"},
			wantErr: "read trusted root",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseRoot(t, tc.args...).Resolve(t.Context(), clitest.NewEnv(t).ResolveTrustedRoot)
			if err == nil {
				t.Fatalf("Resolve(%v) = %q, want refusal", tc.args, got)
			}

			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Resolve error = %v, want it to name %q", err, tc.wantErr)
			}
		})
	}
}
