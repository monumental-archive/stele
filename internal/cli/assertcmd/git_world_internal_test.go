package assertcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestTheSnapshotFlagsAreGoneFromTheGitWalks (stele#384): the tag and
// chain audits read git objects through one fetch, and a forge
// snapshot has none of them to replay — so the flags are refused by
// name rather than accepted and ignored.
func TestTheSnapshotFlagsAreGoneFromTheGitWalks(t *testing.T) {
	for _, args := range [][]string{
		{"assert", "tags", "--repo", "acme/widget", "--policy", "p.json", "--snapshot", "s"},
		{"assert", "tags", "--repo", "acme/widget", "--policy", "p.json", "--capture", "s"},
		{"assert", "chains", "--repo", "acme/lab", "--policy", "p.json", "--snapshot", "s"},
		{"assert", "chains", "--repo", "acme/lab", "--policy", "p.json", "--capture", "s"},
	} {
		t.Run(strings.Join(args[1:2], "")+" "+args[len(args)-2], func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d", code, command.ExitUsage)
			}

			want := "flag provided but not defined: " + strings.TrimPrefix(args[len(args)-2], "-")
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), want)
			}
		})
	}
}
