// `derive version`'s previous block, end to end: the shapes a real
// repository presents.
//
// The shapes are measured, not invented (stele#250). A repository the
// org released from the start carries "v<base>"; an imported one
// carries the same base under whatever scheme it published with, as
// edtf's extension does on "edtf-postgres-v1.2.3" beside a bare
// "v1.2.3". Both resolve through this one path, and the block reports
// which of them it found rather than which one a scheme would predict.

package derivecmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

func TestDeriveVersionPreviousBlock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		hist     *stubHistory
		want     string
		alsoWant []string
	}{
		// The first release of anything: there is no previous, and the
		// block says that rather than naming version "" at tag "".
		{
			name: "a first release has no previous",
			hist: &stubHistory{
				commits:  []string{"a"},
				messages: map[string]string{"a": "feat: the first thing"},
			},
			want: `previous={"exists":false}`,
		},
		{
			name: "the v namespace",
			hist: &stubHistory{
				tags:     []string{"v1.2.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want: `previous={"exists":true,"version":"1.2.3","tag":"v1.2.3"}`,
		},
		// The imported repository's shape, resolved through the same
		// path: the tag its old scheme minted, verbatim.
		{
			name: "a per-crate namespace",
			args: []string{"--tag-prefix", "edtf-postgres-v"},
			hist: &stubHistory{
				tags:     []string{"v1.2.3", "edtf-postgres-v1.2.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "feat: another thing"},
			},
			want: `previous={"exists":true,"version":"1.2.3","tag":"edtf-postgres-v1.2.3"}`,
		},
		// The previous release is the derivation's INPUT, so it is
		// reported whether or not the range calls for a new one. A
		// consumer that had to cut a release to learn which one came
		// before would be back to guessing.
		{
			name: "a range that releases nothing still states its previous",
			hist: &stubHistory{
				tags:     []string{"v1.2.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "chore: tidy"},
			},
			want:     `previous={"exists":true,"version":"1.2.3","tag":"v1.2.3"}`,
			alsoWant: []string{"release=false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withHistory(e, tc.hist, nil)

			var stdout, stderr bytes.Buffer

			args := append([]string{deriveVersion, "--git-dir", "."}, tc.args...)
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitOK, stderr.String())
			}

			for _, want := range append(tc.alsoWant, tc.want) {
				if !strings.Contains(stdout.String(), want+"\n") {
					t.Errorf("stdout =\n%s\nwant the line\n%s", stdout.String(), want)
				}
			}
		})
	}
}

// A mode that reads a git history asks no forge, so none of them takes
// a repository to ask about.
func TestHistoryModesTakeNoRepo(t *testing.T) {
	for _, mode := range []string{deriveVersion, deriveNotes, deriveBump, deriveReleasePlan} {
		t.Run(mode, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withHistory(e, &stubHistory{}, nil)

			var stdout, stderr bytes.Buffer

			args := []string{mode, "--git-dir", ".", "--repo", "x/y"}
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitUsage {
				t.Errorf("derive %s --repo = %d, want %d", mode, got, command.ExitUsage)
			}

			if want := "flag provided but not defined: -repo"; !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr = %q, want %q", stderr.String(), want)
			}
		})
	}
}
