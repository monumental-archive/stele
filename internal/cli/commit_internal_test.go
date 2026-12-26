// `derive commit`'s tables: what the engine reads out of one message,
// and the refusals of a run that names none.

package cli

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// Every row asserts stdout whole: a caller reads these lines by name,
// so one missing, doubled or out of place is a different answer.
func TestDeriveCommit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		message string
		args    []string
		want    string
	}{
		{
			name:    "a feature",
			message: "feat: add the widget\n",
			want:    "conventional=true\ntype=feat\nscope=\nbreaking=false\nbump=minor\n",
		},
		{
			name:    "a scoped fix",
			message: "Fix(CLI): read the flag\n\nRefs: #12\n",
			want:    "conventional=true\ntype=fix\nscope=cli\nbreaking=false\nbump=patch\n",
		},
		// The vote before the 0.x rule: major, whatever version a
		// repository stands at.
		{
			name:    "a break by !",
			message: "feat(cli)!: replace the flag\n",
			want:    "conventional=true\ntype=feat\nscope=cli\nbreaking=true\nbump=major\n",
		},
		{
			name:    "a break by a footer",
			message: "chore: tidy\n\nWhy it was untidy.\n\nBREAKING CHANGE: the old flag is gone\n",
			want:    "conventional=true\ntype=chore\nscope=\nbreaking=true\nbump=major\n",
		},
		{
			name:    "a silent type",
			message: "docs: describe the flag\n",
			want:    "conventional=true\ntype=docs\nscope=\nbreaking=false\nbump=none\n",
		},
		{
			name:    "a type made silent by --silent-types",
			message: "fix: read the flag\n",
			args:    []string{"--silent-types", "fix"},
			want:    "conventional=true\ntype=fix\nscope=\nbreaking=false\nbump=none\n",
		},
		{
			name:    "a type made minor by --minor-types",
			message: "perf: read the file once\n",
			args:    []string{"--minor-types", "feat,perf"},
			want:    "conventional=true\ntype=perf\nscope=\nbreaking=false\nbump=minor\n",
		},
		{
			name:    "a message that is not conventional",
			message: "Merge branch 'main' into topic\n\nBREAKING CHANGE: prose\n",
			want:    "conventional=false\nreason=convcommit: message has no conventional commit header\n",
		},
		{
			name:    "a header with something wrong in it",
			message: "feat(): add the widget\n",
			want: "conventional=false\n" +
				"reason=convcommit: message has no conventional commit header: scope is empty\n",
		},
		{
			name:    "a message with CRLF line ends",
			message: "fix(cli): read the flag\r\n\r\nBREAKING CHANGE: the old flag is gone\r\n",
			want:    "conventional=true\ntype=fix\nscope=cli\nbreaking=true\nbump=major\n",
		},
		{
			name:    "a scope holding a line end prints one line a key",
			message: "feat(x\rbreaking=true): y",
			want:    "conventional=true\ntype=feat\nscope=x breaking=true\nbreaking=false\nbump=minor\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			file := filepath.Join(t.TempDir(), "message")
			write(t, file, tt.message)

			var stdout, stderr bytes.Buffer

			args := append([]string{"derive", "commit", "--message-file", file}, tt.args...)
			if code := Run(args, &stdout, &stderr); code != command.ExitOK {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, command.ExitOK, stderr.String())
			}

			if stdout.String() != tt.want {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.want)
			}
		})
	}
}

func TestDeriveCommitRefuses(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "message")
	write(t, file, "feat: add the widget\n")

	gone := filepath.Join(t.TempDir(), "gone")

	for _, tt := range []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{
			name:   "no --message-file",
			code:   command.ExitUsage,
			stderr: "stele derive commit: --message-file is required\n",
		},
		{
			name: "a file that does not exist",
			args: []string{"--message-file", gone},
			code: command.ExitRefused,
			stderr: "derive commit: reading the message (--message-file): open " + gone +
				": no such file or directory\n",
		},
		{
			name:   "a commit type that votes twice",
			args:   []string{"--message-file", file, "--minor-types", "feat", "--silent-types", "feat"},
			code:   command.ExitRefused,
			stderr: "derive: commit type \"feat\" is listed twice\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			if code := Run(append([]string{"derive", "commit"}, tt.args...), &stdout, &stderr); code != tt.code {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tt.code, stderr.String())
			}

			if stdout.Len() != 0 || stderr.String() != tt.stderr {
				t.Errorf("stdout = %q, stderr = %q; want none and %q", stdout.String(), stderr.String(), tt.stderr)
			}
		})
	}
}
