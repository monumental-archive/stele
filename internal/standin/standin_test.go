package standin_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/standin"
)

func TestMain(m *testing.M) {
	os.Exit(standin.Main(m))
}

// TestPlantedStandInActsItsSpec runs a planted stand-in the way every
// runner does — a real exec of the symlink — and reads back each part
// of the spec.
func TestPlantedStandInActsItsSpec(t *testing.T) {
	t.Parallel()

	dir := standin.Plant(t, "tool", &standin.Spec{
		Stdout:     "out\n",
		Stderr:     "err\n",
		Exit:       3,
		Marker:     "ran-here",
		WriteAfter: "--bundle",
		Write:      `{"stub":"bundle"}`,
	})
	work := t.TempDir()
	bundle := filepath.Join(work, "bundle.json")

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "tool"), "sign", "--bundle", bundle, "a b")
	cmd.Dir = work
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	var exitErr *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("Run = %v (stderr %q), want exit 3", err, stderr.String())
	}

	if stdout.String() != "out\n" || stderr.String() != "err\n" {
		t.Errorf("streams = %q / %q", stdout.String(), stderr.String())
	}

	if got := strings.Join(standin.Argv(t, dir), "|"); got != "sign|--bundle|"+bundle+"|a b" {
		t.Errorf("argv = %q", got)
	}

	if _, err := os.Stat(filepath.Join(work, "ran-here")); err != nil {
		t.Errorf("no marker in the working directory: %v", err)
	}

	if raw, err := os.ReadFile(bundle); err != nil || string(raw) != `{"stub":"bundle"}` {
		t.Errorf("bundle = %q, %v", raw, err)
	}
}

// TestBareNameResolvesThroughPATH: a runner with no explicit path
// starts the tool by bare name, so os.Args[0] carries no directory and
// the stand-in must find its data the way the exec layer found it.
func TestBareNameResolvesThroughPATH(t *testing.T) {
	dir := standin.Plant(t, "tool", &standin.Spec{Stdout: "via PATH"})
	t.Setenv("PATH", dir)

	var stdout, stderr bytes.Buffer
	if code := standin.Act("tool", []string{"x"}, &stdout, &stderr); code != 0 {
		t.Fatalf("Act = %d: %s", code, stderr.String())
	}

	if stdout.String() != "via PATH" {
		t.Errorf("stdout = %q", stdout.String())
	}
}

// TestTheAnswerIsTheFirstNamedArguments: a call gets the answer of the
// first of its arguments that names one, and the answer for anything
// else when none does.
func TestTheAnswerIsTheFirstNamedArguments(t *testing.T) {
	t.Parallel()

	version := standin.Answer{Stdout: "tool 1.0\n"}
	push := standin.Answer{Stderr: "refused\n", Exit: 4}
	other := standin.Answer{Stdout: "o", Stderr: "e", Exit: 9}

	for _, tt := range []struct {
		name string
		args []string
		want standin.Answer
	}{
		{name: "a named argument first", args: []string{"version", "--short"}, want: version},
		{name: "a named argument after others", args: []string{"-C", "dir", "push"}, want: push},
		{name: "no named argument", args: []string{"-C", "dir", "pull"}, want: other},
		{name: "no argument at all", want: other},
		{name: "two named arguments, the first wins", args: []string{"push", "version"}, want: push},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := standin.Plant(t, "tool", &standin.Spec{
				Stdout: other.Stdout, Stderr: other.Stderr, Exit: other.Exit,
				Answers: map[string]standin.Answer{"version": version, "push": push},
			})

			var stdout, stderr bytes.Buffer

			code := standin.Act(filepath.Join(dir, "tool"), tt.args, &stdout, &stderr)
			if got := (standin.Answer{Stdout: stdout.String(), Stderr: stderr.String(), Exit: code}); got != tt.want {
				t.Fatalf("the answer to %q = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}
}

// TestACallIsPassedOn: the real tool runs with the call's own arguments
// and input, its output and exit status are the caller's, and the call
// is recorded.
func TestACallIsPassedOn(t *testing.T) {
	t.Parallel()

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}

	dir := standin.Plant(t, "tool", &standin.Spec{Stdout: "never said", PassOn: sh})
	args := []string{"-c", `cat; echo "$1" >&2; exit 5`, "sh", "a b"}

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "tool"), args...)
	cmd.Stdin = strings.NewReader("the input")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); cmd.ProcessState.ExitCode() != 5 {
		t.Fatalf("Run = %v (stderr %q), want the real tool's exit 5", err, stderr.String())
	}

	if stdout.String() != "the input" || stderr.String() != "a b\n" {
		t.Errorf("streams = %q / %q", stdout.String(), stderr.String())
	}

	if got := standin.Argv(t, dir); !slices.Equal(got, args) {
		t.Errorf("argv = %q, want %q", got, args)
	}
}

// TestEveryCallIsRecorded: a record per call, in order, each argument
// whole whatever it holds, and none before the first.
func TestEveryCallIsRecorded(t *testing.T) {
	t.Parallel()

	dir := standin.Plant(t, "tool", &standin.Spec{})
	if got := standin.Calls(t, dir); len(got) != 0 {
		t.Fatalf("calls before the first = %v", got)
	}

	want := [][]string{{"init", "two\nlines", ""}, {"fetch"}}
	for _, args := range want {
		if code := standin.Act(filepath.Join(dir, "tool"), args, io.Discard, io.Discard); code != 0 {
			t.Fatalf("Act = %d", code)
		}
	}

	same := func(c standin.Call, args []string) bool { return slices.Equal(c.Args, args) }
	if got := standin.Calls(t, dir); !slices.EqualFunc(got, want, same) {
		t.Fatalf("calls = %v, want %q", got, want)
	}
}

// TestACallsEnvironmentIsRecorded: the record holds what the call was
// started with, each value whole, and a printed call leaves it out.
func TestACallsEnvironmentIsRecorded(t *testing.T) {
	t.Parallel()

	dir := standin.Plant(t, "tool", &standin.Spec{})
	env := []string{standin.Env + "=1", "FIRST=two\nlines", "SECOND="}

	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "tool"), "push", "a b")
	cmd.Env = env

	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Run = %v: %s", err, out)
	}

	calls := standin.Calls(t, dir)
	if len(calls) != 1 {
		t.Fatalf("recorded %d calls, want one", len(calls))
	}

	if !slices.Equal(calls[0].Env, env) {
		t.Fatalf("environment = %q, want %q", calls[0].Env, env)
	}

	if got := fmt.Sprint(calls); got != `[["push" "a b"]]` {
		t.Fatalf("the calls print as %s, want their arguments alone", got)
	}
}

// TestANamedArgumentIsAnsweredAndTheRestPassedOn: passing a call on is
// an answer like any other, for a named argument or for anything else.
func TestANamedArgumentIsAnsweredAndTheRestPassedOn(t *testing.T) {
	t.Parallel()

	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Fatal(err)
	}

	canned := standin.Answer{Stdout: "canned\n"}

	for _, tt := range []struct {
		name string
		spec standin.Spec
		args []string
		want string
	}{
		{
			name: "a named argument answered",
			spec: standin.Spec{PassOn: echo, Answers: map[string]standin.Answer{"rev-list": canned}},
			args: []string{"-C", "dir", "rev-list"}, want: "canned\n",
		},
		{
			name: "every other call passed on",
			spec: standin.Spec{PassOn: echo, Answers: map[string]standin.Answer{"rev-list": canned}},
			args: []string{"-C", "dir", "fetch"}, want: "-C dir fetch\n",
		},
		{
			name: "a named argument passed on",
			spec: standin.Spec{Stdout: "canned\n", Answers: map[string]standin.Answer{"fetch": {PassOn: echo}}},
			args: []string{"-C", "dir", "fetch"}, want: "-C dir fetch\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := standin.Plant(t, "tool", &tt.spec)

			out, err := exec.CommandContext(t.Context(), filepath.Join(dir, "tool"), tt.args...).Output()
			if err != nil || string(out) != tt.want {
				t.Fatalf("output = %q, %v, want %q", out, err, tt.want)
			}

			if got := standin.Argv(t, dir); !slices.Equal(got, tt.args) {
				t.Fatalf("argv = %q, want %q", got, tt.args)
			}
		})
	}
}

// refusal is a testing.TB that keeps what a reader refused with.
type refusal struct {
	testing.TB

	said string
}

func (*refusal) Helper() {}

func (r *refusal) Fatalf(format string, args ...any) {
	r.said = fmt.Sprintf(format, args...)

	runtime.Goexit()
}

// TestReadersRefuse: a record that cannot answer the question fails the
// test that asked, and never reads as a stand-in nobody ran.
func TestReadersRefuse(t *testing.T) {
	t.Parallel()

	calls := func(tb testing.TB, dir string) { tb.Helper(); standin.Calls(tb, dir) }
	argv := func(tb testing.TB, dir string) { tb.Helper(); standin.Argv(tb, dir) }

	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		read  func(tb testing.TB, dir string)
		says  string
	}{
		{
			name:  "a directory nothing was planted in",
			setup: func(t *testing.T, dir string) { t.Helper(); remove(t, filepath.Join(dir, "calls")) },
			read:  calls, says: "no stand-in was planted",
		},
		{
			name:  "a record that is not calls",
			setup: func(t *testing.T, dir string) { t.Helper(); write(t, filepath.Join(dir, "calls"), "fetch\n") },
			read:  calls, says: "the calls recorded in",
		},
		{
			name:  "the one call of a stand-in never run",
			setup: func(*testing.T, string) {},
			read:  argv, says: "was run 0 times, not once",
		},
		{
			name: "the one call of a stand-in run twice",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				write(t, filepath.Join(dir, "calls"), `{"Args":["a"]}{"Args":["b"]}`)
			},
			read: argv, says: "was run 2 times, not once",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := standin.Plant(t, "tool", &standin.Spec{})
			tt.setup(t, dir)

			r := &refusal{TB: t}
			done := make(chan struct{})

			go func() {
				defer close(done)

				tt.read(r, dir)
			}()

			<-done

			if !strings.Contains(r.said, tt.says) {
				t.Fatalf("refusal = %q, want it to say %q", r.said, tt.says)
			}
		})
	}
}

// failWriter refuses every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("dead stream") }

// TestStandInGuards: every way a stand-in can fail to act is its own
// exit code, never a scripted answer a test could mistake for the
// tool's.
func TestStandInGuards(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(t *testing.T, dir string) (argv0 string, args []string)
		dead  string
		want  int
		says  string
	}{
		{
			name: "a bare name nowhere on PATH is lost",
			setup: func(*testing.T, string) (string, []string) {
				return "stele-standin-no-such-tool", nil
			},
			want: 125, says: "cannot find myself",
		},
		{
			name: "a missing data file is a broken spec",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				remove(t, filepath.Join(dir, "stdout"))

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "reading the spec",
		},
		{
			name: "an exit file that is not a number is a broken spec",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "exit"), "zero")

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "the exit file",
		},
		{
			name: "an answers file that is not answers is a broken spec",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "answers"), "version")

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "the answers file",
		},
		{
			name: "a call passed on to a tool that is not there",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "pass-on"), filepath.Join(dir, "absent"))

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "passing the call on to",
		},
		{
			name: "an argv record that cannot be written",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				remove(t, filepath.Join(dir, "calls"))
				mkdir(t, filepath.Join(dir, "calls"))

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "recording argv",
		},
		{
			name: "a marker that cannot be dropped",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "marker"), filepath.Join(dir, "absent", "marker"))

				return filepath.Join(dir, "tool"), nil
			},
			want: 126, says: "dropping the marker",
		},
		{
			name: "a dead stdout",
			setup: func(_ *testing.T, dir string) (string, []string) {
				return filepath.Join(dir, "tool"), nil
			},
			dead: "stdout", want: 126, says: "replaying stdout",
		},
		{
			name: "a dead stderr",
			setup: func(_ *testing.T, dir string) (string, []string) {
				return filepath.Join(dir, "tool"), nil
			},
			dead: "stderr", want: 126,
		},
		{
			name: "a write flag with no path after it",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "write-after"), "--bundle")

				return filepath.Join(dir, "tool"), []string{"--bundle"}
			},
			want: 126, says: "no path after --bundle",
		},
		{
			name: "a write flag the argv never carries",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "write-after"), "--bundle")

				return filepath.Join(dir, "tool"), []string{"other"}
			},
			want: 126, says: "no path after --bundle",
		},
		{
			name: "a write target that cannot be written",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()
				write(t, filepath.Join(dir, "write-after"), "--bundle")

				return filepath.Join(dir, "tool"), []string{"--bundle", filepath.Join(dir, "absent", "b")}
			},
			want: 126, says: "writing after --bundle",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := standin.Plant(t, "tool", &standin.Spec{Stdout: "o", Stderr: "e"})
			argv0, args := tt.setup(t, dir)

			var stdout, stderr bytes.Buffer

			var outW, errW io.Writer = &stdout, &stderr

			switch tt.dead {
			case "stdout":
				outW = failWriter{}
			case "stderr":
				errW = failWriter{}
			}

			if code := standin.Act(argv0, args, outW, errW); code != tt.want {
				t.Fatalf("Act = %d, want %d (stderr %q)", code, tt.want, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.says) {
				t.Errorf("stderr = %q, want it to say %q", stderr.String(), tt.says)
			}
		})
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()

	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}
