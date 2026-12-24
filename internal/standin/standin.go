// Package standin is test support: a stand-in for an external tool
// (git, cargo, npm, osv-scanner, cosign) that no test has to write, or
// the repository to track, as an executable.
//
// A test that writes a shell script and then execs it races on Linux
// (stele#320): os.WriteFile holds a write descriptor on the script, a
// concurrent test forks while it is open, the child inherits the
// descriptor, and the exec of the script fails with "text file busy".
// The race is removed rather than retried around: the stand-in is the
// test binary itself, reached through a SYMLINK named for the tool.
// Creating a symlink opens no write descriptor, so there is nothing
// for a concurrent fork to inherit. Nor does a test depend on a tracked
// script's executable bit, which a tool that copies the tree may drop
// (stele#641).
//
// Each package that plants a stand-in calls Main from its TestMain.
// When the test binary was started as a stand-in, Main acts and the
// tests never run; otherwise it runs the tests. Planting a stand-in
// marks the environment, so that every child of this binary acts. What
// a stand-in does is read from a data file beside the symlink — never from the
// environment, because parallel tests cannot set it — and the stand-in
// finds it from the name it was started under, os.Args[0].
//
// A Spec says what a stand-in does with a call. It holds one answer
// (output, error output, exit status) per named argument and one for
// anything else: a call gets the answer of the first of its arguments
// that names one, and the answer for anything else when none does. An
// answer can also be to pass the call on to a real executable. Every
// call is recorded, its arguments and its environment, and Calls reads
// the record back.
package standin

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/rootdir"
)

// Env is the variable that tells a test binary it was started as a
// stand-in, by being there: its value says nothing. Planting sets it
// before a test can start one, so every process a test starts from then
// on inherits it; a runner that scrubbed its child's environment would
// lose it, and none here does.
const Env = "STELE_TEST_STANDIN"

// The two data files beside a planted stand-in.
const (
	// fileSpec is what the stand-in does: its Spec as JSON.
	fileSpec = "spec"

	// fileCalls is where a stand-in records its calls: each a Call as
	// JSON, on a line of its own. Planting creates it empty, so a
	// stand-in never run is told from a directory that holds none.
	fileCalls = "calls"
)

// Exit codes a stand-in uses for its OWN faults, distinct from any
// scripted exit so a broken fixture never reads as the tool's answer.
const (
	exitLost    = 125
	exitBadSpec = 126
)

// ownerRW is the mode of every file a stand-in or its planting writes:
// data, never anything executed.
const ownerRW = 0o600

// Answer is what a stand-in says to one call.
type Answer struct {
	Stdout string
	Stderr string
	Exit   int

	// PassOn, when set, is the path of a real executable that answers in
	// place of the rest: the stand-in becomes it, run with the call's own
	// arguments, streams and environment.
	PassOn string
}

// Call is one recorded run of a stand-in: its arguments, and the
// environment it was started with as "key=value" pairs.
type Call struct {
	Args []string
	Env  []string
}

// String is the call's arguments, quoted. The environment is left out,
// so that a test printing its calls never prints a credential the
// machine's own environment holds.
func (c Call) String() string { return fmt.Sprintf("%q", c.Args) }

// Spec is what one stand-in does when run, in this order: record the
// call, drop Marker into the directory it was run in, replay its
// answer's output and error output, write Write to the path that
// follows the WriteAfter flag in its arguments, and exit with the
// answer's status. An answer that passes the call on takes the place of
// everything after Marker. The zero Spec records the call and exits 0.
type Spec struct {
	// Stdout, Stderr, Exit and PassOn are the answer for anything else: a
	// call none of whose arguments names one of Answers.
	Stdout string
	Stderr string
	Exit   int
	PassOn string

	// Answers holds one answer per named argument. A call gets the
	// answer of the first of its arguments that names one.
	Answers map[string]Answer

	// Marker, when set, is a file name the stand-in creates in its
	// working directory — the proof of WHERE the tool ran.
	Marker string

	// WriteAfter names a flag (e.g. "--bundle"); when set, Write is
	// written to the path given as the argument after it, the way a
	// signer leaves its output where it was told to.
	WriteAfter string
	Write      string
}

// Main is a package's TestMain body: os.Exit(standin.Main(m)).
func Main(m *testing.M) int {
	// The suite runs only where this process is known not to be a
	// stand-in: one that ran it would plant stand-ins of its own.
	if _, planted := os.LookupEnv(Env); !planted {
		return m.Run()
	}

	return Act(os.Args[0], os.Args[1:], os.Stdout, os.Stderr)
}

// Plant puts a stand-in named name into a fresh temporary directory
// and returns the directory, which serves both a runner given the path
// and a PATH lookup.
func Plant(tb testing.TB, name string, s *Spec) string {
	tb.Helper()

	dir := tb.TempDir()
	if err := plant(dir, name, s); err != nil {
		tb.Fatalf("standin: planting %s: %v", name, err)
	}

	return dir
}

// plant writes the stand-in's data files into dir, then the symlink to
// this test binary, and marks the environment its children inherit.
func plant(dir, name string, s *Spec) error {
	exe, err := os.Executable()
	//mutants:equivalent branch_condition 2 err\s!=\snil false os.Executable names any running binary
	//mutants:equivalent empty_block 16 {...} {} os.Executable names any running binary
	if err != nil {
		//mutants:unreachable string_literal 21 "finding\sthis\stest\sbinary:\s%w" "" os.Executable names any running binary
		return fmt.Errorf("finding this test binary: %w", err)
	}

	spec, err := jsonx.Marshal(s)
	//mutants:equivalent branch_condition 2 err\s!=\snil false jsonx.Marshal cannot fail on strings and ints
	//mutants:equivalent empty_block 16 {...} {} jsonx.Marshal cannot fail on strings and ints
	if err != nil {
		//mutants:unreachable string_literal 21 "encoding\sthe\sspec:\s%w" "" jsonx.Marshal cannot fail on strings and ints
		return fmt.Errorf("encoding the spec: %w", err)
	}

	if err := os.WriteFile(filepath.Join(dir, fileSpec), spec, ownerRW); err != nil {
		return fmt.Errorf("writing the spec: %w", err)
	}

	if err := os.WriteFile(filepath.Join(dir, fileCalls), nil, ownerRW); err != nil {
		return fmt.Errorf("creating the record: %w", err)
	}

	if err := os.Symlink(exe, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("linking the test binary: %w", err)
	}

	//mutants:equivalent string_literal 27 "" "mutated" the variable is read for its presence, never its value
	//mutants:equivalent branch_condition 2 err\s!=\snil false os.Setenv cannot fail on these constants
	//mutants:equivalent empty_block 43 {...} {} os.Setenv cannot fail on these constants
	if err := os.Setenv(Env, ""); err != nil {
		//mutants:unreachable string_literal 21 "marking\sthe\senvironment:\s%w" "" os.Setenv cannot fail on these constants
		return fmt.Errorf("marking the environment: %w", err)
	}

	return nil
}

// Calls reads back every call the stand-in in dir was given, in the
// order they came; none when it was never run.
func Calls(tb testing.TB, dir string) []Call {
	tb.Helper()

	raw, err := rootdir.ReadFile(dir, fileCalls)
	if err != nil {
		tb.Fatalf("no stand-in was planted in %s: %v", dir, err)
	}

	calls, err := jsonx.DecodeForeignStream[Call](raw)
	if err != nil {
		tb.Fatalf("the calls recorded in %s: %v", dir, err)
	}

	return calls
}

// Argv reads back the arguments of the one call the stand-in in dir was
// given.
func Argv(tb testing.TB, dir string) []string {
	tb.Helper()

	calls := Calls(tb, dir)
	if len(calls) != 1 {
		tb.Fatalf("the stand-in in %s was run %d times, not once", dir, len(calls))
	}

	return calls[0].Args
}

// Act is the stand-in: argv0 is the name it was started under, looked
// up as the exec layer looked it up, through the PATH this process
// inherited when the name is bare. The symlink that is found is never
// followed: it points at the test binary, not at the data.
//
// A stand-in's own failure is said on stderr, and its code alone
// carries it when stderr is dead too.
func Act(argv0 string, args []string, stdout, stderr io.Writer) int {
	faults := log.New(stderr, "standin: ", 0)

	path, err := exec.LookPath(argv0)
	if err != nil {
		faults.Printf("cannot find myself from %q: %v", argv0, err)

		return exitLost
	}

	answer, err := act(filepath.Dir(path), args, stdout, stderr)
	if err != nil {
		faults.Print(err)

		return exitBadSpec
	}

	return answer.Exit
}

func act(dir string, args []string, stdout, stderr io.Writer) (*Answer, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening its directory: %w", err)
	}

	answer, err := actIn(root, args, stdout, stderr)

	return answer, errors.Join(err, root.Close())
}

// actIn is act inside the stand-in's directory, opened. It returns the
// answer it gave.
func actIn(root *os.Root, args []string, stdout, stderr io.Writer) (*Answer, error) {
	raw, err := root.ReadFile(fileSpec)
	if err != nil {
		return nil, fmt.Errorf("reading the spec: %w", err)
	}

	spec, err := jsonx.DecodeBytes[Spec](raw)
	if err != nil {
		return nil, fmt.Errorf("decoding the spec: %w", err)
	}

	if err := record(root, Call{Args: args, Env: os.Environ()}); err != nil {
		return nil, fmt.Errorf("recording argv: %w", err)
	}

	//mutants:equivalent conditional_binary 5 != > no string orders before "", so > "" is != ""
	if spec.Marker != "" {
		if err := os.WriteFile(spec.Marker, nil, ownerRW); err != nil {
			return nil, fmt.Errorf("dropping the marker: %w", err)
		}
	}

	answer := spec.choose(args)

	//mutants:equivalent conditional_binary 5 != > no string orders before "", so > "" is != ""
	if answer.PassOn != "" {
		return nil, passOn(answer.PassOn, args)
	}

	_, outErr := io.WriteString(stdout, answer.Stdout)
	_, errErr := io.WriteString(stderr, answer.Stderr)

	if err := errors.Join(outErr, errErr); err != nil {
		return nil, fmt.Errorf("replaying stdout and stderr: %w", err)
	}

	//mutants:equivalent conditional_binary 5 != > no string orders before "", so > "" is != ""
	if spec.WriteAfter != "" {
		if err := writeAfter(args, spec.WriteAfter, spec.Write); err != nil {
			return nil, err
		}
	}

	return &answer, nil
}

// record appends one call to the stand-in's record. Encode writes the
// line whole, so calls made at the same time each keep their own.
func record(root *os.Root, call Call) error {
	//mutants:equivalent bitwise_binary 37 | ^ the two flags share no bit, so ^ is |
	f, err := root.OpenFile(fileCalls, os.O_APPEND|os.O_WRONLY, ownerRW)
	if err != nil {
		return fmt.Errorf("opening the record: %w", err)
	}

	return errors.Join(jsonx.Encode(f, call), f.Close())
}

// choose is the answer of the first of args that names one, and the
// answer for anything else when none does.
func (s *Spec) choose(args []string) Answer {
	for _, arg := range args {
		if answer, named := s.Answers[arg]; named {
			return answer
		}
	}

	return Answer{Stdout: s.Stdout, Stderr: s.Stderr, Exit: s.Exit, PassOn: s.PassOn}
}

// passOn replaces this process with tool, so that the tool's streams,
// its exit status and the signals it is sent are its own. It returns
// only when the tool could not be started.
func passOn(tool string, args []string) error {
	//nolint:gosec // G204: the executable the test named, with the arguments its caller gave
	err := syscall.Exec(tool, append([]string{tool}, args...), os.Environ())

	return fmt.Errorf("passing the call on to %s: %w", tool, err)
}

// writeAfter writes content to the path that follows flag in args.
func writeAfter(args []string, flag, content string) error {
	i := slices.Index(args, flag)
	//mutants:equivalent conditional_binary 14 >= == i+1 is never past len(args), so == is >=
	if i < 0 || i+1 >= len(args) {
		return errors.New("argv carries no path after " + flag)
	}

	//nolint:gosec // G703: the path the test handed the tool, as the real tool takes it
	if err := os.WriteFile(args[i+1], []byte(content), ownerRW); err != nil {
		return fmt.Errorf("writing after %s: %w", flag, err)
	}

	return nil
}
