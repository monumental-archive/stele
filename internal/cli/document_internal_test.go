// The commands a document tells its reader to run, run: a guide whose
// first command was refused shipped for months, because only its policy
// examples were executed (stele#177).

package cli

import (
	"bytes"
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestMain lets the binary serve as its own stand-in stele
// (internal/standin).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

// steleLine is a line of a script that starts with a stele command.
var steleLine = regexp.MustCompile(`(?m)^[ \t]*stele[ \t]`)

// shellTools are the commands a script may use around its stele lines:
// what puts a run's words in a file and reads them back. None reaches a
// network.
func shellTools() []string { return []string{"cat", "mktemp", "tail", "tee"} }

// plantTool puts the command of that name in dir.
func plantTool(tb testing.TB, dir, name string) {
	tb.Helper()

	tool, err := exec.LookPath(name)
	if err != nil {
		tb.Fatalf("%v", err)
	}

	if err := os.Symlink(tool, filepath.Join(dir, name)); err != nil {
		tb.Fatalf("%v", err)
	}
}

// documentEnv is an environment with nothing behind it but trust
// material, so that a command that verifies gets to what it is to verify.
func documentEnv(tb testing.TB) *command.Env {
	tb.Helper()

	e := clitest.NewEnv(tb)
	e.ResolveTrustedRoot = func(context.Context, trust.RootPlan) ([]byte, error) { return []byte("{}"), nil }
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return clitest.ScriptedBV{}, nil }

	return e
}

// holdScript runs every stele command line of a shell script a document
// gives its reader through the command layer, with the network replaced,
// and fails on one that is refused as a wrong invocation. It returns the
// command lines it ran.
//
// The shell reads the script, so quoting, variables and continued lines
// mean what they mean to the reader: stele is a stand-in that records
// what it was given, and shellTools are the only other commands there
// are. Fewer calls than the script has stele lines is a line nothing ran,
// and fails.
//
// files are what the script's reader already has, by path in the
// directory it all runs in, and vars the variables they set, as
// "key=value". The test is not parallel: it changes directory.
func holdScript(tb testing.TB, script string, files map[string]string, vars ...string) [][]string {
	tb.Helper()

	bash, err := exec.LookPath("bash")
	if err != nil {
		tb.Fatalf("%v", err)
	}

	dir := tb.TempDir()
	clitest.WriteTree(tb, dir, files)
	tb.Chdir(dir)

	steleDir, tools := standin.Plant(tb, "stele", &standin.Spec{}), tb.TempDir()

	for _, name := range shellTools() {
		plantTool(tb, tools, name)
	}

	shell := exec.CommandContext(tb.Context(), bash)
	shell.Env = append(append(os.Environ(), vars...), "PATH="+steleDir+string(os.PathListSeparator)+tools)
	shell.Stdin = strings.NewReader(script)

	// How the script ends is not judged: any other command it names is
	// not there.
	said, err := shell.CombinedOutput()

	calls := standin.Calls(tb, steleDir)
	if want := len(steleLine.FindAllString(script, -1)); len(calls) == 0 || len(calls) < want {
		tb.Fatalf("%d of the script's %d stele line(s) ran: %v\n%s", len(calls), want, err, said)
	}

	// A client a command builds for itself is not one clitest.NewEnv
	// replaces; it finds no way out either.
	for _, name := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		tb.Setenv(name, "http://127.0.0.1:1")
	}

	ran := make([][]string, 0, len(calls))

	for _, call := range calls {
		var stdout, stderr bytes.Buffer

		if code := runTree(tb, documentEnv(tb), call.Args, &stdout, &stderr); code == command.ExitUsage {
			tb.Errorf("stele %s is refused: %s", strings.Join(call.Args, " "), stderr.String())
		}

		ran = append(ran, call.Args)
	}

	return ran
}

// TestAdoptionGuideCommandsRun: every command the adopter guide gives.
func TestAdoptionGuideCommandsRun(t *testing.T) {
	const guide = "../../docs/adoption.md"

	// One document declares what every section of the guide adds.
	policy := clitest.PolicyObject(t, clitest.Fence(t, guide, "json policy-auditor"))
	maps.Copy(policy, clitest.PolicyObject(t, clitest.Fence(t, guide, "json policy-verifier")))

	const artifact = "an artifact"

	line := chain.SHA256Hex([]byte(artifact)) + "  app.tar.gz\n"

	holdScript(t, strings.Join(clitest.Fences(t, guide, "sh"), "\n"), map[string]string{
		"policy.json": string(clitest.MustMarshal(t, policy)),
		"claims.json": `{"rulesReadAt": "2026-01-01T00:00:00Z", "rulesetsUpdatedAt": [], "controls": []}`,

		"subjects.txt": line, "sboms.txt": "",

		"CITATION.cff":    "cff-version: 1.2.0\nversion: 1.0.0\ndate-released: 2026-01-01\n",
		"dist/app.tar.gz": artifact,
		"legs.txt":        "linux-amd64 " + line,
		"bundles/attestations-binaries.intoto.jsonl/bundle.json": "{}",
	}, "GITHUB_SHA="+strings.Repeat("a", 40), "GITHUB_ACTOR=you", "GITHUB_ACTOR_ID=1")
}

// TestHoldScriptReadsAsTheShellDoes: what a command is given is what the
// shell makes of its line.
func TestHoldScriptReadsAsTheShellDoes(t *testing.T) {
	ran := holdScript(t, "stele verify policy \\\n  --policy \"$WHERE\"\nabsent | stele version\n",
		map[string]string{"a policy.json": clitest.Policy}, "WHERE=a policy.json")

	var got []string
	for _, args := range ran {
		got = append(got, strings.Join(args, "|"))
	}

	if want := "verify|policy|--policy|a policy.json\nversion"; strings.Join(got, "\n") != want {
		t.Errorf("ran\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}

// TestHoldScriptRunsAVerifyingStep: the block of a workflow step that
// verifies, keeps what stele said and ends as it did, whole: with its
// optional flag and without.
func TestHoldScriptRunsAVerifyingStep(t *testing.T) {
	const step = `set -euo pipefail
said="$(mktemp)"
status=0
stele verify release --policy "${POLICY}" --repo "${REPO}" \
  --tag v1.2.3 ${SUBJECTS:+--subjects "${SUBJECTS}"} 2>&1 | tee "${said}" || status=$?
cat "${said}" >> "${GITHUB_STEP_SUMMARY}"
echo "verdict=$(tail -n 1 "${said}")" >> "${GITHUB_OUTPUT}"
stele version
exit "${status}"
`

	files := map[string]string{
		"the/policy.json": clitest.MustRead(t, clitest.DeepSnapshot(t, nil).Policy),
		"subjects.sha256": clitest.SubjectSHA + "  app.tar.gz\n",
	}
	bare := []string{"verify", "release", "--policy", "the/policy.json", "--repo", "acme/widget", "--tag", "v1.2.3"}

	for _, tt := range []struct {
		name, subjects string
		want           []string
	}{
		{name: "subjects", subjects: "subjects.sha256", want: append(slices.Clone(bare), "--subjects", "subjects.sha256")},
		{name: "none", want: bare},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ran := holdScript(t, step, files, "POLICY=the/policy.json", "REPO=acme/widget", "SUBJECTS="+tt.subjects,
				"GITHUB_STEP_SUMMARY=summary", "GITHUB_OUTPUT=output")
			if len(ran) != 2 || !slices.Equal(ran[0], tt.want) {
				t.Errorf("ran %q, want %q and the version", ran, tt.want)
			}
		})
	}
}

// TestHoldScriptRefusals: a wrong invocation, a script that gives no
// command, and one with a line the shell never reached.
func TestHoldScriptRefusals(t *testing.T) {
	for _, tt := range []struct{ name, script, want string }{
		{
			name: "a wrong invocation", script: "stele verify\n",
			want: "stele verify is refused: stele verify: a mode is required",
		},
		{name: "no command", script: "echo stele\n", want: "0 of the script's 0 stele line(s) ran"},
		{
			name: "a line not reached", script: "stele help\nexit 3\n  stele version\n",
			want: "1 of the script's 2 stele line(s) ran: exit status 3",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) { tb.Helper(); holdScript(tb, tt.script, nil) })
			if len(got.Said) != 1 || got.Blamed != "" || !strings.HasPrefix(got.Said[0], tt.want) {
				t.Errorf("refused %+v, want one refusal at the call saying %q", got, tt.want)
			}
		})
	}
}
