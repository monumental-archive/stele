// The output-stream guards, swept rather than sampled. Every command
// here writes several times — progress lines, a refusal, a report
// document — and each write has its own guard returning command.ExitIO. A
// sampled test covers the first one and leaves the rest looking like
// success, which is the exact failure the guards exist to prevent: a
// tool whose job is asserting facts must not report success after
// failing to say what it found.

package verifycmd

import (
	"io"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
)

// TestVerifyStreamGuards sweeps the verify verb's four modes in the
// three shapes that write differently: a passing run, a refusal, and
// the --json document.
func TestVerifyStreamGuards(t *testing.T) {
	px := clitest.NewInputs(t)

	base := []string{
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}

	t.Run("a passing vsa run", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})
		e.sweep(t, append([]string{"verify", "vsa"}, base...))
	})

	t.Run("a passing vsa run as json", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})
		e.sweep(t, append([]string{"verify", "vsa", "--json"}, base...))
	})

	t.Run("a refused release run", func(t *testing.T) {
		e := scriptedVerify(
			t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: io.ErrClosedPipe},
		)
		e.sweep(t, append([]string{"verify", "release", "--sboms", px.Subjects}, base...))
	})

	t.Run("a refused release run as json", func(t *testing.T) {
		e := scriptedVerify(
			t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: io.ErrClosedPipe},
		)
		e.sweep(t, append([]string{"verify", "release", "--json", "--sboms", px.Subjects}, base...))
	})

	t.Run("a usage refusal", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.sweep(t, []string{"verify", "vsa", "--policy", px.Policy, "--trusted-root", px.Root})
	})

	t.Run("a chain walk that cannot open history", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.sweep(t, []string{
			"verify", "chain", "--policy", px.Policy, "--trusted-root", px.Root,
			"--repo", "acme/widget", "--git-dir", t.TempDir(),
		})
	})
}
