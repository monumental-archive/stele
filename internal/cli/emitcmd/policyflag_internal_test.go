package emitcmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
)

// TestEmitRefusesAnUndeclaredSection: loading is by declared obligation,
// so the smallest document loads everywhere, and each mode refuses, by
// name, the section it needs and the policy does not declare. One row
// per mode and section; none may panic, pass, or judge without it.
func TestEmitRefusesAnUndeclaredSection(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	dir := t.TempDir()
	smallest := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")
	links := filepath.Join(dir, "links")
	clitest.WriteTree(t, links, map[string]string{"x": ""})

	px := clitest.NewInputs(t)
	root, lines := px.Root, px.Subjects
	pin := strings.Repeat("a", 40)
	repo := []string{"--repo", "acme/widget"}
	trusted := append([]string{"--trusted-root", root}, repo...)
	release := append([]string{"--tag", "v1.0.0", "--machinery-digest", pin}, trusted...)
	emitted := append([]string{"--policy-uri", "https://policy.example"}, release...)

	tagged := gittest.New(t)
	tagged.Lightweight("v1.0.0", tagged.Commit("feat: the release"))

	for _, tt := range []struct {
		mode string
		args []string
		want string
	}{
		{
			emitChain,
			append([]string{"--git-dir", dir}, trusted...),
			"the policy declares no source section",
		},
		{
			emitChainAppend,
			append([]string{"--git-dir", dir, "--links", links}, trusted...),
			"the policy declares no source section",
		},
		{
			emitVSA,
			append([]string{"--subjects", lines, "--sboms", lines, "--signer-digest", pin, "--git-dir", tagged.Dir}, emitted...),
			"the policy declares no build section",
		},
		{
			emitSourceVSA,
			append([]string{"--git-dir", dir, "--out", dir + "/o"}, emitted...),
			"the policy declares no source section",
		},
		{
			emitEnrichment,
			append([]string{
				"--tag", "v1.0.0", "--machinery-digest", pin, "--source-revision", pin, "--policy-repo", "acme/canon",
				"--policy-tree", filepath.Dir(smallest),
			}, repo...),
			"the policy declares no build section",
		},
		{
			emitDecision,
			[]string{
				"--tag", "v1.0.0", "--classes", "a", "--proof", "gate=success", "--covered", dir,
				"--predicate-out", dir + "/p", "--subjects-out", dir + "/s",
			},
			"the policy declares no trust.decision",
		},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			got := e.ran(t, append([]string{"emit", tt.mode, "--policy", smallest}, tt.args...))
			if got.Code == command.ExitOK || !strings.Contains(got.Stderr, tt.want) {
				t.Fatalf("%+v, want a refusal saying %q", got, tt.want)
			}
		})
	}
}
