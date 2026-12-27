// Package cli owns argument dispatch for the stele command. Run is the
// whole surface: it never calls os.Exit, and it hands the commands the
// process's variables rather than letting one read them, so every path —
// the guard branches above all — is reachable from a table test.
//
// A command's code is its own; what two of them share of the command
// line is in internal/cli/command.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/monumental-archive/stele/internal/cli/assertcmd"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/derivecmd"
	"github.com/monumental-archive/stele/internal/cli/emitcmd"
	"github.com/monumental-archive/stele/internal/cli/levelcmd"
	"github.com/monumental-archive/stele/internal/cli/verifycmd"
)

// The bare commands. cmdVersion reports the binary's own build version —
// distinct from the derive mode that happens to share the word.
const (
	cmdHelp    = "help"
	cmdVersion = "version"
)

// Run dispatches args and reports the process exit code. Output-stream
// failures are their own exit code rather than a swallowed error: a
// tool whose job is asserting facts must not report success after
// failing to write its output.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunContext(context.Background(), args, stdout, stderr)
}

// RunContext is Run for a caller that may interrupt it: when ctx ends,
// what the run started ends with it, and the run could not judge.
func RunContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	e := command.NewEnv(stdout, stderr, os.Getenv)

	return command.Run(ctx, e, tree(e), args)
}

// tree declares the whole surface, in the order the synopsis prints it,
// each command over an environment built on e.
func tree(e *command.Env) *command.Node {
	root := &command.Node{Name: "stele", Noun: "command", Hint: "run `stele help`"}
	root.Bare = func() string { return strings.TrimSuffix(synopsis(root), "\n") }
	root.Subs = []*command.Node{
		{Name: cmdHelp, About: "show this synopsis", Run: func(context.Context, []string) error {
			return say(e.Stdout, "usage", synopsis(root))
		}},
		{Name: cmdVersion, About: "report the build's module version", Run: func(context.Context, []string) error {
			return say(e.Stdout, "version", "stele "+command.Version()+"\n")
		}},
		verifycmd.Command(e),
		derivecmd.Command(e),
		assertcmd.Command(e),
		levelcmd.Command(e),
		emitcmd.Command(e),
	}

	return root
}

// The synopsis's constant text: what surrounds the command blocks the
// tree renders.
const (
	synopsisHead = `stele — SLSA evidence engine and verifier, and the
release engine that produces the evidence

usage:
`
	synopsisTail = `derive sbom flags: [--out --expect-version --expect-revision] <binary>..., or
--cargo-package --tree --created [--target --features
--no-default-features --all-features], or --union --union-name
--created; derive claims
takes --policy --repo --branch [--canon-root --canon-digest --out
--snapshot|--capture]; derive facts takes --archetype --repo --git-dir --server-url
[--version --rev --tree --title --description]; derive vex
takes --policy --subjects|--inventories --vex --released [--out --id
--repo --version|--run --release-view]; derive vex-subjects takes --policy --decision... --org|--repo
[--snapshot --out --unsigned-only --store]; derive signer-digest takes --policy
--workflows|--workflow [--repo]; derive subjects takes --policy
--class --expected --dir [--subjects-out --leg-subjects-out
--registry-subjects-out]; derive inventory-plan takes --class --policy
[--dir --version | --crate-dir --variant] [--out]; derive inventories
takes --policy --classes --repo --version --created --out-dir
[--evidence-classes --name --tree --binaries-dir --expect-revision
--variants] [<plan>...]; derive population takes --policy
--org|--repo [--tracks --out]; derive classes takes --policy --classes
[--given name=value...]; derive commit takes --message-file
[--minor-types --silent-types]; the other
derive modes take --git-dir [--ref
--tag-prefix --paths --compat-record... --minor-types
--silent-types --zero-major-bumps-minor --unpublished --release-as];
notes adds [--groups --group-order --breaking-group --compare-url
--release-url --pull-url --date --changelog]; bump adds [--check
--date --expect --manifest-dir], and under a cargo-virtual-workspace
root, which has no version, judges one member with --check
--manifest-dir; release-plan takes the
notes flags plus [--branch --staging --subject --also --prepare --out].

exit codes: 0 success; 1 refused — a judgment that found divergence,
or a derivation that will not stand; 2 usage error; 3 output-stream
failure; 4 CANNOT_JUDGE, the run could not see enough to judge. "I
found divergence" and "I could not look" are different answers and
never share a code.

Trust material: every verifying verb takes [--trusted-root] for an
offline document, or [--tuf-root --tuf-mirror] for a private Sigstore
instance; naming none resolves one through TUF from the anchor pinned
in this binary.

--policy names the one policy document, on every mode that reads one.

verify flags: --policy --repo; release/vsa add --tag [--subjects
--signer-digest --machinery-digest], and release adds
[--sboms --inventories]. An absent digest is derived from the trees
at the tag, the walk's own resolution, through the release workflow
the policy declares (evidence.publish; none is
needed where the signer identity is templated); absent --subjects,
--sboms and their plan are read from the release's own evidence,
which the policy's evidence section locates — a policy declaring none
needs both flags given. Every derived value is printed; a flag
that is given is used as given. chain adds
--git-dir [--ref]; source-vsa adds --tag --git-dir
--machinery-digest; repro takes --repo --tag --released --rebuilt
[--class --targets --policy --json] and no trust material — a
digest comparison signs nothing; --policy types an UNTYPED
released manifest, --class and --targets scope the judged population
to what the rebuild covered. Its pre-release form takes --repo --tag
--classes --policy --first --rebuild [--rehearsal --json].
verify policy takes --policy, the document to load, and nothing else.
level takes --repo|--org [--ref --notes-ref --tag --json --at-least
<n>|<track>=<n>... --shield <path>], where --ref is absent for the
branch the repository's own HEAD names, --at-least fails the run below
that level (exit 1, or 4 when it could not see) and never changes the
level reported, and --shield writes a shields.io endpoint document
from the same seal as the report; --org adds [--policy] for the
declared population. With no track, --repo judges every track in turn
and exits as the worst of them, taking no --tag or --shield, and
--repo|--org --out-dir <dir> publishes
<repo>/<track>.report.json and .shield.json per cell; [--published
<dir>] seeds the empty --out-dir from the board as published, measures
over it, and names every cell on which the two disagree (exit 1, or 4
when a cell says less than it did because the run could not see). emit
adds --machinery-digest --policy-uri; emit chain adds --git-dir|--clone --committer --rev --claims --actor --actor-id
[--ref --remote --genesis --no-append --out], where --no-append
signs and writes the links to --out without appending; emit
chain-append takes --policy --repo --git-dir|--clone --committer
--links [--ref --remote] and no --machinery-digest or --policy-uri, and
verifies, appends and pushes those links holding no signing identity;
emit vsa adds --tag --subjects --sboms --signer-digest
[--out --git-dir --source-verdict];
emit source-vsa takes --tag --git-dir --out; both vsa modes take
--policy-ref --policy-repo --policy-tree in place of
--machinery-digest --policy-uri, the ref resolved to its commit
through one implementation; emit manifest takes --classes --store-vsa
--machinery-tree --assets-dir --bundles-dir --policy
[--leg-lines --registry-lines --rehearsal --out]
and none of the above; emit decision takes --policy --classes --proof
--covered --predicate-out --subjects-out and --tag or --stream
[--inventory --also], and none of the above either.
GITHUB_TOKEN/GH_TOKEN authenticates store reads and the notes push.
`
)

// synopsis renders the command synopsis of the tree under root.
func synopsis(root *command.Node) string {
	var text strings.Builder

	text.WriteString(synopsisHead)

	for _, sub := range root.Subs {
		text.WriteString(sub.Synopsis())
	}

	text.WriteString(synopsisTail)

	return text.String()
}

// say writes the whole answer of a bare command, which a failure to
// write calls what.
func say(w io.Writer, what, text string) error {
	if _, err := io.WriteString(w, text); err != nil {
		return command.AsOutput(fmt.Errorf("write %s: %w", what, err))
	}

	return nil
}
