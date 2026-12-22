// Package cli owns argument dispatch for the stele command. Run is the
// whole surface: it never calls os.Exit and never touches process
// globals, so every path — the guard branches above all — is reachable
// from a table test.
package cli

import (
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

// The multi-mode verbs.
const (
	verbVerify = "verify"
	verbEmit   = "emit"
	verbDerive = "derive"
	verbAssert = "assert"
	verbLevel  = "level"
)

// The bare commands. cmdVersion reports the binary's own build version —
// distinct from the derive mode that happens to share the word.
const (
	cmdHelp    = "help"
	cmdVersion = "version"
)

// develVersion is the toolchain's stamp for a build no tag names.
const develVersion = "(devel)"

// The exit codes this package owns. The judging verbs add their own
// two — exitRefused (1) in verify.go, exitBlind (4) in assert.go —
// beside the verdicts that produce them; all five are printed by
// `stele help` and enumerated in MAINTENANCE.md, which
// surface_internal_test.go holds to the binary.
const (
	exitOK    = 0
	exitUsage = 2
	exitIO    = 3
)

// Run dispatches args and reports the process exit code. Output-stream
// failures are their own exit code rather than a swallowed error: a
// tool whose job is asserting facts must not report success after
// failing to write its output.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := usage(stderr); err != nil {
			return exitIO
		}

		return exitUsage
	}

	node := tree()
	path := node.name

	for node.run == nil {
		if len(args) == 0 {
			return say(stderr, exitUsage, "%s", node.missing(path))
		}

		if node.flags != nil && strings.HasPrefix(args[0], "-") {
			return node.flags(args, stdout, stderr)
		}

		sub := node.sub(args[0])
		if sub == nil {
			return say(stderr, exitUsage, "%s", node.unknown(path, args[0]))
		}

		node, args = sub, args[1:]
		path += " " + sub.name
	}

	return node.run(args, stdout, stderr)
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
--repo --version|--run --release-view --verify-policy];
derive vex-subjects takes --policy --decision... --org|--repo
[--snapshot --out --unsigned-only --store]; derive signer-digest takes --policy
--workflows|--workflow [--repo]; derive subjects takes --policy
--class --expected --dir [--subjects-out --leg-subjects-out
--registry-subjects-out]; derive inventory-plan takes --class --policy
[--dir --version | --crate-dir --variant] [--out]; derive inventories
takes --policy --classes --repo --version --created --out-dir
[--evidence-classes --machinery-version --name --tree --binaries-dir
--expect-revision --variants] [<plan>...]; derive population takes --policy
--org|--repo [--tracks --out]; derive classes takes --policy --classes
[--given name=value...]; the other
derive modes take --git-dir [--ref
--tag-prefix --paths --minor-types
--silent-types --zero-major-bumps-minor --release-as]; notes adds [--groups
--group-order --breaking-group --compare-url --release-url --pull-url
--date --changelog]; bump adds [--check --date --expect
--manifest-dir]; release-plan takes the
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

verify flags: --policy --repo; release/vsa add --tag [--subjects
--signer-digest --machinery-digest --assert-policy], and release adds
[--sboms --inventories]. An absent digest is derived from the trees
at the tag, the walk's own resolution, through the release workflow
the publisher's --assert-policy declares (evidence.publish; none is
needed where the signer identity is templated); absent --subjects,
--sboms and their plan are read from the release's own evidence,
which the same policy locates — one of --subjects or --assert-policy
is required. Every derived value is printed; a flag
that is given is used as given. chain adds
--git-dir [--ref]; source-vsa adds --tag --git-dir --assert-policy
--machinery-digest; repro takes --repo --tag --released --rebuilt
[--class --targets --assert-policy --json] and no trust material — a
digest comparison signs nothing; --assert-policy types an UNTYPED
released manifest, --class and --targets scope the judged population
to what the rebuild covered. Its pre-release form takes --repo --tag
--classes --first --rebuild [--rehearsal --json].
verify policy takes exactly one of --assert-policy or --verify-policy,
naming the document to load, and nothing else.
level takes --repo|--org [--ref --notes-ref --tag --json
--shield <path>], where --shield writes a shields.io endpoint document
from the same seal as the report; --org adds [--policy] for the
declared population, and --org --out-dir <dir> with no track publishes
<repo>/<track>.report.json and .shield.json per cell; [--published
<dir>] seeds the empty --out-dir from the board as published, measures
over it, and names every cell on which the two disagree (exit 1, or 4
when a cell judged before cannot be judged now). emit adds --machinery-digest --policy-uri; emit chain
adds --git-dir --rev --claims --actor --actor-id [--ref --remote
--clone --committer --genesis --no-append --out], where --no-append
signs and writes the links to --out without appending; emit
chain-append takes --policy --repo --git-dir|--clone --links [--ref
--remote --committer] and no --machinery-digest or --policy-uri, and
verifies, appends and pushes those links holding no signing identity;
emit vsa adds --tag --subjects --sboms --signer-digest
[--out --assert-policy --git-dir --source-verdict --machinery-version];
emit source-vsa takes --tag --assert-policy --git-dir --out
--machinery-version; both vsa modes take --policy-ref --policy-repo
--policy-tree in place of --machinery-digest --policy-uri, the ref
resolved to its commit through one implementation; emit manifest takes --classes --store-vsa
--machinery-tree --assets-dir --bundles-dir --assert-policy
[--leg-lines --registry-lines --rehearsal --out]
and none of the above; emit decision takes --policy --classes --proof
--covered --predicate-out --subjects-out and --tag or --stream
[--inventory --also], and none of the above either.
GITHUB_TOKEN/GH_TOKEN authenticates store reads and the notes push.
`
)

// usage writes the command synopsis.
func usage(w io.Writer) error {
	var text strings.Builder

	text.WriteString(synopsisHead)

	for _, sub := range tree().subs {
		text.WriteString(sub.synopsis())
	}

	text.WriteString(synopsisTail)

	if _, err := io.WriteString(w, text.String()); err != nil {
		return fmt.Errorf("write usage: %w", err)
	}

	return nil
}

// runHelp is `stele help`.
func runHelp(_ []string, stdout, _ io.Writer) int {
	if err := usage(stdout); err != nil {
		return exitIO
	}

	return exitOK
}

// runVersion is `stele version`.
func runVersion(_ []string, stdout, _ io.Writer) int {
	if err := version(stdout); err != nil {
		return exitIO
	}

	return exitOK
}

// version reports the module version stamped into the binary by the Go
// toolchain — read from the shipped bytes, never from a constant that
// could drift from them.
func version(w io.Writer) error {
	ver := develVersion
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		ver = info.Main.Version
	}

	if _, err := fmt.Fprintf(w, "stele %s\n", ver); err != nil {
		return fmt.Errorf("write version: %w", err)
	}

	return nil
}
