// The surface statements, held to the binary. MAINTENANCE.md is where
// "breaking" acquires a referent, and it had drifted into promising a
// `verify level` mode retired at #125 while omitting the whole assert
// verb, four derive modes and two of the five exit codes (stele#146).
//
// The oracle is the command tree: Run dispatches from it, and both
// refusals and the synopsis are rendered from it, so what it declares
// is what the binary accepts. The documents, which are typed by hand,
// are held to it here.

package cli

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The exit codes this binary can answer with, named where they are
// defined rather than spelled again as literals. The synopsis is held
// to exactly this set, so a sixth code cannot reach a caller
// unannounced — and cannot be announced without existing.
var exitCodes = []string{"0", "1", "2", "3", "4"}

// TestExitCodesAreTheOnesDefined pins the list above to the constants
// beside it: a renumbering that edited one and not the other would
// leave every other test in this file checking the wrong vocabulary.
func TestExitCodesAreTheOnesDefined(t *testing.T) {
	t.Parallel()

	defined := []int{exitOK, exitRefused, exitUsage, exitIO, exitBlind}
	if len(defined) != len(exitCodes) {
		t.Fatalf("%d codes defined, %d under test", len(defined), len(exitCodes))
	}

	for i, code := range defined {
		if got := strconv.Itoa(code); got != exitCodes[i] {
			t.Errorf("code %d is %s, the surface calls it %s", i, got, exitCodes[i])
		}
	}
}

// synopsis renders `stele help`.
func synopsis(t *testing.T) string {
	t.Helper()

	var help bytes.Buffer
	if err := usage(&help); err != nil {
		t.Fatalf("rendering the synopsis: %v", err)
	}

	return help.String()
}

// runVerb enters through Run, the package's one door, with the verb
// before its arguments.
func runVerb(verb string, args []string, stdout, stderr io.Writer) int {
	return Run(append([]string{verb}, args...), stdout, stderr)
}

// verbs is every name after `stele`.
func verbs() []string { return tree().names() }

// commands is every invocable command: the bare ones, the verbs, and
// each verb with each name under it.
func commands() []string {
	var out []string

	for _, verb := range tree().subs {
		out = append(out, "stele "+verb.name)

		for _, name := range verb.names() {
			out = append(out, "stele "+verb.name+" "+name)
		}
	}

	return out
}

// refusedNames reads the names a verb's missing-sub refusal lists.
func refusedNames(t *testing.T, verb string) []string {
	t.Helper()

	var stdout, stderr bytes.Buffer
	if code := Run([]string{verb}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("`stele %s` = %d, want %d", verb, code, exitUsage)
	}

	line, _, _ := strings.Cut(stderr.String(), "\n")

	_, list, ok := strings.Cut(line, " is required: ")
	if !ok {
		t.Fatalf("`stele %s` refuses with %q, which lists nothing", verb, line)
	}

	return strings.Split(strings.ReplaceAll(list, " or ", ", "), ", ")
}

// printedNames reads the names the synopsis prints in a verb's block:
// the lines indented by four spaces and no more, up to the blank line.
func printedNames(t *testing.T, verb string) []string {
	t.Helper()

	_, rest, ok := strings.Cut(synopsis(t), "\n  stele "+verb+" <")
	if !ok {
		t.Fatalf("the synopsis prints no block for %q", verb)
	}

	block, _, _ := strings.Cut(rest, "\n\n")

	var out []string

	for line := range strings.SplitSeq(block, "\n") {
		text, indented := strings.CutPrefix(line, "    ")
		if name, _, _ := strings.Cut(text, " "); indented && name != "" {
			out = append(out, name)
		}
	}

	return out
}

// TestRefusalAndSynopsisShareOneOrder: a verb's two lists of names are
// one list. `derive` printed its modes in one order and refused with
// them in another (stele#585).
func TestRefusalAndSynopsisShareOneOrder(t *testing.T) {
	t.Parallel()

	for _, verb := range tree().subs {
		if verb.run != nil {
			continue
		}

		refused, printed := refusedNames(t, verb.name), printedNames(t, verb.name)
		if !slices.Equal(refused, printed) {
			t.Errorf("`stele %s` refuses with\n  %v\nand the synopsis prints\n  %v", verb.name, refused, printed)
		}
	}
}

// TestRunWalk holds every branch of the walk to its exit code and its
// exact words, and with them the one refusal past the walk that lists
// a verb's subs: the board form's.
func TestRunWalk(t *testing.T) {
	t.Parallel()

	// The board form takes its arguments as they stand, so what Run
	// answers is what the form itself answers.
	var board bytes.Buffer
	if code := levelBoard([]string{"--bogus"}, io.Discard, &board); code != exitUsage {
		t.Fatalf("levelBoard = %d, want %d", code, exitUsage)
	}

	for _, tt := range []struct {
		name   string
		args   []string
		want   int
		stderr string
	}{
		{name: "no arguments", want: exitUsage, stderr: synopsis(t)},
		{
			name: "an unknown command", args: []string{"nope"}, want: exitUsage,
			stderr: "stele: unknown command \"nope\" (run `stele help`)\n",
		},
		{
			name: "verify with no mode", args: []string{"verify"}, want: exitUsage,
			stderr: "stele verify: a mode is required: release, vsa, source-vsa, chain, repro, base or policy\n",
		},
		{
			name: "verify with an unknown mode", args: []string{"verify", "nope"}, want: exitUsage,
			stderr: "stele verify: unknown mode \"nope\" (release, vsa, source-vsa, chain, repro, base, policy)\n",
		},
		{
			name: "derive with no mode", args: []string{"derive"}, want: exitUsage,
			stderr: "stele derive: a mode is required: version, notes, bump, release-plan, sbom, facts, vex, claims," +
				" vex-subjects, signer-digest, subjects, inventories, inventory-plan, population or classes\n",
		},
		{
			name: "derive with an unknown mode", args: []string{"derive", "nope"}, want: exitUsage,
			stderr: "stele derive: unknown mode \"nope\" (version, notes, bump, release-plan, sbom, facts, vex, claims," +
				" vex-subjects, signer-digest, subjects, inventories, inventory-plan, population, classes)\n",
		},
		{
			name: "assert with no target", args: []string{"assert"}, want: exitUsage,
			stderr: "stele assert: a target is required: image-facts, evidence, blast-radius, tags, chains, plans," +
				" permissions, advisories, inventory, signer-certificates or published\n",
		},
		{
			name: "assert with an unknown target", args: []string{"assert", "nope"}, want: exitUsage,
			stderr: "stele assert: unknown target \"nope\" (image-facts, evidence, blast-radius, tags, chains, plans," +
				" permissions, advisories, inventory, signer-certificates, published)\n",
		},
		{
			name: "level with no track", args: []string{"level"}, want: exitUsage,
			stderr: "stele level: a track is required: build, source or dependency\n" +
				"stele level: or --org with --out-dir <dir> to publish every track as its own document\n",
		},
		{
			name: "level with an unknown track", args: []string{"level", "nope"}, want: exitUsage,
			stderr: "stele level: unknown track \"nope\" (build, source, dependency)\n",
		},
		{
			name: "emit with no mode", args: []string{"emit"}, want: exitUsage,
			stderr: "stele emit: a mode is required: chain, chain-append, vsa, source-vsa, manifest, enrichment" +
				" or decision\n",
		},
		{
			name: "emit with an unknown mode", args: []string{"emit", "nope"}, want: exitUsage,
			stderr: "stele emit: unknown mode \"nope\" (chain, chain-append, vsa, source-vsa, manifest, enrichment," +
				" decision)\n",
		},
		{
			name: "a flag where a sub would be, on a verb with that form",
			args: []string{"level", "--bogus"}, want: exitUsage, stderr: board.String(),
		},
		{
			name: "the board form with no track and nowhere to put the answer",
			args: []string{"level", "--org", "acme"}, want: exitUsage,
			stderr: "stele level: a track is required: build, source or dependency\n" +
				"stele level: or --out-dir <dir> to publish every track as its own document\n",
		},
		{
			name: "a flag where a sub would be, on a verb without it", args: []string{"verify", "--bogus"}, want: exitUsage,
			stderr: "stele verify: unknown mode \"--bogus\" (release, vsa, source-vsa, chain, repro, base, policy)\n",
		},
		{name: "a leaf under the root", args: []string{"version"}, want: exitOK},
		{
			name: "a leaf under a verb, given what is left", args: []string{"level", "source", "--repo", "widget"},
			want: exitUsage, stderr: "stele level source: --repo must be owner/repo\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			if got := Run(tt.args, &stdout, &stderr); got != tt.want {
				t.Errorf("Run(%v) = %d, want %d", tt.args, got, tt.want)
			}

			if got := stderr.String(); got != tt.stderr {
				t.Errorf("Run(%v) stderr:\n%s\nwant:\n%s", tt.args, got, tt.stderr)
			}
		})
	}
}

// TestSynopsisBlock pins the layout: a verb's text at column 25, its
// subs' at one column two past the longest name, every further line
// under the text it continues, and a blank line only after a block.
func TestSynopsisBlock(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		node *command
		want string
	}{
		{
			name: "a bare command",
			node: &command{name: "help", about: "show this\nand that"},
			want: "" +
				"  stele help             show this\n" +
				"                         and that\n",
		},
		{
			name: "a verb",
			node: &command{name: "weigh", noun: "thing", about: "weigh one\nthing:", subs: []*command{
				{name: "ox", about: "the heavy\none"},
				{name: "feather", about: "the light one"},
			}},
			want: "" +
				"  stele weigh <thing>    weigh one\n" +
				"                         thing:\n" +
				"    ox       the heavy\n" +
				"             one\n" +
				"    feather  the light one\n" +
				"\n",
		},
	} {
		if got := tt.node.synopsis(); got != tt.want {
			t.Errorf("%s:\n%s\nwant:\n%s", tt.name, got, tt.want)
		}
	}
}

// TestSynopsisNamesEveryExitCode: a caller told 0 and 2 will read a 4
// as a crash. The codes are part of the answer, so they are part of
// the synopsis.
func TestSynopsisNamesEveryExitCode(t *testing.T) {
	t.Parallel()

	block := regexp.MustCompile(`(?s)exit codes: .*?\n\n`).FindString(synopsis(t))
	if block == "" {
		t.Fatal("the synopsis names no exit codes — a caller cannot tell a refusal from a usage error")
	}

	for _, code := range exitCodes {
		if !regexp.MustCompile(`\b` + code + `\b`).MatchString(block) {
			t.Errorf("the synopsis's exit-code line does not name %s", code)
		}
	}
}

// TestMaintenanceStatesTheSurface: every command the binary dispatches
// and every code it can exit with is a row in MAINTENANCE.md. A mode
// that ships undocumented carries no compatibility promise, which is
// the same as having no maintainer.
func TestMaintenanceStatesTheSurface(t *testing.T) {
	t.Parallel()

	doc := maintenance(t)

	for _, command := range commands() {
		if !rowNames(doc, "`"+command+"`") {
			t.Errorf("the binary dispatches %q and MAINTENANCE.md carries no row for it", command)
		}
	}

	for _, code := range exitCodes {
		if !rowNames(doc, "`"+code+"`") {
			t.Errorf("the binary can exit %s and MAINTENANCE.md carries no row for it", code)
		}
	}
}

// TestMaintenanceNamesNothingRetired is the direction that caught the
// original defect: the document promised `verify level` for two
// releases after #125 made level a verb of its own. A promise about a
// command nobody can invoke is worse than no promise — it reads as
// coverage.
func TestMaintenanceNamesNothingRetired(t *testing.T) {
	t.Parallel()

	doc := maintenance(t)
	invocable := commands()
	named := regexp.MustCompile("`(stele [a-z]+(?: [a-z][a-z-]*)?)`")

	for line := range strings.SplitSeq(doc, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}

		for _, m := range named.FindAllStringSubmatch(line, -1) {
			if !slices.Contains(invocable, m[1]) {
				t.Errorf("MAINTENANCE.md promises %q, which the binary does not dispatch", m[1])
			}
		}
	}
}

// TestReadmeNamesEveryVerb holds the third statement of the surface to
// the same dispatch. The README's table is per-verb where
// MAINTENANCE.md's is per-mode — the front door describes, the
// maintenance statement enumerates — so this is the check that fits
// it: a sixth verb cannot ship without the front door acquiring a row
// for it. The fourth statement, the repository description, lives on
// the forge and is checked by reading.
func TestReadmeNamesEveryVerb(t *testing.T) {
	t.Parallel()

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("reading the front door: %v", err)
	}

	for _, verb := range verbs() {
		if verb == "help" || verb == cmdVersion {
			// Not commands the front door describes: one prints the
			// synopsis, the other the build's own version.
			continue
		}

		if !rowNames(string(readme), "`"+verb+"`") {
			t.Errorf("the binary dispatches %q and README.md carries no row for it", verb)
		}
	}
}

// maintenance reads the document, refusing an empty one rather than
// passing every check against nothing.
func maintenance(t *testing.T) string {
	t.Helper()

	doc, err := os.ReadFile("../../MAINTENANCE.md")
	if err != nil {
		t.Fatalf("reading the maintenance statement: %v", err)
	}

	if len(doc) == 0 {
		t.Fatal("MAINTENANCE.md is empty")
	}

	return string(doc)
}

// rowNames reports whether the document carries a table row naming
// this token. A row and not a mention: the surface is an enumeration,
// and a command buried in a sentence is not one the table accounts
// for.
func rowNames(doc, token string) bool {
	for line := range strings.SplitSeq(doc, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "|") && strings.Contains(line, token) {
			return true
		}
	}

	return false
}
