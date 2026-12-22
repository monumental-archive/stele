// `derive sbom`: the release SBOM read out of the shipped binaries'
// embedded module lists (#46) — never from the source tree, whose scan
// describes what could have been linked rather than what was.

package cli

import (
	"context"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/cargo"
	"github.com/monumental-archive/stele/internal/npm"
	"github.com/monumental-archive/stele/internal/sbom"
)

// deriveSBOM is the mode name.
const deriveSBOM = "sbom"

// The binary-reading seam, swapped only by tests: constructing real
// per-case Go binaries to exercise refusal branches would test the
// toolchain, not the guards.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var readBinary = buildinfo.ReadFile

// sbomArgs is everything `derive sbom` reads.
type sbomArgs struct {
	binaries      []string
	out           string
	expectVersion string
	// expectRevision is the released commit every binary must be
	// stamped with (stele#396).
	expectRevision string

	// The Cargo path: an artifact's own closure, scoped to the package
	// that ships it (.github#492).
	cargoRoot         string
	npmDir            string
	artifact          string
	tree              string
	target            string
	features          string
	noDefaultFeatures bool
	allFeatures       bool
	created           string
	unionOf           string
	unionName         string
}

// parseSBOMArgs reads the flag surface. The binaries are positional:
// they are file paths, and a comma-separated flag would make a legal
// path unspellable.
//
//nolint:gocritic // unnamedResult: the int is an exit code, cli.Run's established vocabulary
func parseSBOMArgs(args []string, stderr io.Writer) (*sbomArgs, int) {
	sa := &sbomArgs{}

	fs := flag.NewFlagSet("stele derive sbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&sa.out, "out", "", "file to write the SPDX document to; empty prints to stdout")
	fs.StringVar(&sa.expectVersion, "expect-version", "",
		"version the pipeline believes it is releasing; refused unless the binaries agree. "+
			"A bare number is read as its v-prefixed tag")
	fs.StringVar(&sa.expectRevision, "expect-revision", "",
		"the commit being released (full hex); refused unless every binary is stamped with it — "+
			"a binary built from another tree carries another tree's inventory")
	fs.StringVar(&sa.cargoRoot, "cargo-package", "",
		"derive from this Cargo package's own resolved closure rather than from binaries — "+
			"the inventory of one artifact, not of the workspace that built it")
	fs.StringVar(&sa.npmDir, "npm-dir", "",
		"derive from the npm package rooted at this directory: its production closure, resolved from the "+
			"lockfile alone — nothing is installed to answer")
	fs.StringVar(&sa.artifact, "artifact", "",
		"display name for the derived artifact (with --cargo-package or --npm-dir); the purl keeps the "+
			"package's real identity. Required when one package builds several artifacts — feature variants "+
			"share a package name, and two inventories claiming to describe one artifact refuse at the union")
	fs.StringVar(&sa.tree, "tree", "", "workspace root to resolve in (with --cargo-package)")
	fs.StringVar(&sa.target, "target", "",
		"target triple the artifact was built for; empty resolves without platform filtering")
	fs.StringVar(&sa.features, "features", "",
		"comma-separated cargo features the artifact was built with. One crate built once per feature set "+
			"ships SEPARATE artifacts whose dependency graphs differ; resolving them alike would assert "+
			"they are identical")
	fs.BoolVar(&sa.noDefaultFeatures, "no-default-features", false,
		"the artifact was built with default features off")
	fs.BoolVar(&sa.allFeatures, "all-features", false, "the artifact was built with every feature on")
	fs.StringVar(&sa.created, "created", "",
		"the artifact's own instant, RFC 3339, never a clock reading (with --cargo-package or --union)")
	fs.StringVar(&sa.unionOf, "union", "",
		"comma-separated per-artifact documents to aggregate into the release view; "+
			"the view is folded from them, never derived a second time")
	fs.StringVar(&sa.unionName, "union-name", "", "the release the aggregated view describes (with --union)")

	if err := fs.Parse(args); err != nil {
		return sa, exitUsage
	}

	sa.binaries = fs.Args()
	if sa.cargoRoot != "" || sa.npmDir != "" || sa.unionOf != "" {
		return sa, exitOK
	}

	if len(sa.binaries) == 0 {
		if _, err := fmt.Fprintln(stderr, "stele derive sbom: at least one binary path is required"); err != nil {
			return sa, exitIO
		}

		return sa, exitUsage
	}

	return sa, exitOK
}

// runDeriveSBOM dispatches the four sources: an artifact's Cargo or
// npm closure, an aggregation of per-artifact documents, or the
// shipped binaries' embedded module lists.
func runDeriveSBOM(sa *sbomArgs, doc io.Writer, out *latch) error {
	sources := 0
	for _, set := range []bool{sa.cargoRoot != "", sa.npmDir != "", sa.unionOf != ""} {
		if set {
			sources++
		}
	}

	switch {
	case sources > 1:
		return errors.New("derive sbom: --cargo-package, --npm-dir and --union are exclusive:" +
			" one artifact, one source")
	case sources == 1:
		// Every one of these stamps --created into an attested document,
		// so a spelling the format does not admit is refused here rather
		// than published for every later consumer to choke on.
		if sa.created != "" {
			if _, err := time.Parse(time.RFC3339, sa.created); err != nil {
				return fmt.Errorf("derive sbom: --created %q is not RFC 3339: %w", sa.created, err)
			}
		}

		switch {
		case sa.cargoRoot != "":
			return runDeriveCargoSBOM(sa, doc, out)
		case sa.npmDir != "":
			return runDeriveNpmSBOM(sa, doc, out)
		}

		return runDeriveUnion(sa, doc, out)
	}

	return runDeriveBinarySBOM(sa, doc, out)
}

// writeInventory admits an inventory this tool derived before a byte
// of it is written (stele#396): the one rule holds on the way out as
// on the way in, so nothing this tool writes needs checking after.
func writeInventory(path string, document *sbom.Document, stream io.Writer, out *latch) error {
	// The engine's refusals already speak as `sbom:`, as Derive's do.
	if err := sbom.Admit(document); err != nil {
		return err
	}

	return writeJSONDoc(path, document, stream, out)
}

// releasedCommitRE is a full git object identifier: SHA-1 or SHA-256.
var releasedCommitRE = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// runDeriveBinarySBOM reads every leg, unions the platform legs, and
// writes the document where asked.
func runDeriveBinarySBOM(sa *sbomArgs, doc io.Writer, out *latch) error {
	document, legs, err := binaryDocument(sa)
	if err != nil {
		return err
	}

	root := document.Packages[0]

	if err := writeInventory(sa.out, document, doc, out); err != nil {
		return err
	}

	out.logf("%s@%s: %d packages, %d platform(s)", root.Name, root.VersionInfo, len(document.Packages), legs)

	return nil
}

// binaryDocument reads every leg's embedded module list into one
// document, checking the stamp against the released commit and the
// version against the release's belief when the caller states them —
// the one derivation `derive sbom` and `derive inventories` both run
// over shipped binaries. It returns the document and how many legs
// it read.
func binaryDocument(sa *sbomArgs) (*sbom.Document, int, error) {
	bins := make([]sbom.Binary, 0, len(sa.binaries))

	for _, path := range sa.binaries {
		info, err := readBinary(path)
		if err != nil {
			return nil, 0, fmt.Errorf("derive sbom: %s: %w", path, err)
		}

		bins = append(bins, sbom.Binary{Name: path, Info: info})
	}

	if sa.expectRevision != "" {
		if !releasedCommitRE.MatchString(sa.expectRevision) {
			return nil, 0, fmt.Errorf("derive sbom: --expect-revision %q is not a full commit identifier", sa.expectRevision)
		}

		if err := sbom.RequireRevision(bins, sa.expectRevision); err != nil {
			return nil, 0, err
		}
	}

	document, err := sbom.Derive(bins, "stele-"+selfVersion())
	if err != nil {
		return nil, 0, err
	}

	root := document.Packages[0]

	// The cross-check, not the source: the version in the document came
	// from the artifact, and the pipeline's belief is only allowed to
	// agree or to stop the release.
	if sa.expectVersion != "" {
		want := sa.expectVersion
		if want[0] != 'v' {
			want = "v" + want
		}

		if root.VersionInfo != want {
			return nil, 0, fmt.Errorf("derive sbom: the binaries are %s@%s but the release believes it is cutting %s — "+
				"the build did not check out the tag it is publishing", root.Name, root.VersionInfo, want)
		}
	}

	return document, len(bins), nil
}

// selfVersion names this binary in the document's creator field, read
// from its own build info the same way `stele version` reports it.
func selfVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}

	return develVersion
}

// The Cargo resolver seam, swapped only by tests: resolving for real
// needs a workspace and a toolchain, which would test cargo rather
// than this wiring.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var newCargoResolver = func() cargo.Resolver { return cargo.Runner{} }

// runDeriveCargoSBOM derives one artifact's inventory from its own
// resolved closure — the .github#492 rule that the unit of description
// is the artifact, because the artifact is the unit of consumption.
func runDeriveCargoSBOM(sa *sbomArgs, doc io.Writer, out *latch) error {
	switch {
	case sa.tree == "":
		return errors.New("derive sbom: --tree is required with --cargo-package")
	case sa.created == "":
		return errors.New("derive sbom: --created is required — an artifact's inventory is dated by the" +
			" artifact, never by the run that described it")
	}

	document, err := cargoDocument(sa)
	if err != nil {
		return err
	}

	if err := writeInventory(sa.out, document, doc, out); err != nil {
		return err
	}

	out.logf("%s: %d packages", document.Name, len(document.Packages))

	return nil
}

// cargoDocument derives one Cargo artifact's inventory from its own
// resolved closure: the one derivation `derive sbom --cargo-package`
// and `derive inventories` both run per artifact.
func cargoDocument(sa *sbomArgs) (*sbom.Document, error) {
	selection, err := cargo.Select(sa.target, splitTypes(sa.features), sa.noDefaultFeatures, sa.allFeatures)
	if err != nil {
		return nil, err
	}

	metadata, err := newCargoResolver().Metadata(context.TODO(), sa.tree, selection)
	if err != nil {
		return nil, err
	}

	root, closure, err := cargo.Closure(metadata, sa.cargoRoot)
	if err != nil {
		return nil, err
	}

	deps := make([]sbom.Package, 0, len(closure))
	for _, pkg := range closure {
		deps = append(deps, sbom.CargoPackage(pkg.Name, pkg.Version))
	}

	return sbom.FromPackages(sa.created, "stele-"+selfVersion(),
		displayAs(sbom.CargoPackage(root.Name, root.Version), sa.artifact), deps)
}

// The npm resolver seam, swapped only by tests, for the reason the
// cargo one is: resolving for real needs a lockfile and a toolchain,
// which would test npm rather than this wiring.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var newNpmResolver = func() npm.Resolver { return npm.Runner{} }

// runDeriveNpmSBOM derives one npm artifact's inventory from its own
// resolved production closure — the wasm-npm class's JS half
// (.github#492 item 2), under the same rule as the Cargo leg: the
// unit of description is the artifact, because the artifact is the
// unit of consumption.
func runDeriveNpmSBOM(sa *sbomArgs, doc io.Writer, out *latch) error {
	if sa.created == "" {
		return errors.New("derive sbom: --created is required — an artifact's inventory is dated by the" +
			" artifact, never by the run that described it")
	}

	tree, err := newNpmResolver().Tree(context.TODO(), sa.npmDir)
	if err != nil {
		return err
	}

	root, closure, err := npm.Closure(tree)
	if err != nil {
		return err
	}

	deps := make([]sbom.Package, 0, len(closure))
	for _, pkg := range closure {
		deps = append(deps, sbom.NpmPackage(pkg.Name, pkg.Version))
	}

	document, err := sbom.FromPackages(sa.created, "stele-"+selfVersion(),
		displayAs(sbom.NpmPackage(root.Name, root.Version), sa.artifact), deps)
	if err != nil {
		return err
	}

	if err := writeInventory(sa.out, document, doc, out); err != nil {
		return err
	}

	out.logf("%s: %d packages", document.Name, len(document.Packages))

	return nil
}

// displayAs renames the root for display when the caller declared an
// artifact name (stele#126): one package built once per feature set
// ships several artifacts sharing a package name, and two inventories
// claiming to describe one artifact refuse at the union — the display
// name is what tells them apart. The purl is already rendered from
// the package's real identity, so advisory matching never sees the
// display name; the rename touches what the document CALLS the
// artifact, never what it IS.
//
//nolint:gocritic // hugeParam: the copy is the point — the caller's root is renamed for display, never mutated
func displayAs(root sbom.Package, artifact string) sbom.Package {
	if artifact != "" {
		root.Name = artifact
	}

	return root
}

// runDeriveUnion folds per-artifact documents into the release view.
// Its input is documents and nothing else, so the view cannot be
// derived a second time from a tree.
func runDeriveUnion(sa *sbomArgs, doc io.Writer, out *latch) error {
	switch {
	case sa.unionName == "":
		return errors.New("derive sbom: --union-name is required — the view must name the release it describes")
	case sa.created == "":
		return errors.New("derive sbom: --created is required, and it is the release's own instant")
	}

	var docs []*sbom.Document

	for path := range strings.SplitSeq(sa.unionOf, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}

		body, err := os.ReadFile(path) //nolint:gosec // the caller names the documents to aggregate
		if err != nil {
			return fmt.Errorf("derive sbom: %w", err)
		}

		// A per-artifact document is admitted on the way in, whoever
		// wrote it: the view must not fold in what a scanner cannot see.
		parsed, err := sbom.AdmitBytes(body)
		if err != nil {
			return fmt.Errorf("derive sbom: %s: %w", path, err)
		}

		docs = append(docs, parsed)
	}

	view, err := sbom.Union(sa.unionName, sa.created, "stele-"+selfVersion(), docs)
	if err != nil {
		return err
	}

	if err := writeInventory(sa.out, view, doc, out); err != nil {
		return err
	}

	out.logf("%s: %d packages aggregated from %d artifact(s)", view.Name, len(view.Packages)-1, len(docs))

	return nil
}
