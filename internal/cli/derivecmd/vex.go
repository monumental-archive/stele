// `derive vex`: this release's own coverage document, derived from
// the inventories it ships and the decisions a human recorded (#40).
//
// The input is a set of (subject, inventory) PAIRS from the first
// line of code, not a directory glob resolving to one document. Today
// a caller passes one pair; under per-artifact inventories it passes
// several, and the statements then name the artifact a consumer
// actually holds rather than the release that contained it. Building
// it any other way would mean cutting this mechanism over twice.
//
// The undecided refusal lives here rather than in a judging verb
// because it is not a gate bolted onto a derivation — it IS the
// derivation refusing bad input. A coverage document for a release
// with undecided gate-class findings would be a false claim of
// coverage, which is the same law as `derive bump`'s drift refusal:
// derived state is refused when stale, never silently repaired.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/sbom"
	"github.com/monumental-archive/stele/internal/triage"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vex"
	"github.com/monumental-archive/stele/internal/vexjoin"
)

// deriveVEX is the mode name.
const deriveVEX = "vex"

// vexArgs is everything `derive vex` reads.
type vexArgs struct {
	policy      command.PolicyFlag
	subjects    string
	inventories string
	vexDir      string
	id          string
	released    string
	out         string

	// The coordinates the id and the release view's product derive
	// from (stele#397): a release by its version, a stream publish by
	// its run.
	repo        string
	version     string
	run         string
	releaseView string
}

// subject pairs one artifact identifier with the inventory describing
// it. The identifier is what a statement's product will be, so the
// caller decides the unit of description — the release, or one
// artifact within it. File is the inventory's own name, for a message.
type subject struct {
	product   string
	file      string
	inventory []byte
}

// namedSubject reads the inventory at path, which flagName named, for
// the product it describes.
func namedSubject(flagName, product, path string) (subject, error) {
	inventory, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
	if err != nil {
		return subject{}, fmt.Errorf("derive vex: %s: reading its inventory (%s): %w", product, flagName, err)
	}

	return subject{product: product, file: filepath.Base(path), inventory: inventory}, nil
}

// parseVEXArgs reads the flag surface.
func parseVEXArgs(e *deriveEnv, args []string) (*vexArgs, error) {
	va := &vexArgs{}

	flags := flag.NewFlagSet("stele derive vex", flag.ContinueOnError)
	va.policy.Register(flags, ": blastRadius names the base-layer ecosystems and the author (required)")
	flags.StringVar(&va.subjects, "subjects", "",
		"comma-separated <product-id>=<inventory-path> pairs; one per artifact this release ships "+
			"(this or --inventories)")
	flags.StringVar(&va.inventories, "inventories", "",
		"directory of the inventories to cover, found by the policy's evidence.sbomSuffix; each document's "+
			"own name is its product (this or --subjects)")
	flags.StringVar(&va.vexDir, "vex", "", "directory of recorded *.openvex.json decisions (required)")
	flags.StringVar(&va.id, "id", "",
		"the derived document's identifier; absent, derived from the policy's blastRadius.vexId for --repo with "+
			"--version or --run")
	flags.StringVar(&va.repo, "repo", "", "owner/name the document describes (to derive the id or the release view)")
	flags.StringVar(&va.version, "version", "", "the release's version, without the tag's v (this or --run)")
	flags.StringVar(&va.run, "run", "", "the run that made a stream publish (this or --version)")
	flags.StringVar(&va.releaseView, "release-view", "",
		"the release view's inventory: excluded from --inventories, its product is the policy's "+
			"build.resourceUri for --repo and --version")
	flags.StringVar(&va.released, "released", "",
		"RFC 3339 instant of the release this document describes, never a clock reading (required)")
	flags.StringVar(&va.out, "out", "", "file to write the document to; empty prints to stdout")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := va.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return va, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (va *vexArgs) check() error {
	switch {
	case va.policy.Path == "":
		return errors.New("--policy is required")
	case va.subjects == "" && va.inventories == "":
		return errors.New("--subjects or --inventories is required")
	//mutants:equivalent logical_binary 7 && == a run naming neither is refused above
	case va.subjects != "" && va.inventories != "":
		return errors.New("--subjects and --inventories are exclusive: one subject list, named once")
	case va.vexDir == "":
		return errors.New("--vex is required")
	case va.released == "":
		return errors.New("--released is required")
	}

	return va.checkCoordinates()
}

// checkCoordinates checks the coordinate flags against each other:
// what derives the id, and what names the release view.
func (va *vexArgs) checkCoordinates() error {
	switch {
	case va.version != "" && va.run != "":
		return errors.New("--version and --run are exclusive: a document describes a release or a stream publish, not both")
	case malformedRepo(va.repo):
		return errors.New("--repo must be owner/name")
	//mutants:equivalent logical_binary 40 && == a run naming both is refused above
	case va.id == "" && (va.repo == "" || va.version == "" && va.run == ""):
		return errors.New("--id is required unless --repo with --version or --run derives it from the policy's" +
			" blastRadius.vexId")
	case va.releaseView != "" && (va.repo == "" || va.version == ""):
		return errors.New("--release-view needs --repo and --version: the view's product is the release's resource")
	}

	return nil
}

// parseSubjects reads the pairs. A pair whose product or inventory is
// empty is refused: a statement about "" describes nothing.
func parseSubjects(spec string) ([]subject, error) {
	var out []subject

	for pair := range strings.SplitSeq(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}

		product, inventory, _ := strings.Cut(pair, "=")
		if strings.TrimSpace(product) == "" || strings.TrimSpace(inventory) == "" {
			return nil, fmt.Errorf("derive vex: %q is not <product-id>=<inventory-path>", pair)
		}

		s, err := namedSubject("--subjects", strings.TrimSpace(product), strings.TrimSpace(inventory))
		if err != nil {
			return nil, err
		}

		out = append(out, s)
	}

	if len(out) == 0 {
		return nil, errors.New("derive vex: no subjects — a document describing nothing covers nothing")
	}

	return out, nil
}

// runDeriveVEX scans every inventory, joins, refuses the undecided,
// and renders what the decisions cover.
func runDeriveVEX(ctx context.Context, e *deriveEnv, va *vexArgs, doc io.Writer, out *command.Latch) error {
	policyDoc, err := va.policy.Load()
	if err != nil {
		return fmt.Errorf("derive vex: %w", err)
	}

	br := policyDoc.BlastRadius

	switch {
	case br == nil:
		return fmt.Errorf("derive vex: %s declares no blastRadius section — the base-layer"+
			" classification this derivation reads has no source", va.policy.Path)
	case br.VEXAuthor == nil:
		return fmt.Errorf("derive vex: %s declares no blastRadius.vexAuthor — a document's statements"+
			" are asserted by someone, and only the org can say who", va.policy.Path)
	}

	subjects, err := vexSubjects(va, policyDoc)
	if err != nil {
		return err
	}

	id, err := vexDocumentID(va, br.VEXID)
	if err != nil {
		return fmt.Errorf("derive vex: %w", err)
	}

	released, err := time.Parse(time.RFC3339, va.released)
	if err != nil {
		return fmt.Errorf("derive vex: --released %q is not RFC 3339: %w", va.released, err)
	}

	decisions, err := command.Decisions(va.vexDir)
	if err != nil {
		return fmt.Errorf("derive vex: reading decisions from %s: %w", va.vexDir, err)
	}

	classes := &triage.Policy{BaseEcosystems: br.OSEcosystems}
	scanner := e.NewScanner()

	var (
		coverage  []vex.Coverage
		undecided []string
		rebuilds  int
	)

	for _, s := range subjects {
		split, serr := scanSubject(ctx, classes, scanner, decisions, s)
		if serr != nil {
			return serr
		}

		rebuilds += len(split.Rebuild)

		for i := range split.Undecided {
			undecided = append(undecided, s.product+": "+split.Undecided[i].String())
		}

		for i := range split.Decided {
			coverage = append(coverage, coverageOf(s.product, &split.Decided[i]))
		}

		out.Logf("%s: %d decided, %d undecided, %d on the rebuild cadence",
			s.product, len(split.Decided), len(split.Undecided), len(split.Rebuild))
	}

	// Sealing is where the refusal lives, not here: Render takes only
	// a *vex.Complete, so no caller — this one or a later one — can
	// render a coverage document beside untriaged findings.
	sort.Strings(undecided)

	complete, err := vex.Cover(coverage, undecided)
	if err != nil {
		return fmt.Errorf("derive vex: triage before releasing: %w", err)
	}

	return renderVEX(va, vex.Options{ID: id, Author: *br.VEXAuthor, Released: released}, complete, rebuilds, doc, out)
}

// vexDocumentID is the caller's --id, or the policy's template for a
// release (by version) or a stream publish (by run).
func vexDocumentID(va *vexArgs, ids *assert.VEXIDPolicy) (string, error) {
	if va.id != "" {
		return va.id, nil
	}

	owner, repo, _ := strings.Cut(va.repo, "/")

	if va.version != "" {
		return ids.ReleaseID(owner, repo, va.version)
	}

	return ids.StreamID(owner, repo, va.run)
}

// releaseViewSubject names the release view under the release's
// resource — the policy's build.resourceUri, the definition
// the release verdict names, so the two documents speak for the same
// thing by construction.
func releaseViewSubject(va *vexArgs, vp *policy.Policy) (subject, error) {
	owner, repo, _ := strings.Cut(va.repo, "/")

	product, err := verify.ReleaseResource(vp, verify.Coords{Owner: owner, Repo: repo, Tag: "v" + va.version})
	if err != nil {
		return subject{}, fmt.Errorf("derive vex: %w", err)
	}

	return namedSubject("--release-view", product, va.releaseView)
}

// vexSubjects is the subject list: the caller's pairs, or the
// inventories found in a directory — every regular file carrying the
// policy's SBOM suffix, in name order so the document reads the same
// on every run, each under its own document name. A document with no
// name is refused: a statement about "" describes nothing, and a
// product id composed in its place would be a fact nobody stated.
func vexSubjects(va *vexArgs, doc *policyfile.Document) ([]subject, error) {
	var out []subject

	// The release view leads, as the release's own statements always
	// have; discovery then skips the same file.
	var view os.FileInfo

	if va.releaseView != "" {
		s, err := releaseViewSubject(va, doc.Verify())
		if err != nil {
			return nil, err
		}

		//mutants:unreachable empty_block 54 {...} {} releaseViewSubject has just read the file
		if view, err = os.Stat(va.releaseView); err != nil {
			return nil, fmt.Errorf("derive vex: --release-view: %w", err)
		}

		out = append(out, s)
	}

	if va.inventories == "" {
		pairs, err := parseSubjects(va.subjects)

		return append(out, pairs...), err
	}

	ev, err := doc.Assert().EvidenceSection()
	if err != nil {
		return nil, fmt.Errorf("derive vex: --inventories: %w", err)
	}

	suffix := *ev.SBOMSuffix

	dir, err := os.OpenRoot(va.inventories)
	if err != nil {
		return nil, fmt.Errorf("derive vex: --inventories: %w", err)
	}

	found, err := discoverSubjects(dir, suffix, view)
	//mutants:equivalent assignment_removal 5 err <removed> closing a directory that was only read reports nothing
	if err = errors.Join(err, dir.Close()); err != nil {
		return nil, fmt.Errorf("derive vex: --inventories: %w", err)
	}

	// A release whose only inventory is its view (no per-artifact
	// documents) is a release described whole; with no view, an empty
	// directory describes nothing.
	if len(found) == 0 && view == nil {
		return nil, fmt.Errorf("derive vex: %s holds no *%s inventory — a document describing nothing covers nothing",
			va.inventories, suffix)
	}

	return append(out, found...), nil
}

// discoverSubjects reads every inventory in the directory, opened,
// except the release view when it is one of them.
func discoverSubjects(dir *os.Root, suffix string, view os.FileInfo) ([]subject, error) {
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("listing them: %w", err)
	}

	var out []subject

	for _, e := range entries { // fs.ReadDir returns name order
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}

		//mutants:equivalent logical_binary 40 && == a regular file just listed has a status
		if info, serr := dir.Stat(e.Name()); serr == nil && os.SameFile(info, view) {
			continue
		}

		inventory, rerr := dir.ReadFile(e.Name())
		if rerr != nil {
			return nil, fmt.Errorf("reading %s: %w", e.Name(), rerr)
		}

		s, nerr := discovered(e.Name(), inventory)
		if nerr != nil {
			return nil, nerr
		}

		out = append(out, s)
	}

	return out, nil
}

// spdxName is the one field discovery reads of an inventory.
type spdxName struct {
	Name *string `json:"name"`
}

// discovered is the subject the inventory in file describes, under the
// document's own name.
func discovered(file string, raw []byte) (subject, error) {
	doc, err := jsonx.DecodeForeign[spdxName](raw)
	if err != nil {
		return subject{}, fmt.Errorf("%s is not an inventory document: %w", file, err)
	}

	if doc.Name == nil || strings.TrimSpace(*doc.Name) == "" {
		return subject{}, fmt.Errorf("%s carries no name — its statements would name no product", file)
	}

	return subject{product: *doc.Name, file: file, inventory: raw}, nil
}

// scanSubject scans one inventory and splits its findings.
func scanSubject(
	ctx context.Context, pol *triage.Policy, scanner osv.Scanner, decisions *vexjoin.Decisions, s subject,
) (triage.Split, error) {
	// The inventory is another tool's document as often as this one's
	// (an image scanner's, the forge's dependency graph): admitted
	// before it is scanned, because a versionless PURL is a package
	// the scan cannot see and the coverage below would not cover.
	if _, aerr := sbom.AdmitBytes(s.inventory); aerr != nil {
		return triage.Split{}, fmt.Errorf("derive vex: %s: %w", s.product, aerr)
	}

	report, err := scanner.Scan(ctx, s.inventory)
	if errors.Is(err, osv.ErrZeroPackages) {
		// A scan that read nothing must not report clean: an inventory
		// parsing to zero packages would derive a document asserting
		// coverage of an empty dependency set.
		return triage.Split{}, fmt.Errorf("derive vex: %s: %s parsed to zero packages", s.product, s.file)
	}

	if err != nil {
		return triage.Split{}, fmt.Errorf("derive vex: scanning %s: %w", s.product, err)
	}

	findings, err := pol.Findings(report)
	if err != nil {
		return triage.Split{}, err
	}

	return triage.Join(findings, decisions), nil
}

// coverageOf carries one decision onto one product. The judgment and
// its moment travel from the recorded statement, so the derived
// document asserts what a human decided and when, not what this run
// concluded and now.
func coverageOf(product string, d *triage.Decided) vex.Coverage {
	return vex.Coverage{
		Product:         product,
		Subcomponent:    d.Decision.Purl,
		Advisory:        d.Finding.Key.Advisory(),
		Status:          d.Decision.Status,
		Justification:   d.Decision.Justification,
		ImpactStatement: d.Decision.ImpactStatement,
		ActionStatement: d.Decision.ActionStatement,
		Decided:         d.Decision.Decided,
	}
}

// renderVEX writes the document, or reports honestly that no decision
// applies. Nothing to say is the ordinary outcome, not a failure, and
// saying so in machine-readable form spares the caller a glob.
func renderVEX(
	va *vexArgs, opts vex.Options, complete *vex.Complete, rebuilds int, doc io.Writer, out *command.Latch,
) error {
	document, err := vex.Render(opts, complete)
	if errors.Is(err, vex.ErrNoCoverage) {
		out.Logf("derived=false")
		out.Logf("no recorded decision applies to this release; %d finding(s) on the rebuild cadence", rebuilds)

		return nil
	}

	if err != nil {
		return err
	}

	if err := command.WriteJSONDoc(va.out, document, doc, out); err != nil {
		return err
	}

	out.Logf("derived=true")
	out.Logf("statements=%d", len(document.Statements))

	return nil
}
