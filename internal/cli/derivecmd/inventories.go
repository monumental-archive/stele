// `derive inventories`: a release's every inventory in one call
// (stele#396). It was a loop in the canon's publish workflow that
// called `assert plans` and then `derive sbom` once per judged entry,
// and decided in shell which classes could ship together, whether
// every Postgres major was covered, whether a tree tracking a manifest
// could release without a plan, and where the dependency graph stood
// in. Those decisions are evidence rules, so they live here; the
// workflow passes its facts and writes one line.
//
// Which inventory a class owes, and how its documents are named, is
// the class's own declaration in the policy (its inventory kind
// and parameters, its planned prefixes, the sbomSuffix): no class is
// named here. This file is the sequence, the refusals the sequence
// makes, and the placement — nothing else.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/sbom"
)

// deriveInventories is the mode name.
const deriveInventories = "inventories"

// manifestPathspecs are the dependency manifests whose presence means
// a tree has an inventory to derive and must plan it (#492, #537).
func manifestPathspecs() []string {
	return []string{"Cargo.lock", "*/Cargo.lock", "go.mod", "*/go.mod"}
}

// readTrackedManifests reads which dependency manifests the tree's
// index tracks.
func readTrackedManifests(ctx context.Context, tree string) ([]string, error) {
	r, err := gitrepo.Open(ctx, tree)
	if err != nil {
		return nil, err
	}

	return r.TrackedPaths(ctx, manifestPathspecs()...)
}

// dependencyGraph is the one forge read this mode makes.
type dependencyGraph interface {
	DependencyGraphSBOM(ctx context.Context, owner, repo string) ([]byte, error)
}

// releaseInventoriesArgs is the mode's whole argument surface.
type releaseInventoriesArgs struct {
	policy          command.PolicyFlag
	classes         string
	evidenceClasses string
	repo            string
	name            string
	version         string
	created         string
	tree            string
	binariesDir     string
	expectRevision  string
	variants        string
	outDir          string
	plans           []string
}

// parseReleaseInventoriesArgs parses and validates the flags.
func parseReleaseInventoriesArgs(e *deriveEnv, args []string) (*releaseInventoriesArgs, error) {
	ia := &releaseInventoriesArgs{}

	flags := flag.NewFlagSet("stele derive inventories", flag.ContinueOnError)
	ia.policy.Register(flags, ": the plans' judgment and the documents' names (required)")
	flags.StringVar(&ia.classes, "classes", "", "comma-separated classes whose build legs ran (required)")
	flags.StringVar(&ia.evidenceClasses, "evidence-classes", "",
		"comma-separated classes the release's evidence declares, which the plans are judged for"+
			" (required when plans are given)")
	flags.StringVar(&ia.repo, "repo", "", "owner/repo being released (required)")
	flags.StringVar(&ia.name, "name", "", "the release view's base name; empty is the repository's name")
	flags.StringVar(&ia.version, "version", "", "the version being released, with no v prefix (required)")
	flags.StringVar(&ia.created, "created", "", "the released commit's instant, RFC 3339 (required)")
	flags.StringVar(&ia.tree, "tree", ".", "the released tree: cargo resolves in it, git says what it tracks")
	flags.StringVar(&ia.binariesDir, "binaries-dir", "",
		"the shipped binaries, when the release ships only binaries that carry their own inventory")
	flags.StringVar(&ia.expectRevision, "expect-revision", "",
		"the released commit every shipped binary must be stamped with (with --binaries-dir)")
	flags.StringVar(&ia.variants, "variants", "",
		"comma-separated variants the release builds (Postgres majors, for one); every class of the variants"+
			" kind must cover each")
	flags.StringVar(&ia.outDir, "out-dir", "", "where every document is written (required)")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	ia.plans = flags.Args()

	if err := ia.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return ia, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (ia *releaseInventoriesArgs) check() error {
	switch {
	case ia.policy.Path == "":
		return errors.New("--policy is required")
	case strings.Trim(ia.classes, ",") == "":
		return errors.New("--classes is required — a release that ran no build leg ships nothing to describe")
	case !strings.Contains(ia.repo, "/"):
		return errors.New("--repo is required as owner/repo")
	//mutants:equivalent logical_binary 7 || != an empty version has no prefix
	case ia.version == "" || strings.HasPrefix(ia.version, "v"):
		return errors.New("--version is required, with no v prefix: documents are named <doc>-<version>")
	case ia.created == "":
		return errors.New("--created is required — every document is dated by the release, never the run")
	case ia.outDir == "":
		return errors.New("--out-dir is required")
	case len(ia.plans) > 0 && ia.evidenceClasses == "":
		return errors.New("--evidence-classes is required to judge the plans")
	}

	return nil
}

// inventoriesRun is one run's resolved facts.
type inventoriesRun struct {
	// dst is the output directory, opened.
	dst    *os.Root
	e      *deriveEnv
	ia     *releaseInventoriesArgs
	pol    *assert.Policy
	suffix string
	base   string
	out    *command.Latch
}

// runDeriveInventories derives the release's inventories and prints
// the list of documents the release decision covers.
func runDeriveInventories(
	ctx context.Context, e *deriveEnv, ia *releaseInventoriesArgs, doc io.Writer, out *command.Latch,
) error {
	loaded, err := ia.policy.Load()
	if err != nil {
		return fmt.Errorf("derive inventories: %w", err)
	}

	pol := loaded.Assert()

	ev, err := pol.EvidenceSection()
	if err != nil {
		return fmt.Errorf("derive inventories: %w", err)
	}

	dst, err := os.OpenRoot(ia.outDir)
	if err != nil {
		return fmt.Errorf("derive inventories: --out-dir: %w", err)
	}
	//mutants:equivalent statement_removal 2 defer\scommand.CloseSession(dst,\se.Stderr) <removed> exit closes it too
	defer command.CloseSession(dst, e.Stderr)

	run := &inventoriesRun{e: e, ia: ia, dst: dst, pol: pol, suffix: *ev.SBOMSuffix, base: baseName(ia), out: out}

	classes, err := judgeClassCombination(ev, command.SplitTypes(ia.classes))
	if err != nil {
		return err
	}

	var covered []string

	switch {
	case ia.binariesDir != "" && len(classes.planned) == 0:
		covered, err = run.fromBinaries(classes.carries)
	case len(ia.plans) > 0:
		covered, err = run.fromPlans(ctx)
	default:
		covered, err = run.withoutPlans(ctx)
	}

	if err != nil {
		return err
	}

	if out.Err == nil {
		out.Err = jsonx.Encode(doc, covered)
	}

	out.Logf("decision population: %s", strings.Join(quoteAll(covered), ","))

	return nil
}

// classKinds is a release's classes by where their inventory comes from.
type classKinds struct {
	// carries are the classes whose binaries carry their own inventory.
	carries []string
	// planned are the classes whose build legs plan theirs.
	planned []string
}

// judgeClassCombination reads each class's declared inventory kind and
// refuses the class sets no inventory can describe.
func judgeClassCombination(ev *assert.EvidencePolicy, classes []string) (*classKinds, error) {
	kinds := &classKinds{}

	for _, class := range classes {
		cp, ok := ev.Classes[class]

		switch {
		case !ok:
			return nil, fmt.Errorf("derive inventories: class %q is not declared in the policy", class)
		case cp.Inventory == nil:
			return nil, fmt.Errorf("derive inventories: class %q declares no inventory"+
				" (evidence.classes.%s.inventory) — the release cannot say what it owes", class, class)
		//mutants:equivalent conditional_binary 8 == <= every other kind sorts after it
		case *cp.Inventory.Kind == assert.InventoryBinaries:
			kinds.carries = append(kinds.carries, class)
		case cp.Inventory.Kind.Planned():
			kinds.planned = append(kinds.planned, class)
		}
	}

	// A binaries-carry class beside a planning class would take the
	// plan path, where the binaries have no plan to offer, and the
	// release would publish an inventory omitting them (.github#784).
	if len(kinds.carries) > 0 && len(kinds.planned) > 0 {
		return nil, fmt.Errorf(
			"derive inventories: %s cannot yet ship beside %s: the inventory would omit the binaries'"+
				" packages (.github#784)", strings.Join(kinds.carries, ","), strings.Join(kinds.planned, ","),
		)
	}

	return kinds, nil
}

// fromBinaries is the release whose shipped binaries speak for it:
// one inventory, read out of the shipped bytes.
func (r *inventoriesRun) fromBinaries(carries []string) ([]string, error) {
	// An image beside the binaries adds no inventory of its own, but a
	// leg that planned one would be dropped here: the two shapes
	// disagree about what the release ships, and only the caller can
	// say which it meant (#775).
	if len(r.ia.plans) > 0 {
		return nil, errors.New("derive inventories: a build leg emitted an inventory plan while the shipped binaries" +
			" would speak for the whole release — the two describe different artifact sets; declare the classes" +
			" that own the plan, or drop the planning leg")
	}

	bins, err := listFiles(r.ia.binariesDir)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: %w", err)
	}

	if len(bins) == 0 {
		return nil, errors.New("derive inventories: the binaries directory holds no binaries — an inventory of" +
			" nothing asserts nothing")
	}

	document, err := binaryDocument(r.e, &sbomArgs{
		binaries: bins, expectVersion: r.ia.version, expectRevision: r.ia.expectRevision,
	})
	if err != nil {
		return nil, err
	}

	if err := r.write(r.viewName(), document); err != nil {
		return nil, err
	}

	r.out.Logf("%s: %d packages from %d binary leg(s) of %s", r.viewName(), len(document.Packages), len(bins),
		strings.Join(carries, ","))

	// The release decides as one release: one population member, the
	// release itself.
	return []string{""}, nil
}

// fromPlans judges the build legs' plans, derives one document per
// judged entry, checks every requested variant is covered, and folds the
// release view from the documents.
func (r *inventoriesRun) fromPlans(ctx context.Context) ([]string, error) {
	entries, err := r.judgePlans()
	if err != nil {
		return nil, err
	}

	docs := make([]*sbom.Document, 0, len(entries))
	planned := make([]plannedEntry, 0, len(entries))
	covered := map[string]bool{}

	for _, e := range entries {
		params, perr := entryParams(e)
		if perr != nil {
			return nil, perr
		}

		document, derr := r.derivePlanned(ctx, e, params)
		if derr != nil {
			return nil, derr
		}

		name := *e.Doc + "-" + r.ia.version + r.suffix
		if werr := r.write(name, document); werr != nil {
			return nil, werr
		}

		r.out.Logf("%s: %d packages", name, len(document.Packages))

		docs = append(docs, document)
		planned = append(planned, plannedEntry{PlanEntry: e, cargoPackage: *params.CargoPackage})
		covered[name] = true
	}

	if cerr := r.coverVariants(planned); cerr != nil {
		return nil, cerr
	}

	view, err := sbom.Union(r.base+"@v"+r.ia.version, r.ia.created, creator(), docs)
	if err != nil {
		return nil, err
	}

	if err := r.write(r.viewName(), view); err != nil {
		return nil, err
	}

	r.out.Logf("%s: %d packages aggregated from %d artifact(s)", r.viewName(), len(view.Packages)-1, len(docs))

	// The view bears no decision of its own (#492): it is not listed.
	list := make([]string, 0, len(covered))
	for name := range covered {
		list = append(list, name)
	}

	sort.Strings(list)

	return list, nil
}

// judgePlans runs `assert plans` over the handed plan files and
// returns the set it judged. A judgment that does not pass is a
// refusal carrying the findings: nothing is derived from plans that
// did not pass.
func (r *inventoriesRun) judgePlans() ([]assert.PlanEntry, error) {
	files := make([]assert.PlanFile, 0, len(r.ia.plans))

	for _, path := range r.ia.plans {
		content, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
		if err != nil {
			return nil, fmt.Errorf("derive inventories: reading a build leg's plan: %w", err)
		}

		files = append(files, assert.PlanFile{Name: path, Content: content})
	}

	rep := assert.Plans(r.pol, command.SplitTypes(r.ia.evidenceClasses), files, report.NewJournal(), r.out.Logf)
	if !rep.Passed() {
		findings := make([]string, 0, len(rep.Findings()))
		for _, f := range rep.Findings() {
			findings = append(findings, f.Subject+": "+f.Assertion+": "+f.Detail)
		}

		return nil, fmt.Errorf("derive inventories: the plans did not pass judgment (%s): %s",
			rep.Verdict(), strings.Join(findings, "; "))
	}

	entries, err := jsonx.DecodeBytes[[]assert.PlanEntry](rep.Judged())
	//mutants:unreachable empty_block 16 {...} {} the judged set is what assert.Plans encoded from this type
	if err != nil {
		return nil, fmt.Errorf("derive inventories: the judged plan set: %w", err)
	}

	return *entries, nil
}

// plannedParams is the cargo closure description a plan entry carries.
type plannedParams struct {
	CargoPackage      *string  `json:"cargoPackage"`
	Features          []string `json:"features,omitempty"`
	NoDefaultFeatures *bool    `json:"noDefaultFeatures,omitempty"`
}

// plannedEntry is one judged entry and the package its closure is of.
type plannedEntry struct {
	assert.PlanEntry

	cargoPackage string
}

// derivePlanned derives one judged entry's document from the tree.
func (r *inventoriesRun) derivePlanned(
	ctx context.Context, e assert.PlanEntry, params *plannedParams,
) (*sbom.Document, error) {
	sa := &sbomArgs{
		cargoRoot: *params.CargoPackage, tree: r.ia.tree, created: r.ia.created,
		features: strings.Join(params.Features, ","),
	}

	if params.NoDefaultFeatures != nil {
		sa.noDefaultFeatures = *params.NoDefaultFeatures
	}

	if e.Artifact != nil {
		sa.artifact = *e.Artifact
	}

	document, err := cargoDocument(ctx, r.e, sa)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: %s: %w", *e.Doc, err)
	}

	return document, nil
}

// entryParams reads the closure description of one judged entry. The
// judgment guards params' charset and leaves their content to the leg
// that derives the document — this one — so a missing package is
// refused here, by the entry's name.
func entryParams(e assert.PlanEntry) (*plannedParams, error) {
	if len(e.Params) == 0 {
		return nil, fmt.Errorf("derive inventories: %s: the plan names no closure (params are absent)", *e.Doc)
	}

	params, err := jsonx.DecodeBytes[plannedParams](e.Params)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: %s: params: %w", *e.Doc, err)
	}

	if params.CargoPackage == nil || *params.CargoPackage == "" {
		return nil, fmt.Errorf("derive inventories: %s: params.cargoPackage is absent — the closure has no root",
			*e.Doc)
	}

	return params, nil
}

// coverVariants refuses a requested variant that a variants class's
// plans do not cover: one crate built once per variant is several
// artifacts, and each owes its own inventory (#492). Every class the
// release ran whose declared kind is variants is judged, by its own
// declared artifact template.
func (r *inventoriesRun) coverVariants(entries []plannedEntry) error {
	variants := command.SplitTypes(r.ia.variants)
	if len(variants) == 0 {
		return nil
	}

	judged := false

	for _, class := range command.SplitTypes(r.ia.classes) {
		inv := r.pol.Evidence.Classes[class].Inventory
		//mutants:equivalent conditional_binary 6 != < every other kind sorts before it
		if *inv.Kind != assert.InventoryVariants {
			continue
		}

		judged = true

		for _, variant := range variants {
			if !coversVariant(entries, class, inv, variant) {
				return fmt.Errorf("derive inventories: --variants names %s but no %s inventory covers it",
					variant, class)
			}
		}
	}

	if !judged {
		return fmt.Errorf("derive inventories: --variants names %s, but no class the release ran declares the"+
			" variants kind", strings.Join(variants, ","))
	}

	return nil
}

// coversVariant reports whether one of the class's judged entries is
// the artifact the class's template names for this variant.
func coversVariant(entries []plannedEntry, class string, inv *assert.InventoryPolicy, variant string) bool {
	return slices.ContainsFunc(entries, func(e plannedEntry) bool {
		return *e.Class == class && e.Artifact != nil && *e.Artifact == inv.VariantArtifact(e.cargoPackage, variant)
	})
}

// withoutPlans is a release no leg planned for: refused when the tree
// tracks a dependency manifest, else the forge's dependency graph.
func (r *inventoriesRun) withoutPlans(ctx context.Context) ([]string, error) {
	tracked, err := r.e.trackedManifests(ctx, r.ia.tree)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: %w", err)
	}

	if len(tracked) > 0 {
		return nil, fmt.Errorf("derive inventories: this release tracks a manifest (%s) but no build leg emitted an"+
			" inventory plan — the per-release inventory is aggregated from per-artifact documents (#492), and the"+
			" artifact-to-package mapping lives in the build leg that holds it (#537); release through a class"+
			" whose build emits plans", strings.Join(tracked, ", "))
	}

	owner, repo, _ := strings.Cut(r.ia.repo, "/")

	raw, err := r.e.newDependencyGraph().DependencyGraphSBOM(ctx, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: %w", err)
	}

	document, err := sbom.AdmitBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("derive inventories: the dependency graph: %w", err)
	}

	if err := r.write(r.viewName(), document); err != nil {
		return nil, err
	}

	r.out.Logf("%s: %d packages from the forge's dependency graph", r.viewName(), len(document.Packages))

	return []string{""}, nil
}

// viewName is the release view's asset name.
func (r *inventoriesRun) viewName() string { return r.base + "-" + r.ia.version + r.suffix }

// write admits one document, as writeInventory does, and writes it into
// the output directory.
func (r *inventoriesRun) write(name string, document *sbom.Document) error {
	if err := sbom.Admit(document); err != nil {
		return err
	}

	f, err := r.dst.Create(name)
	if err != nil {
		return fmt.Errorf("derive inventories: --out-dir: %w", err)
	}

	//mutants:unreachable empty_block 108 {...} {} a file just created refuses a write only on a full or failing disk
	if err := command.EncodeInto(f, func(w io.Writer) error { return jsonx.Encode(w, document) }); err != nil {
		return fmt.Errorf("derive inventories: --out-dir: %s: %w", name, err)
	}

	return nil
}

// baseName is the release view's base: the caller's, else the
// repository's own name, with a leading dot stripped — a dotfile is
// skipped by every glob that collects release assets.
func baseName(ia *releaseInventoriesArgs) string {
	base := ia.name
	if base == "" {
		_, base, _ = strings.Cut(ia.repo, "/")
	}

	return strings.TrimPrefix(base, ".")
}

// listFiles lists every regular file under dir, sorted.
func listFiles(dir string) ([]string, error) {
	var files []string

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.Type().IsRegular() {
			files = append(files, path)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing the binaries: %w", err)
	}

	sort.Strings(files)

	return files, nil
}

// quoteAll renders names for a log line.
func quoteAll(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, fmt.Sprintf("%q", n))
	}

	return out
}
