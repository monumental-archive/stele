// `derive facts`: the OCI image metadata a release asserts on its
// images, resolved once before anything is built (#40).
//
// The output contract is `derive version`'s — key=value lines a
// workflow reads directly — because that is what the caller already
// consumes and what the bash wrote into GITHUB_OUTPUT.
//
// The instant is read from a NAMED checkout. The bash reads `git log
// -1` from the current directory, and its own comment records the bug
// that cost: build-pgrx-images once stamped every extension image
// with a canon commit's timestamp, because the script ran in the
// wrong tree. A flag cannot be in the wrong tree by accident.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/imagefacts"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/manifest"
)

// deriveFacts is the mode name.
const deriveFacts = "facts"

// The two archetypes, the caller's vocabulary.
const (
	archetypeVersioned  = "versioned"
	archetypeContinuous = "continuous"
)

// factsHistory is the released checkout, read for exactly two facts:
// which commit is being released, and when it was made. Narrow like
// every other history read here — this verb never writes and never
// walks a range.
type factsHistory interface {
	Tip(ctx context.Context, ref string) (string, error)
	CommitTime(ctx context.Context, rev string) (string, error)
}

// factsArgs is everything `derive facts` reads.
type factsArgs struct {
	archetype     imagefacts.Archetype
	repo          string
	serverURL     string
	gitDir        string
	rev           string
	tree          string
	title         string
	description   string
	noDescription bool
}

// parseFactsArgs reads the flag surface.
func parseFactsArgs(e *deriveEnv, args []string) (*factsArgs, error) {
	fa := &factsArgs{}

	var archetype, version string

	flags := flag.NewFlagSet("stele derive facts", flag.ContinueOnError)
	flags.StringVar(&archetype, "archetype", "",
		"versioned or continuous; a continuous release has no version surface (required)")
	flags.StringVar(&version, "version", "",
		"the version being released; required for versioned, refused for continuous")
	flags.StringVar(&fa.repo, "repo", "", "owner/name being released (required)")
	flags.StringVar(&fa.serverURL, "server-url", "",
		"the forge these facts name, e.g. https://github.com (required). Not defaulted: the source URL "+
			"ships in a signed annotation, and a tool that guessed the host would be asserting where the "+
			"code came from. The licence and description fallbacks read the same forge's API")
	flags.StringVar(&fa.gitDir, "git-dir", "",
		"the RELEASED checkout, whose commit dates the release (required)")
	flags.StringVar(&fa.rev, "rev", "HEAD", "the revision being released")
	flags.StringVar(&fa.tree, "tree", "",
		"tree whose manifest declares the licence and repository; defaults to --git-dir")
	flags.StringVar(&fa.title, "title", "", "editorial title; defaults to the repository's own name")
	flags.StringVar(&fa.description, "description", "",
		"editorial description; defaults to the forge's, omitted when there is none")
	flags.BoolVar(&fa.noDescription, "no-description", false,
		"omit the description annotation without asking the forge — the honest spelling for a release "+
			"with none, and the only one an air-gapped run can make")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	var err error
	if fa.archetype, err = archetypeOf(archetype, version); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	if err := fa.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	if fa.tree == "" {
		fa.tree = fa.gitDir
	}

	return fa, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (fa *factsArgs) check() error {
	switch {
	case fa.repo == "":
		return errors.New("--repo is required")
	case !strings.Contains(fa.repo, "/"):
		return errors.New("--repo must be owner/name")
	case fa.gitDir == "":
		return errors.New("--git-dir is required — the released commit dates the release")
	case fa.serverURL == "":
		return errors.New("--server-url is required — the forge is named, never assumed")
	case fa.noDescription && fa.description != "":
		return errors.New("--no-description and --description contradict each other")
	}

	return nil
}

// runDeriveFacts resolves the fact set and reports it.
func runDeriveFacts(ctx context.Context, e *deriveEnv, fa *factsArgs, out *command.Latch) error {
	owner, repo, _ := strings.Cut(fa.repo, "/")

	// One open, both reads: the revision and its instant are two facts
	// about ONE commit, and reading them through separate handles is
	// how they come to describe different ones.
	history, err := e.openFactsGit(ctx, fa.gitDir)
	if err != nil {
		return err
	}

	revision, err := history.Tip(ctx, fa.rev)
	if err != nil {
		return err
	}

	committed, err := releaseInstant(ctx, history, revision)
	if err != nil {
		return err
	}

	prov := &imagefacts.Provenance{
		ServerURL: fa.serverURL, Repository: fa.repo,
		Revision: revision, Committed: committed,
	}

	if derr := readDeclarations(fa, prov, out); derr != nil {
		return derr
	}

	if prov.Licence == "" {
		if lerr := licenceFromForge(ctx, e, owner, repo, prov, out); lerr != nil {
			return lerr
		}
	}

	editorial := imagefacts.Editorial{Title: fa.title, Description: fa.description}
	//mutants:equivalent logical_binary 5 && == a description beside --no-description is refused by check
	if editorial.Description == "" && !fa.noDescription {
		editorial.Description, err = e.newMetaClient(fa.serverURL).Description(ctx, owner, repo)
		if err != nil {
			return fmt.Errorf("derive facts: %w", err)
		}
	}

	facts, err := imagefacts.Resolve(fa.archetype, prov, editorial)
	if err != nil {
		return err
	}

	return reportFacts(facts, out)
}

// archetypeOf builds the archetype the flags name. The two shapes are
// two types, so the version travels with the archetype that has one.
//
//nolint:ireturn // the sealed archetype is the point
func archetypeOf(name, version string) (imagefacts.Archetype, error) {
	switch name {
	case archetypeVersioned:
		if version == "" {
			return nil, errors.New("--version is required for a versioned release")
		}

		return imagefacts.Versioned{Version: version}, nil
	case archetypeContinuous:
		if version != "" {
			return nil, errors.New("a continuous release has no version surface; --version must not be given")
		}

		return imagefacts.Continuous{}, nil
	}

	return nil, errors.New("--archetype must be versioned or continuous")
}

// releaseInstant reads the released commit's own time. Taken from the
// resolved revision rather than the caller's ref, so the instant and
// the revision cannot name different commits.
func releaseInstant(ctx context.Context, history factsHistory, revision string) (time.Time, error) {
	stamp, err := history.CommitTime(ctx, revision)
	if err != nil {
		return time.Time{}, err
	}

	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("derive facts: %s reported no usable commit date (%q): %w", revision, stamp, err)
	}

	return at, nil
}

// readDeclarations reads what the tree itself says: the licence and,
// where declared, the repository URL the facts are held against.
func readDeclarations(fa *factsArgs, prov *imagefacts.Provenance, out *command.Latch) error {
	if err := declaredLicence(fa, prov, out); err != nil {
		return err
	}

	repository, ok, err := manifest.CargoPackageField(fa.tree, "repository")
	//mutants:unreachable empty_block 16 {...} {} declaredLicence has just read the same manifest
	if err != nil {
		return err
	}

	if ok {
		prov.RepositoryField = repository
	}

	return nil
}

// declaredLicence reads the licence the tree states for itself: the
// package manifest's field, and for a tree with no such field the one
// expression its REUSE.toml declares.
//
// The manifest comes first because it is the narrower statement — the
// licence of the package the image ships — where REUSE.toml speaks for
// the repository. A tree carrying both is not cross-checked, for the
// reason the forge tier is not: a workspace may license its package
// and its repository differently on purpose.
func declaredLicence(fa *factsArgs, prov *imagefacts.Provenance, out *command.Latch) error {
	licence, ok, err := manifest.CargoPackageField(fa.tree, "license")
	if err != nil {
		//mutants:equivalent error_nilify 3 err nil the caller's next read refuses the same manifest in the same words
		return err
	}

	if ok {
		prov.Licence = licence

		out.Logf("licence declared by the manifest: %s", licence)

		return nil
	}

	licence, ok, err = manifest.ReuseLicence(fa.tree)
	if err != nil {
		return err
	}

	if ok {
		prov.Licence = licence

		out.Logf("licence declared by REUSE.toml: %s", licence)
	}

	return nil
}

// licenceFromForge is the fallback for a tree that declares none: the
// forge's own detection over the licence file at the released
// revision.
//
// The tiers are NOT cross-checked against each other, deliberately.
// The in-tree field is the author's declaration; the forge's answer
// is a heuristic reading of one file which flattens `MIT OR
// Apache-2.0` to a single id. They are not independent statements of
// one fact, so a mismatch would mean nothing — unlike the repository
// URL, which is checked precisely because it IS one.
func licenceFromForge(
	ctx context.Context, e *deriveEnv, owner, repo string, prov *imagefacts.Provenance, out *command.Latch,
) error {
	id, ok, err := e.newMetaClient(prov.ServerURL).Licence(ctx, owner, repo, prov.Revision)
	if err != nil {
		return fmt.Errorf("derive facts: %w", err)
	}

	if !ok {
		return fmt.Errorf("derive facts: no derivable licence: the tree declares none and the forge detects"+
			" nothing usable at %s", prov.Revision)
	}

	prov.Licence = id

	out.Logf("licence detected by the forge: %s", id)

	return nil
}

// reportFacts renders the two values a caller consumes, in the
// key=value shape `derive version` established.
func reportFacts(facts *imagefacts.Facts, out *command.Latch) error {
	encoded, err := jsonx.Marshal(facts.Map())
	//mutants:unreachable empty_block 16 {...} {} jsonx.Marshal cannot fail on a map of strings
	if err != nil {
		return fmt.Errorf("derive facts: %w", err)
	}

	out.Logf("facts=%s", encoded)
	out.Logf("epoch=%d", facts.Epoch())

	return nil
}
