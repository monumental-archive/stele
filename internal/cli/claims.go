// `derive claims`: the enforcement state, read from the forge at this
// moment, turned into the control claims the emitter signs (#40).
//
// The payload this writes is the type the emitter decodes —
// claims.Payload on both sides of the job boundary. The two stages
// must hold disjoint capabilities (the reading credential can never
// be in the signing job, .github#240), so the payload travels as
// bytes; what it must NOT do is travel as two definitions of one
// shape. The `jq -e` shape check the calling action performs today is
// exactly that second definition, and it goes with this cutover.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// deriveClaims is the mode name.
const deriveClaims = "claims"

// claimsArgs is everything `derive claims` reads.
type claimsArgs struct {
	policy      policyFlag
	repo        string
	branch      string
	canonRoot   string
	canonRef    string
	out         string
	snapshotDir string
	captureDir  string
}

// treeDir is the reviewed org tree as a TreeReader: a directory plus
// the ref that names it, so a gated claim's evidence says which
// reviewed code defined the control.
//
// Reads are confined to the tree by construction — it is opened as a
// root, so a declared path that leaves it is refused rather than
// followed, because the path comes from a policy file and a policy is
// data.
type treeDir struct {
	root *os.Root
	ref  string
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (t treeDir) File(path string) ([]byte, bool, error) {
	content, err := t.root.ReadFile(filepath.FromSlash(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("claims: reading %s from the reviewed tree (--canon-root): %w", path, err)
	}

	return content, true, nil
}

func (t treeDir) Ref() string { return t.ref }

// parseClaimsArgs reads the flag surface.
func parseClaimsArgs(e *env, args []string) (*claimsArgs, error) {
	ca := &claimsArgs{}

	flags := flag.NewFlagSet("stele derive claims", flag.ContinueOnError)
	ca.policy.register(flags, ", whose source.claims declares the control table (required)")
	flags.StringVar(&ca.repo, "repo", "", "owner/name whose enforcement state is read (required)")
	flags.StringVar(&ca.branch, "branch", "", "branch the claims are derived for (required)")
	flags.StringVar(&ca.canonRoot, "canon-root", "",
		"reviewed org tree a gated claim rests on; required when the table declares gatedTask properties")
	flags.StringVar(&ca.canonRef, "canon-digest", "",
		"the ref naming that tree, recorded in gated evidence")
	flags.StringVar(&ca.out, "out", "", "file to write the claims payload to; empty prints to stdout")
	flags.StringVar(&ca.snapshotDir, "snapshot", "", "replay a captured snapshot directory instead of the live API")
	flags.StringVar(&ca.captureDir, "capture", "", "record every live answer into this directory while reading")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := ca.check(); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	return ca, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (ca *claimsArgs) check() error {
	switch {
	case ca.policy.path == "":
		return errors.New("--policy is required")
	case ca.repo == "":
		return errors.New("--repo is required")
	case !strings.Contains(ca.repo, "/"):
		return errors.New("--repo must be owner/name")
	case ca.branch == "":
		return errors.New("--branch is required")
	case ca.snapshotDir != "" && ca.captureDir != "":
		return errors.New("--snapshot and --capture are exclusive: replay reads, capture writes")
	}

	return nil
}

// runDeriveClaims loads the table, reads enforcement, and writes the
// payload.
func runDeriveClaims(ctx context.Context, e *env, ca *claimsArgs, doc io.Writer, out *latch) error {
	table, err := claimsTable(&ca.policy)
	if err != nil {
		return err
	}

	if table.NeedsTree() && ca.canonRoot == "" {
		return errors.New("derive claims: the table declares gatedTask properties, so --canon-root is required —" +
			" a claim carried by the gate rests on the reviewed tree that defines it")
	}

	if table.NeedsTree() && ca.canonRef == "" {
		return errors.New("derive claims: --canon-digest is required beside --canon-root — a gated claim's" +
			" evidence names the tree it rests on, and an unnamed tree is not evidence")
	}

	var rules gh.RulesReader

	switch {
	case ca.snapshotDir != "":
		s, serr := openSnapshot(ca.snapshotDir)
		if serr != nil {
			return fmt.Errorf("derive claims: %w", serr)
		}
		defer closeSession(s, e.stderr)

		rules = s
	case ca.captureDir != "":
		c, cerr := openCapture(e.newClient(), ca.captureDir)
		if cerr != nil {
			return fmt.Errorf("derive claims: %w", cerr)
		}
		defer closeSession(c, e.stderr)

		rules = c
	default:
		rules = e.newClient()
	}

	// A table that rests nothing on the tree never asks for it.
	var tree claims.TreeReader

	if table.NeedsTree() {
		root, rerr := os.OpenRoot(ca.canonRoot)
		if rerr != nil {
			return fmt.Errorf("derive claims: opening the reviewed tree (--canon-root): %w", rerr)
		}
		defer closeSession(root, e.stderr)

		tree = treeDir{root: root, ref: ca.canonRef}
	}

	owner, repo, _ := strings.Cut(ca.repo, "/")

	deriver := &claims.Deriver{
		Rules: rules,
		Tree:  tree,
		Now:   func() time.Time { return time.Now().UTC() },
		Log:   out.logf,
	}

	payload, err := deriver.Derive(ctx, table, owner, repo, ca.branch)
	if err != nil {
		return err
	}

	// The producing side validates what the consuming side will
	// validate, with the same code. A payload that would be refused at
	// the emitter must not leave here looking like an answer.
	if err := payload.Validate(); err != nil {
		return err
	}

	if err := writeJSONDoc(ca.out, payload, doc, out); err != nil {
		return err
	}

	out.logf("claims: %d control(s) over %s@%s", len(*payload.Controls), ca.repo, ca.branch)

	return nil
}

// claimsTable loads the policy and returns its declared control
// table, refusing at USE when the section is undeclared — the
// universality law: absent means the obligation does not exist, and
// the verb that needs it says so by name.
func claimsTable(policyAt *policyFlag) (*claims.Table, error) {
	doc, err := policyAt.load()
	if err != nil {
		return nil, fmt.Errorf("derive claims: %w", err)
	}

	if doc.Source == nil || doc.Source.Claims == nil {
		return nil, errors.New("derive claims: the policy declares no source.claims table — the control table is" +
			" an obligation an org declares, and this one has not")
	}

	return doc.Source.Claims, nil
}

// writeJSONDoc places one document: the file --out names, or the document
// stream when unnamed. The latch is passed for its error latch alone,
// so a failed document write is the same exitIO every other stream
// failure is.
func writeJSONDoc(path string, doc any, stream io.Writer, out *latch) error {
	if path == "" {
		if out.err == nil {
			out.err = jsonx.Encode(stream, doc)
		}

		return nil
	}

	if err := writeDoc("--out", path, sharedRW, func(w io.Writer) error { return jsonx.Encode(w, doc) }); err != nil {
		return fmt.Errorf("derive: %w", err)
	}

	return nil
}
