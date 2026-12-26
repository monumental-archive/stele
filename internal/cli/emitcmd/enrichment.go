// `emit enrichment`: the build-enrichment predicate (stele#392), the
// canon verify-release.yml's "Compute the enrichment facts" step as
// one call. Which names a claim must and may carry is the verify
// policy's build.enrichment; where each name's bytes come from is this
// command's typed input — a tree, a path, and for the one rows kind
// its tables, prefix and keys — because the contents are the write
// side's concern (stele#86). The org's name-to-file mapping lives in
// the caller's workflow, never here.

package emitcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/verify"
)

// emitEnrichment is the mode name.
const emitEnrichment = "enrichment"

var (
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rowKeyRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// keyedFlag is a repeatable NAME=VALUE, one value per name.
type keyedFlag struct {
	flag   string
	values map[string]string
}

// register declares the flag on a mode's flag set.
func (k *keyedFlag) register(flags *flag.FlagSet, name, usage string) {
	k.flag, k.values = "--"+name, map[string]string{}
	flags.Func(name, usage, k.add)
}

// add reads one NAME=VALUE.
func (k *keyedFlag) add(v string) error {
	name, value, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return fmt.Errorf("%s %q is not <name>=<value>", k.flag, v)
	}

	if _, dup := k.values[name]; dup {
		return fmt.Errorf("%s names %s twice", k.flag, name)
	}

	k.values[name] = value

	return nil
}

// addresses spells where a stranger reads a file on the forge. No
// request is sent through it.
func addresses() *gh.Client {
	//mutants:equivalent string_literal 16 "" "mutated" an address is made without the token
	return gh.New("")
}

// enrichmentArgs is everything the mode reads.
type enrichmentArgs struct {
	policy                            command.PolicyFlag
	policyTree, policyRepo, machinery string
	repo, tag, source, out            string

	// sources holds --file and --rows alike, so the claim lists its
	// dependencies in the order the caller declared them.
	sources                       []emit.Source
	tables, prefixes, files, keys keyedFlag
}

// declare reads one NAME=TREE:PATH, of the flag that declares a source of
// files or, with rows, of rows.
func (ea *enrichmentArgs) declare(flagName, v string, rows *emit.Rows) error {
	name, spec, _ := strings.Cut(v, "=")
	tree, p, _ := strings.Cut(spec, ":")

	switch {
	case name == "" || p == "":
		return fmt.Errorf("%s %q is not <name>=<tree>:<path>", flagName, v)
	case tree != emit.TreePolicy && tree != emit.TreeSource:
		return fmt.Errorf("%s %q: the tree is %s or %s", flagName, v, emit.TreePolicy, emit.TreeSource)
	case !filepath.IsLocal(p) || path.Clean(p) != p:
		return fmt.Errorf("%s %q: the path must be clean and stay inside its tree", flagName, v)
	}

	ea.sources = append(ea.sources, emit.Source{Name: name, Tree: tree, Path: p, Rows: rows})

	return nil
}

// emitEnrichmentCmd runs `stele emit enrichment`.
func emitEnrichmentCmd(ctx context.Context, e *emitEnv, args []string) error {
	ea := &enrichmentArgs{}

	flags := flag.NewFlagSet("stele emit "+emitEnrichment, flag.ContinueOnError)
	ea.policy.Register(flags, ": build.enrichment says which names a claim must and may carry (required)")
	flags.StringVar(&ea.policyTree, "policy-tree", "", "the checkout the policy is read from (required)")
	flags.StringVar(&ea.policyRepo, "policy-repo", "", "owner/repo the policy tree is (required)")
	flags.StringVar(&ea.machinery, "machinery-digest", "",
		"the commit the policy tree is pinned at — the claim's policy pin (required)")
	flags.StringVar(&ea.repo, "repo", "", "owner/repo whose release this is (required)")
	flags.StringVar(&ea.tag, "tag", "", "the release tag (required)")
	flags.StringVar(&ea.source, "source-revision", "",
		"the attested source revision — the commit the release was built from (required)")
	flags.Func("file", "<name>=<tree>:<path>: claim one file, from the policy or the source tree, repeatable",
		func(v string) error { return ea.declare("--file", v, nil) })
	flags.Func("rows", "<name>=<tree>:<path>: claim rows of one TOML table file, repeatable",
		func(v string) error { return ea.declare("--rows", v, &emit.Rows{}) })
	ea.tables.register(flags, "rows-tables", "<name>=<table>,...: the tables a --rows source reads")
	ea.prefixes.register(flags, "rows-prefix", "<name>=<prefix>: what each row's value is claimed under")
	ea.files.register(flags, "rows-file", "<name>=<claimed name>: claim the rows' file itself beside them")
	ea.keys.register(flags, "rows-keys",
		"<name>=<key>,...: the rows the build consumed; empty claims none, and not the file either")
	flags.StringVar(&ea.out, "out", "", "write the predicate here instead of stdout")

	if err := e.Parse(flags, args); err != nil {
		return err
	}

	in, p, err := ea.load()
	if err != nil {
		return command.UsageOf(flags.Name(), err)
	}

	owner, repo, _ := strings.Cut(ea.repo, "/")

	policyTree, err := os.OpenRoot(ea.policyTree)
	if err != nil {
		return command.UsageOf(flags.Name(), fmt.Errorf("the policy tree (--policy-tree): %w", err))
	}
	//mutants:equivalent statement_removal 2 defer\scommand.CloseSession(policyTree,\se.Stderr) <removed> exit closes it
	defer command.CloseSession(policyTree, e.Stderr)

	trees := enrichTrees{args: ea, policyTree: policyTree, owner: owner, repo: repo, forge: e.NewForge()}

	return e.Document(ea.out, func(doc io.Writer, log *command.Latch) error {
		pred, err := emit.Enrichment(ctx, p.Build.Enrichment, in, trees, log.Logf)
		if err != nil {
			return err
		}

		if err := command.Interrupted(ctx); err != nil {
			return err
		}

		return command.WriteJSONDoc(ea.out, pred, doc, log)
	})
}

// load validates every input before a byte is read, and binds the
// claim: the policy's templates expanded for this release, the policy
// document cited at its pin.
func (ea *enrichmentArgs) load() (*emit.EnrichmentInputs, *policy.Policy, error) {
	owner, repo, _ := strings.Cut(ea.repo, "/")
	powner, prepo, _ := strings.Cut(ea.policyRepo, "/")

	switch {
	case ea.policy.Path == "":
		return nil, nil, errors.New("--policy is required")
	case owner == "" || repo == "":
		return nil, nil, errors.New("--repo must be owner/repo")
	case !verify.PlausibleTag(ea.tag):
		return nil, nil, fmt.Errorf("--tag %q is not a plausible release tag", ea.tag)
	case !commitRE.MatchString(ea.source):
		return nil, nil, fmt.Errorf("--source-revision %q is not a commit — enrichment unbound to a revision "+
			"would claim nothing", ea.source)
	case !commitRE.MatchString(ea.machinery):
		return nil, nil, fmt.Errorf("--machinery-digest %q is not a commit — enrichment cannot name its policy",
			ea.machinery)
	case powner == "" || prepo == "":
		return nil, nil, errors.New("--policy-repo must be owner/repo")
	}

	rel, err := policyPathInTree(ea.policyTree, ea.policy.Path)
	if err != nil {
		return nil, nil, err
	}

	raw, err := ea.policy.Read()
	if err != nil {
		return nil, nil, err
	}

	doc, err := policyfile.Load(raw)
	if err != nil {
		return nil, nil, err
	}

	p := doc.Verify()

	if p.Build == nil {
		return nil, nil, errors.New("the policy declares no build section — an enrichment binds to the " +
			"resource and repository it names")
	}

	if err := ea.bindRows(); err != nil {
		return nil, nil, err
	}

	c := verify.Coords{Owner: owner, Repo: repo, Tag: ea.tag}

	return &emit.EnrichmentInputs{
		ResourceURI:      p.Build.ResourceURI.For(c.Owner, c.Repo, c.Tag, c.Version()),
		SourceRepository: p.Build.SourceRepository.For(c.Owner, c.Repo, c.Tag, c.Version()),
		SourceRevision:   ea.source,
		PolicyURI:        addresses().BlobURL(powner, prepo, ea.machinery, rel),
		PolicySHA256:     chain.SHA256Hex(raw),
		PolicyCommit:     ea.machinery,
		Sources:          ea.sources,
	}, p, nil
}

// policyPathInTree is the policy document's path within its tree — the
// address it is cited at. A policy outside the tree it claims to be
// read from has no such address.
func policyPathInTree(tree, policyPath string) (string, error) {
	if tree == "" {
		return "", errors.New("--policy-tree is required")
	}

	rel, err := filepath.Rel(tree, policyPath)
	//mutants:equivalent conditional_binary 5 != false an error comes with no path, which is not local
	//mutants:equivalent logical_binary 5 || right\soperand an error comes with no path, which is not local
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("--policy %s is not inside --policy-tree %s — the policy's address is its path"+
			" in that tree", policyPath, tree)
	}

	return filepath.ToSlash(rel), nil
}

// bindRows attaches each --rows source's parameters, refusing a
// parameter that names no rows source and a rows source missing one.
func (ea *enrichmentArgs) bindRows() error {
	for _, k := range []keyedFlag{ea.tables, ea.prefixes, ea.files, ea.keys} {
		for _, name := range slices.Sorted(maps.Keys(k.values)) {
			if !slices.ContainsFunc(ea.sources, func(s emit.Source) bool { return s.Rows != nil && s.Name == name }) {
				return fmt.Errorf("%s names %s, which no --rows declares", k.flag, name)
			}
		}
	}

	for i := range ea.sources {
		r := ea.sources[i].Rows
		if r == nil {
			continue
		}

		name := ea.sources[i].Name
		tables, prefix := ea.tables.values[name], ea.prefixes.values[name]

		switch {
		case tables == "":
			return fmt.Errorf("--rows %s declares no --rows-tables", name)
		case prefix == "":
			return fmt.Errorf("--rows %s declares no --rows-prefix", name)
		}

		r.Tables = strings.Split(tables, ",")
		r.Prefix = prefix
		r.File = ea.files.values[name]

		keys := strings.ReplaceAll(ea.keys.values[name], " ", "")
		if keys == "" {
			continue
		}

		for key := range strings.SplitSeq(keys, ",") {
			if !rowKeyRE.MatchString(key) {
				return fmt.Errorf("--rows-keys %s must be comma-separated keys, got: %q", name, ea.keys.values[name])
			}

			r.Keys = append(r.Keys, key)
		}
	}

	return nil
}

// enrichTrees reads the policy tree from the checkout and the released
// source through the forge, at the attested revision.
type enrichTrees struct {
	args        *enrichmentArgs
	policyTree  *os.Root
	owner, repo string
	forge       gh.Forge
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (t enrichTrees) Read(ctx context.Context, tree, p string) ([]byte, bool, error) {
	//mutants:equivalent conditional_binary 5 == >= the one other tree sorts before it
	if tree == emit.TreeSource {
		content, ok, err := t.forge.FileAt(ctx, t.owner, t.repo, p, t.args.source)
		if err != nil {
			return nil, false, fmt.Errorf("the forge: %w", err)
		}

		return content, ok, nil
	}

	content, err := t.policyTree.ReadFile(filepath.FromSlash(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("the policy tree (--policy-tree): %w", err)
	}

	return content, true, nil
}

func (t enrichTrees) URI(tree, p string) string {
	//mutants:equivalent conditional_binary 5 == >= the one other tree sorts before it
	if tree == emit.TreeSource {
		return addresses().RawURL(t.owner, t.repo, t.args.source, p)
	}

	powner, prepo, _ := strings.Cut(t.args.policyRepo, "/")

	return addresses().BlobURL(powner, prepo, t.args.machinery, p)
}
