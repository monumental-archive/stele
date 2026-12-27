// `emit enrichment` through its command line: the canon shell's invocation shape end
// to end, every refusal of the input before a byte is read (usage, the
// message asserted), the engine's refusals (exit 1), and the streams.
// The released source is a forge snapshot; the policy tree is a
// directory, as the caller's checkout is.

package emitcmd

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/enrichment"
	"github.com/monumental-archive/stele/internal/jsonx"
)

const (
	enrSource    = "1111111111111111111111111111111111111111"
	enrMachinery = "2222222222222222222222222222222222222222"

	// enrBases pins two keys, and the canon's invocation declares one.
	enrBases = `[build]
"14" = "postgres:14@sha256:aa"
"16" = "postgres:16@sha256:cc"

[smoke]
"14" = "postgres:14-t@sha256:bb"
"16" = "postgres:16-t@sha256:dd"
`
)

// enrPolicy is a policy owing the canon's enrichment names.
func enrPolicy(build bool) string {
	doc := `{"issuer": "https://token.example.com",
	  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
	    "verdict": {"verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml"}}`

	if build {
		doc += `, "build": {
	    "buildTypes": {"https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys": ["workflow"]}},
	    "refs": ["refs/tags/{tag}"],
	    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
	    "sourceRepository": "https://github.com/{owner}/{repo}",
	    "targetLevel": "SLSA_BUILD_LEVEL_3", "runnerEnvironments": ["github-hosted"],
	    "enrichment": {"predicateType": "https://acme.example/build-enrichment/v2",
	      "required": ["toolbelt-lock"],
	      "permitted": ["pgrx-base-images", "pgrx-base", "Cargo.lock", "package-lock.json", "mise.toml"]}}`
	}

	return doc + "}"
}

// enrWorld lays out a policy tree and a forge snapshot of the source.
type enrWorld struct {
	env                *emitEnv
	tree, policy, snap string
}

func newEnrWorld(t *testing.T) *enrWorld {
	t.Helper()

	dir := t.TempDir()
	files := filepath.Join("snap", "acme", "widget", "files", enrSource)

	clitest.WriteTree(t, dir, map[string]string{
		"canon/slsa/policy.json":               enrPolicy(true),
		"canon/slsa/no-build.json":             enrPolicy(false),
		"canon/mise/mise.lock":                 "lock",
		"canon/docker/pgrx-base-images.toml":   enrBases,
		"outside.json":                         enrPolicy(true),
		"canon/slsa/broken.json":               `{}`,
		filepath.Join(files, "Cargo.lock"):     "cargo",
		filepath.Join(files, "mise.toml", "x"): "a directory where the file is: the forge read fails",
	})

	e := newEmitTestEnv(t)
	e.reads(clitest.SnapshotAt(t, filepath.Join(dir, "snap")))

	return &enrWorld{
		env:    e,
		tree:   filepath.Join(dir, "canon"),
		policy: filepath.Join(dir, "canon", "slsa", "policy.json"),
		snap:   filepath.Join(dir, "snap"),
	}
}

// args is the canon's invocation, the org's name-to-file mapping
// spelled out where it belongs: in the caller.
func (w *enrWorld) args(extra ...string) []string {
	return append([]string{
		"emit", "enrichment",
		"--policy", w.policy, "--policy-tree", w.tree, "--policy-repo", "acme/canon",
		"--machinery-digest", enrMachinery,
		"--repo", "acme/widget", "--tag", "v1.0.0", "--source-revision", enrSource,
		"--file", "toolbelt-lock=policy:mise/mise.lock",
		"--rows", "pgrx-base=policy:docker/pgrx-base-images.toml",
		"--rows-tables", "pgrx-base=build,smoke",
		"--rows-prefix", "pgrx-base=oci://docker.io/library/",
		"--rows-file", "pgrx-base=pgrx-base-images",
		"--rows-keys", "pgrx-base=14",
		"--file", "Cargo.lock=source:Cargo.lock",
		"--file", "package-lock.json=source:package-lock.json",
	}, extra...)
}

// with is the canon invocation with one flag's value replaced.
func (w *enrWorld) with(flag, value string) []string {
	args := w.args()
	for i := range args {
		if args[i] == flag {
			args[i+1] = value

			break
		}
	}

	return args
}

func sha256Of(b []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestEmitEnrichment(t *testing.T) {
	w := newEnrWorld(t)

	var stdout, stderr bytes.Buffer
	if code := w.env.run(t.Context(), w.args(), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("exit %d\nstderr: %s", code, stderr.String())
	}

	pred, err := jsonx.DecodeBytes[enrichment.Predicate](stdout.Bytes())
	if err != nil {
		t.Fatalf("stdout is not one predicate: %v\n%s", err, stdout.String())
	}

	if verr := pred.Validate(); verr != nil {
		t.Fatalf("the emitted predicate does not validate: %v", verr)
	}

	policyBytes, err := os.ReadFile(w.policy)
	if err != nil {
		t.Fatal(err)
	}

	var rows []string

	for _, d := range pred.ResolvedDependencies {
		if *d.Name == "pgrx-base" {
			rows = append(rows, *d.URI)
		}
	}

	checks := map[string][2]string{
		"resourceUri": {*pred.ResourceURI, "pkg:github/acme/widget@v1.0.0"},
		"sourceRevision": {
			*pred.SourceRevision.URI + "@" + pred.Revision(),
			"https://github.com/acme/widget@" + enrSource,
		},
		"policy.uri": {
			*pred.Policy.URI,
			"https://github.com/acme/canon/blob/" + enrMachinery + "/slsa/policy.json",
		},
		"policy.sha256":    {pred.Policy.Digest["sha256"], sha256Of(policyBytes)},
		"policy.gitCommit": {pred.Policy.Digest["gitCommit"], enrMachinery},
		"names": {
			strings.Join(pred.Names(), ","),
			"toolbelt-lock,pgrx-base-images,pgrx-base,pgrx-base,Cargo.lock",
		},
		"toolbelt-lock.uri": {
			*pred.ResolvedDependencies[0].URI,
			"https://github.com/acme/canon/blob/" + enrMachinery + "/mise/mise.lock",
		},
		"rows": {
			strings.Join(rows, ","),
			"oci://docker.io/library/postgres:14@sha256:aa,oci://docker.io/library/postgres:14-t@sha256:bb",
		},
		"Cargo.lock.uri": {
			*pred.ResolvedDependencies[4].URI,
			"https://raw.githubusercontent.com/acme/widget/" + enrSource + "/Cargo.lock",
		},
	}

	for what, pair := range checks {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", what, pair[0], pair[1])
		}
	}

	if !strings.Contains(stderr.String(), "emit: enrichment: 5 resolved dependencies") {
		t.Errorf("the account did not reach stderr: %q", stderr.String())
	}

	// --out writes the document and moves the account to stdout.
	out := filepath.Join(t.TempDir(), "enrichment.json")

	stdout.Reset()
	stderr.Reset()

	if code := w.env.run(t.Context(), w.args("--out", out), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("--out exit %d: %s", code, stderr.String())
	}

	written, rerr := os.ReadFile(out)
	if rerr != nil || !strings.Contains(string(written), `"toolbelt-lock"`) {
		t.Fatalf("--out wrote %q, %v", written, rerr)
	}
}

func TestEmitEnrichmentInputRefusals(t *testing.T) {
	w := newEnrWorld(t)

	replace := w.with

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no policy", replace("--policy", ""), "--policy is required"},
		{"a repository that is no owner/repo", replace("--repo", "widget"), "--repo must be owner/repo"},
		{"a repository with no owner", replace("--repo", "/widget"), "--repo must be owner/repo"},
		{"no repository", replace("--repo", ""), "--repo must be owner/repo"},
		{"an implausible tag", replace("--tag", "1.0.0 rc"), `--tag "1.0.0 rc" is not a plausible release tag`},
		{
			"a source revision that is no commit — the verdict step's 'stated no source revision'",
			replace("--source-revision", "main"),
			`--source-revision "main" is not a commit — enrichment unbound to a revision would claim nothing`,
		},
		{
			"a machinery digest that is no commit — 'stated no resolved policy pin'",
			replace("--machinery-digest", ""),
			`--machinery-digest "" is not a commit — enrichment cannot name its policy`,
		},
		{
			"a policy repository that is no owner/repo", replace("--policy-repo", "canon"),
			"--policy-repo must be owner/repo",
		},
		{"a policy repository with no owner", replace("--policy-repo", "/canon"), "--policy-repo must be owner/repo"},
		{"no policy repository", replace("--policy-repo", ""), "--policy-repo must be owner/repo"},
		{"no policy tree", replace("--policy-tree", ""), "--policy-tree is required"},
		{
			"a policy outside its tree",
			replace("--policy", filepath.Join(filepath.Dir(w.tree), "outside.json")),
			"is not inside --policy-tree",
		},
		{"an unreadable policy", replace("--policy", filepath.Join(w.tree, "slsa", "absent.json")), "absent.json"},
		{"a policy the loader refuses", replace("--policy", filepath.Join(w.tree, "slsa", "broken.json")), "policy:"},
		{
			"a policy with no build section",
			replace("--policy", filepath.Join(w.tree, "slsa", "no-build.json")),
			"the policy declares no build section — an enrichment binds to the resource and repository it names",
		},
		{
			"a file source no tree holds", w.args("--file", "x=cache:x"),
			`invalid value "x=cache:x" for flag -file: --file "x=cache:x": the tree is policy or source`,
		},
		{
			"a rows source that leaves its tree", w.args("--rows", "x=policy:../x.toml"),
			`invalid value "x=policy:../x.toml" for flag -rows: ` +
				`--rows "x=policy:../x.toml": the path must be clean and stay inside its tree`,
		},
		{
			"a row parameter no --rows declares", w.args("--rows-prefix", "other=x"),
			"--rows-prefix names other, which no --rows declares",
		},
		{
			"a row parameter named after every --rows", w.args("--rows-prefix", "z=x"),
			"--rows-prefix names z, which no --rows declares",
		},
		{
			"a row parameter of a file", w.args("--rows-file", "Cargo.lock=x"),
			"--rows-file names Cargo.lock, which no --rows declares",
		},
		{
			"the first by name of two no --rows declares", w.args("--rows-tables", "z=t", "--rows-tables", "b=t"),
			"--rows-tables names b, which no --rows declares",
		},
		{
			"rows with no tables", w.args("--rows", "r=policy:r.toml", "--rows-prefix", "r=x"),
			"--rows r declares no --rows-tables",
		},
		{
			"rows with no prefix", w.args("--rows", "r=policy:r.toml", "--rows-tables", "r=t"),
			"--rows r declares no --rows-prefix",
		},
		{
			"keys that are no keys — base-majors' 'comma-separated majors'",
			replace("--rows-keys", "pgrx-base=14;16"),
			`--rows-keys pgrx-base must be comma-separated keys, got: "14;16"`,
		},
		{"a keyed flag with no name", w.args("--rows-file", "=x"), `--rows-file "=x" is not <name>=<value>`},
		{"a keyed flag with no value", w.args("--rows-file", "x"), `--rows-file "x" is not <name>=<value>`},
		{"a keyed flag with neither", w.args("--rows-file", ""), `--rows-file "" is not <name>=<value>`},
		{"a keyed flag twice", w.args("--rows-keys", "pgrx-base=16"), "--rows-keys names pgrx-base twice"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := w.env.run(t.Context(), tt.args, &stdout, &stderr)
			if code != command.ExitUsage {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tt.want)
			}

			if stdout.Len() != 0 {
				t.Fatalf("a refused input printed %q", stdout.String())
			}
		})
	}
}

func TestEmitEnrichmentRefusals(t *testing.T) {
	w := newEnrWorld(t)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			// stele#392 Done when: an enrichment name the policy does
			// not permit, refused.
			"a name the policy does not permit",
			w.args("--file", "go.sum=source:go.sum"),
			`emit: a source names "go.sum", which the policy neither requires nor permits — the declared set is closed`,
		},
		{
			"a source tree the forge cannot read",
			w.args("--file", "mise.toml=source:mise.toml"),
			"emit: enrichment: mise.toml: reading mise.toml from the source tree: the forge: gh: snapshot file",
		},
		{
			"a declared base key the pinned mapping lacks — 'the declaration cannot be honoured'",
			w.with("--rows-keys", "pgrx-base=14,99"),
			"declared key 99 has no build row in docker/pgrx-base-images.toml — the declaration cannot be honoured",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := w.env.run(t.Context(), tt.args, &stdout, &stderr)
			if code != command.ExitRefused {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tt.want)
			}
		})
	}

	var stderr bytes.Buffer
	if code := w.env.run(t.Context(), append(w.args(), "--bogus"), &bytes.Buffer{}, &stderr); code != command.ExitUsage {
		t.Fatalf("an unknown flag exited %d", code)
	}

	if code := w.env.run(t.Context(), w.args(), clitest.FailWriter{}, &bytes.Buffer{}); code != command.ExitIO {
		t.Fatalf("a broken document stream exited %d, want %d", code, command.ExitIO)
	}

	if code := w.env.run(
		t.Context(), w.args("--policy", ""), &bytes.Buffer{}, clitest.FailWriter{},
	); code != command.ExitIO {
		t.Fatalf("a usage refusal on a broken stderr exited %d, want %d", code, command.ExitIO)
	}
}

// TestDeclareASource: what --file and --rows take, and each form they
// refuse, whole.
func TestDeclareASource(t *testing.T) {
	t.Parallel()

	const (
		shape = " is not <name>=<tree>:<path>"
		tree  = ": the tree is policy or source"
		clean = ": the path must be clean and stay inside its tree"
	)

	for _, tt := range []struct{ value, want string }{
		{"go.sum", shape},
		{"", shape},
		{"x=policy", shape},
		{"x=policy:", shape},
		{"=policy:x", shape},
		{"x=cache:x", tree},
		{"x=tree:x", tree},
		{"x=source:/etc/x", clean},
		{"x=source:..", clean},
		{"x=source:../x", clean},
		{"x=source:../x/", clean},
		{"x=source:a//b", clean},
		{"x=source:x/", clean},
	} {
		var ea enrichmentArgs

		want := fmt.Sprintf("--file %q", tt.value) + tt.want
		if err := ea.declare("--file", tt.value, nil); err == nil || err.Error() != want {
			t.Errorf("--file %q = %v, want %q", tt.value, err, want)
		}

		if ea.sources != nil {
			t.Errorf("--file %q was refused and declared %v", tt.value, ea.sources)
		}
	}

	var ea enrichmentArgs

	rows := &emit.Rows{}
	if err := errors.Join(
		ea.declare("--file", "a=policy:b/..c", nil), ea.declare("--rows", "d=source:e:f=g", rows),
	); err != nil {
		t.Fatal(err)
	}

	if want := []emit.Source{
		{Name: "a", Tree: "policy", Path: "b/..c"}, {Name: "d", Tree: "source", Path: "e:f=g", Rows: rows},
	}; !slices.Equal(ea.sources, want) {
		t.Errorf("declared %+v, want %+v", ea.sources, want)
	}
}

// TestBindRows: each rows source takes the parameters under its name. Its
// keys may be spaced, and one that names none claims none and leaves the
// next its own.
func TestBindRows(t *testing.T) {
	t.Parallel()

	values := func(v map[string]string) keyedFlag { return keyedFlag{values: v} }
	ea := enrichmentArgs{
		sources: []emit.Source{
			{Name: "a file"}, {Name: "none", Rows: &emit.Rows{}}, {Name: "two", Rows: &emit.Rows{}},
		},
		tables:   values(map[string]string{"none": "t", "two": "t,u"}),
		prefixes: values(map[string]string{"none": "p", "two": "q"}),
		files:    values(map[string]string{"two": "f"}),
		keys:     values(map[string]string{"none": " ", "two": "14, 16"}),
	}

	if err := ea.bindRows(); err != nil {
		t.Fatal(err)
	}

	if got, want := *ea.sources[1].Rows, (emit.Rows{Tables: []string{"t"}, Prefix: "p"}); !reflect.DeepEqual(got, want) {
		t.Errorf("the rows with no key = %+v, want %+v", got, want)
	}

	if got, want := *ea.sources[2].Rows, (emit.Rows{
		Tables: []string{"t", "u"}, Prefix: "q", File: "f", Keys: []string{"14", "16"},
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("the rows with two keys = %+v, want %+v", got, want)
	}
}

// TestPolicyPathInTree: a policy is addressed by its path in its tree, and
// one outside it has no address.
func TestPolicyPathInTree(t *testing.T) {
	t.Parallel()

	outside := func(policy, tree string) string {
		return "--policy " + policy + " is not inside --policy-tree " + tree +
			" — the policy's address is its path in that tree"
	}

	for _, tt := range []struct{ tree, policy, want, refused string }{
		{tree: "/canon", policy: "/canon/slsa/policy.json", want: "slsa/policy.json"},
		{tree: "/canon", policy: "/canon/..policy.json", want: "..policy.json"},
		{policy: "policy.json", refused: "--policy-tree is required"},
		{tree: "/canon/slsa", policy: "/canon", refused: outside("/canon", "/canon/slsa")},
		{tree: "/canon", policy: "/policy.json", refused: outside("/policy.json", "/canon")},
		{tree: "canon", policy: "/canon/policy.json", refused: outside("/canon/policy.json", "canon")},
	} {
		got, err := policyPathInTree(tt.tree, tt.policy)

		said := ""
		if err != nil {
			said = err.Error()
		}

		if got != tt.want || said != tt.refused {
			t.Errorf("policyPathInTree(%q, %q) = %q, %q, want %q, %q", tt.tree, tt.policy, got, said, tt.want, tt.refused)
		}
	}
}

// TestEnrichTreesReadAFile: a file either tree holds is found, one it does
// not hold is not there, and one that will not read is an error and not
// found.
func TestEnrichTreesReadAFile(t *testing.T) {
	t.Parallel()

	w := newEnrWorld(t)

	root, err := os.OpenRoot(w.tree)
	if err != nil {
		t.Fatal(err)
	}
	defer command.CloseSession(root, t.Output())

	trees := enrichTrees{
		args: &enrichmentArgs{source: enrSource}, policyTree: root, owner: "acme", repo: "widget",
		forge: w.env.NewForge(),
	}

	for _, tt := range []struct {
		tree, path, content, refused string
		found                        bool
	}{
		{tree: emit.TreePolicy, path: "mise/mise.lock", content: "lock", found: true},
		{tree: emit.TreePolicy, path: "mise/absent"},
		{tree: emit.TreePolicy, path: "mise", refused: "the policy tree (--policy-tree): "},
		{tree: emit.TreeSource, path: "Cargo.lock", content: "cargo", found: true},
		{tree: emit.TreeSource, path: "absent"},
		{tree: emit.TreeSource, path: "mise.toml", refused: "the forge: "},
	} {
		got, found, err := trees.Read(t.Context(), tt.tree, tt.path)
		if string(got) != tt.content || found != tt.found {
			t.Errorf("%s of the %s tree = %q, %t, want %q, %t", tt.path, tt.tree, got, found, tt.content, tt.found)
		}

		if (err != nil) != (tt.refused != "") || err != nil && !strings.HasPrefix(err.Error(), tt.refused) {
			t.Errorf("%s of the %s tree refuses with %v, want %q", tt.path, tt.tree, err, tt.refused)
		}
	}
}
