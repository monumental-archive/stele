// `derive claims` at the command surface: the flag guards, the
// undeclared-obligation refusal, the reviewed-tree confinement, and
// one end-to-end run through the snapshot leg producing a payload the
// emitter's own decoder accepts.
//
// The engine's guard branches are tabled in internal/claims; what is
// exercised here is the wiring — which is where a verb acquires the
// ability to be quietly wrong about WHICH tree, WHICH branch, or
// whether it read anything at all.

package derivecmd

import (
	"bytes"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// gatedProperty is claimsPolicy's control carried by the gate.
const gatedProperty = `,
      {"name": "ACME_SOURCE_DCO", "scope": "gatedTask", "requiresProperty": "ACME_SOURCE_GATED",
       "tomlTable": {"file": "mise/config.toml", "path": ["tasks", "lint:dco"]}}`

// claimsTableMember is claimsPolicy's control table, a two-property one:
// one matched against branch rules, one carried by the gate.
const claimsTableMember = `"claims": {"properties": [
      {"name": "ACME_SOURCE_GATED", "scope": "branchRules",
       "match": {"$contains": [{"type": "required_status_checks"}]}}` + gatedProperty + `
    ]},`

// claimsPolicy is a minimal valid policy carrying that table.
const claimsPolicy = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://acme.example/attestations/source-provenance/v1",
    "propertyPrefix": "ACME_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    ` + claimsTableMember + `
    "protectedBranches": [
      {"name": "main", "notesRef": "refs/notes/commits", "targetLevel": "SLSA_SOURCE_LEVEL_3",
       "levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
         {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
       ]}]}
    ],
    "healedContinuity": true,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_2"
  }
}`

// claimsFixture lays out a policy, a rules snapshot and a reviewed
// tree, and returns their paths.
type claimsFixture struct {
	policy   string
	snapshot string
	canon    string
}

func newClaimsFixture(t *testing.T) claimsFixture {
	t.Helper()

	dir := t.TempDir()

	policyPath := filepath.Join(dir, "policy.json")
	write(t, policyPath, claimsPolicy)

	snap := filepath.Join(dir, "snapshot")
	write(t, filepath.Join(snap, "acme", "widget", "rules", "branches", "main.json"),
		`[{"type": "required_status_checks", "ruleset_id": 1}]`)
	write(t, filepath.Join(snap, "acme", "widget", "rules", "rulesets", "1.json"),
		`{"id": 1, "target": "branch", "enforcement": "active", "updated_at": "2020-01-01T00:00:00Z"}`)

	canon := filepath.Join(dir, "canon")
	write(t, filepath.Join(canon, "mise", "config.toml"), "[tasks.\"lint:dco\"]\nrun = \"belt dco\"\n")

	return claimsFixture{policy: policyPath, snapshot: snap, canon: canon}
}

func write(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// args builds a full argument list with the fixture's paths.
func (f claimsFixture) args(extra ...string) []string {
	return append([]string{
		"claims",
		"--policy", f.policy,
		"--repo", "acme/widget",
		"--branch", "main",
		"--snapshot", f.snapshot,
		"--canon-root", f.canon,
		"--canon-digest", "canonref",
	}, extra...)
}

// fileControlPolicy writes claimsPolicy with a second gated control,
// ACME_SOURCE_BOUNDARY, declared as the file at path.
func fileControlPolicy(t *testing.T, path string) string {
	t.Helper()

	return clitest.WritePolicy(t, strings.Replace(claimsPolicy, gatedProperty, gatedProperty+`,
      {"name": "ACME_SOURCE_BOUNDARY", "scope": "gatedTask", "requiresProperty": "ACME_SOURCE_GATED",
       "file": "`+path+`"}`, 1))
}

// End to end: a control of each kind is read from the tree on disk, the
// payload lands on stdout in the shape the emitter decodes, and its own
// decoder accepts it.
func TestDeriveClaimsEndToEnd(t *testing.T) {
	f := newClaimsFixture(t)
	f.policy = fileControlPolicy(t, "tasks/boundary")
	write(t, filepath.Join(f.canon, "tasks", "boundary"), "#!/bin/sh\n")

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, newDeriveTestEnv(t), f.args(), &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	payload, err := jsonx.DecodeBytes[claims.Payload](stdout.Bytes())
	if err != nil {
		t.Fatalf("the emitter's decoder refused what derive wrote: %v", err)
	}

	if err := payload.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}

	got := payload.Properties()
	if want := map[string]bool{
		"ACME_SOURCE_GATED": true, "ACME_SOURCE_DCO": true, "ACME_SOURCE_BOUNDARY": true,
	}; !maps.Equal(got, want) {
		t.Fatalf("claimed %v, want %v", got, want)
	}
}

// --out writes the same document to a file, which is how the calling
// workflow hands it across the job boundary.
func TestDeriveClaimsWritesOut(t *testing.T) {
	f := newClaimsFixture(t)
	out := filepath.Join(t.TempDir(), "claims.json")

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, newDeriveTestEnv(t), f.args("--out", out), &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := jsonx.DecodeBytes[claims.Payload](body); err != nil {
		t.Fatalf("the written payload is not one the emitter accepts: %v", err)
	}
}

// A blind read reaches the command surface as a refusal, not as an
// empty claim set that looks like a total lapse.
func TestDeriveClaimsBlindReadRefuses(t *testing.T) {
	f := newClaimsFixture(t)
	write(t, filepath.Join(f.snapshot, "acme", "widget", "rules", "branches", "main.json"), `[]`)

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, newDeriveTestEnv(t), f.args(), &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d", got, command.ExitRefused)
	}

	if !strings.Contains(stderr.String(), "blind read") {
		t.Fatalf("stderr = %q, want the blind-read refusal", stderr.String())
	}

	if stdout.Len() != 0 {
		t.Fatalf("a refused derivation still wrote a payload: %q", stdout.String())
	}
}

// With no snapshot named, the rules are the live forge's, through a
// capture or not: a forge that will not answer refuses the run.
func TestDeriveClaimsReadsTheLiveForge(t *testing.T) {
	f := newClaimsFixture(t)
	asked := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++

		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	e := newDeriveTestEnv(t)
	e.newClient = func() *gh.Client { return &gh.Client{Base: srv.URL, Download: srv.URL, HTTP: srv.Client()} }

	args := []string{
		"claims", "--policy", f.policy, "--repo", "acme/widget", "--branch", "main",
		"--canon-root", f.canon, "--canon-digest", "canonref",
	}

	for name, extra := range map[string][]string{
		"live": nil, "captured": {"--capture", t.TempDir()},
	} {
		t.Run(name, func(t *testing.T) {
			asked = 0

			var stdout, stderr bytes.Buffer

			code := runDeriveIn(t, e, append(slices.Clone(args), extra...), &stdout, &stderr)
			if code != command.ExitRefused || asked == 0 || !strings.Contains(stderr.String(), "403") {
				t.Fatalf("derive = %d after %d request(s), stderr %q", code, asked, stderr.String())
			}
		})
	}
}

// The reviewed tree is a root, not a starting point: a policy-declared
// path that climbs out of it is refused rather than followed. A policy
// is data, and data does not get to name a file outside the tree the
// caller vouched for.
func TestTreeDirConfinesReads(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "inside.toml"), "[tasks]\n")
	write(t, filepath.Join(filepath.Dir(root), "outside.toml"), "[tasks]\n")

	opened, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if cerr := opened.Close(); cerr != nil {
			t.Error(cerr)
		}
	})

	tree := treeDir{root: opened, ref: "r"}

	if _, ok, err := tree.File("inside.toml"); err != nil || !ok {
		t.Fatalf("File(inside) = %v, %v", ok, err)
	}

	const want = "claims: reading ../outside.toml from the reviewed tree (--canon-root): " +
		"openat ../outside.toml: path escapes from parent"
	if got, ok, err := tree.File("../outside.toml"); got != nil || ok || err == nil || err.Error() != want {
		t.Fatalf("File(../outside.toml) = %q, %v, %v, want %q", got, ok, err, want)
	}

	if _, ok, err := tree.File("absent.toml"); err != nil || ok {
		t.Fatalf("File(absent) = %v, %v — absence is an answer, not an error", ok, err)
	}

	t.Run("a declared path that is a directory refuses the run", func(t *testing.T) {
		f := newClaimsFixture(t)
		f.policy = fileControlPolicy(t, "mise")

		got := newDeriveTestEnv(t).ran(t, append([]string{"derive"}, f.args()...))

		want := "claims: ACME_SOURCE_BOUNDARY: reading mise: claims: reading mise from the reviewed tree" +
			" (--canon-root): read " + filepath.Join(f.canon, "mise") + ": is a directory"
		if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, want) {
			t.Fatalf("%+v, want exit %d and %q", got, command.ExitRefused, want)
		}
	})
}

// TestDeriveClaimsRecordsTheLiveForge: a live run derives what a replay
// does, and with --capture leaves the recording a replay reads.
func TestDeriveClaimsRecordsTheLiveForge(t *testing.T) {
	t.Parallel()

	f := newClaimsFixture(t)
	rules := filepath.Join(f.snapshot, "acme", "widget", "rules")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := map[string]string{
			"/repos/acme/widget/rules/branches/main": filepath.Join(rules, "branches", "main.json"),
			"/repos/acme/widget/rulesets/1":          filepath.Join(rules, "rulesets", "1.json"),
		}[r.URL.Path]
		http.ServeFile(w, r, file)
	}))
	t.Cleanup(srv.Close)

	e := newDeriveTestEnv(t)
	e.newClient = func() *gh.Client { return &gh.Client{Base: srv.URL, Download: srv.URL, HTTP: srv.Client()} }

	recorded := filepath.Join(t.TempDir(), "recorded")
	want := newDeriveTestEnv(t).ran(t, append([]string{"derive"}, f.args("--out", filepath.Join(t.TempDir(), "c"))...))

	for _, source := range [][]string{nil, {"--capture", recorded}, {"--snapshot", recorded}} {
		args := append([]string{
			"derive", "claims", "--policy", f.policy, "--repo", "acme/widget", "--branch", "main",
			"--canon-root", f.canon, "--canon-digest", "canonref", "--out", filepath.Join(t.TempDir(), "claims.json"),
		}, source...)

		if got := e.ran(t, args); got.Code != command.ExitOK || got != want {
			t.Errorf("%q: %+v, want %+v", source, got, want)
		}
	}
}

// TestDeriveClaimsWithATreeNothingRestsOn: a table that rests nothing on
// the reviewed tree takes one all the same.
func TestDeriveClaimsWithATreeNothingRestsOn(t *testing.T) {
	t.Parallel()

	f := newClaimsFixture(t)
	f.policy = ungatedPolicy(t)

	for _, args := range [][]string{f.args(), f.args("--canon-root", ""), f.args("--canon-digest", "")} {
		if got := newDeriveTestEnv(t).ran(t, append([]string{"derive"}, args...)); got.Code != command.ExitOK {
			t.Errorf("%q: %+v, want exit %d", args, got, command.ExitOK)
		}
	}
}

// ungatedPolicy writes claimsPolicy with a table of branch rules alone.
func ungatedPolicy(t *testing.T) string {
	t.Helper()

	return clitest.WritePolicy(t, strings.Replace(claimsPolicy, gatedProperty, "", 1))
}
