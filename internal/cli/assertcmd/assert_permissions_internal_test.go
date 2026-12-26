// Wiring tests for `assert permissions`: every usage refusal, both
// caller populations, and the verdict→exit mapping. The target runs
// in a gate, where a refusal that exits like a verdict is a red
// nobody can act on and a skip that exits like a pass is a check that
// never ran.

package assertcmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

const permissionsCLIPolicy = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}
  },
  "permissions": {
    "reusable": {"repo": "acme/shared", "dir": ".github/workflows"},
    "callerDirs": [".github/workflows", "workflow-templates"]
  }
}`

// permissionsCLIExcludedPolicy is the policy above with a population
// that declares its one member outside the build track. %s is the
// track list, because "source evidence only" and "no evidence at all"
// are two spellings of the same exclusion and the join must read past
// both.
const permissionsCLIExcludedPolicy = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}
  },
  "population": {
    "repositories": [
      {"repo": "widget", "tracks": %s, "reason": "publishes no releases"}
    ]
  },
  "permissions": {
    "reusable": {"repo": "acme/shared", "dir": ".github/workflows"},
    "callerDirs": [".github/workflows", "workflow-templates"]
  }
}`

const permissionsCLICallee = `
on:
  workflow_call:
jobs:
  build:
    permissions:
      contents: read
`

const permissionsCLIGrantingCaller = `
permissions:
  contents: read
jobs:
  ci:
    uses: acme/shared/.github/workflows/ci.yml@abc
`

const permissionsCLIShortCaller = `
permissions: {}
jobs:
  ci:
    uses: acme/shared/.github/workflows/ci.yml@abc
`

// checkoutFiles is a checkout on disk: the policy, and the root both
// `--tree` and `--callers` name.
type checkoutFiles struct {
	policy, root string
}

// permissionsCheckout writes a checkout that is both the shared tree
// and its own caller — the canon's own shape, where `--tree` and
// `--callers` name one root.
func permissionsCheckout(t *testing.T, caller string) checkoutFiles {
	t.Helper()

	root := t.TempDir()

	policyPath := filepath.Join(root, "policy.json")
	if err := os.WriteFile(policyPath, []byte(permissionsCLIPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	wf := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o750); err != nil {
		t.Fatal(err)
	}

	for name, body := range map[string]string{"ci.yml": permissionsCLICallee, "gate.yml": caller} {
		if err := os.WriteFile(filepath.Join(wf, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// A directory and a non-workflow file beside the workflows: the
	// platform ignores both and so must the walk, or every org's template
	// metadata becomes a refusal.
	if err := os.Mkdir(filepath.Join(wf, "assets"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(wf, "README.md"), []byte("not a workflow\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return checkoutFiles{policy: policyPath, root: root}
}

func TestAssertPermissionsExitCodes(t *testing.T) {
	tests := []struct {
		name   string
		caller string
		want   int
		out    string
	}{
		{"a sufficient grant passes", permissionsCLIGrantingCaller, command.ExitOK, "assert: PASS"},
		{"a caller short of the callee's ask fails", permissionsCLIShortCaller, command.ExitRefused, "contents: read"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			checkout := permissionsCheckout(t, tt.caller)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root,
			}, &stdout, &stderr)
			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String(), tt.out) {
				t.Fatalf("stdout = %q, want it to name %q", stdout.String(), tt.out)
			}
		})
	}
}

// TestAssertPermissionsEmptyCheckoutCannotJudge: a root holding no
// workflow file at all seals CANNOT_JUDGE and exits 4. A wrong
// --callers path and a genuinely workflow-free tree look identical
// from here, and the first must never exit like a pass.
func TestAssertPermissionsEmptyCheckoutCannotJudge(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", t.TempDir(),
	}, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want %d (CANNOT_JUDGE)\nstdout: %s", code, command.ExitBlind, stdout.String())
	}
}

// TestAssertPermissionsJSON: the document a gate consumes, with the
// facts that separate "nothing to find" from "nothing was looked at".
func TestAssertPermissionsJSON(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root, "--json",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitOK, stderr.String())
	}

	for _, want := range []string{
		`"target":"assert permissions"`, `"verdict":"PASS"`,
		`"name":"callsChecked"`, `"name":"reusableWorkflows"`, `"name":"callsOutsideDeclaredTrees"`,
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("document is missing %s:\n%s", want, stdout.String())
		}
	}
}

// permissionsSnapshot writes the population walk's inputs as a
// replayable snapshot: the org listing, and one repository whose own
// workflows carry the caller.
func permissionsSnapshot(t *testing.T, caller string) string {
	t.Helper()

	dir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(dir, "acme", "widget", "workflows"), 0o750); err != nil {
		t.Fatal(err)
	}

	write := func(path, content string) {
		t.Helper()

		if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The snapshot's repos.json is the recorded listing; workflow files
	// ride as their own bytes under the repository.
	write(filepath.Join("acme", "repos.json"), `[{"name": "widget"}]`)
	write(filepath.Join("acme", "widget", "workflows", "gate.yml"), caller)

	return dir
}

// TestAssertPermissionsPopulationWalk: the scheduled half, replayed.
// The callers are a population member's own workflows and the tree is
// the shared repository's current state — the forecast of the next
// pin bump.
func TestAssertPermissionsPopulationWalk(t *testing.T) {
	tests := []struct {
		name   string
		caller string
		want   int
	}{
		{"a population member granting enough", permissionsCLIGrantingCaller, command.ExitOK},
		{"a population member that will startup-fail on its next bump", permissionsCLIShortCaller, command.ExitRefused},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
			snap := permissionsSnapshot(t, tt.caller)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root,
				"--org", "acme", "--snapshot", snap,
			}, &stdout, &stderr)
			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String(), "acme/widget") {
				t.Fatalf("stdout = %q, want the population member named", stdout.String())
			}
		})
	}
}

// TestAssertPermissionsReadsPastEveryExclusion is the roster door at
// the command line (stele#181). The policy declares its one member
// outside the build track, and the join walks it anyway: what a
// workflow may do is no claim about a release, and a repository that
// publishes nothing still has callers that die at the next pin bump.
// Mapped to a track, each of these runs refused by name instead — the
// coverage lost silently, with no line anywhere saying so.
func TestAssertPermissionsReadsPastEveryExclusion(t *testing.T) {
	for _, tt := range []struct {
		name   string
		tracks string
	}{
		{"source evidence only, like a signing workflow repository", `["source"]`},
		{"no evidence at all, like a product site", `[]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
			if err := os.WriteFile(checkout.policy,
				fmt.Appendf(nil, permissionsCLIExcludedPolicy, tt.tracks), 0o600); err != nil {
				t.Fatal(err)
			}

			snap := permissionsSnapshot(t, permissionsCLIShortCaller)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root,
				"--org", "acme", "--snapshot", snap,
			}, &stdout, &stderr)
			if code != command.ExitRefused {
				t.Fatalf("Run = %d, want %d — the excluded member's caller went unjudged\nstdout: %s\nstderr: %s",
					code, command.ExitRefused, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String(), "acme/widget") {
				t.Fatalf("stdout = %q, want the excluded member named", stdout.String())
			}
		})
	}
}

// TestAssertPermissionsUnreadablePopulation: a listing the walk
// cannot read is blindness, and blindness exits 4 — never 0, and
// never 1.
func TestAssertPermissionsUnreadablePopulation(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root,
		"--org", "acme", "--snapshot", t.TempDir(),
	}, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want %d (CANNOT_JUDGE)\nstdout: %s\nstderr: %s",
			code, command.ExitBlind, stdout.String(), stderr.String())
	}
}

// emptyTreeCheckout is the declared reusable tree, present and
// holding nothing. It is a distinct degraded state from an absent
// directory: the path is right and the tree is not there, which is
// blindness the engine refuses rather than a wave of missing callees.
func emptyTreeCheckout(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o750); err != nil {
		t.Fatal(err)
	}

	return root
}

// TestAssertPermissionsEmptyDeclaredTree: the guard above, as a
// verdict. Blindness exits 4 and says which tree was empty.
func TestAssertPermissionsEmptyDeclaredTree(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", emptyTreeCheckout(t), "--callers", checkout.root,
	}, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want %d (CANNOT_JUDGE)\nstderr: %s", code, command.ExitBlind, stderr.String())
	}

	if !strings.Contains(stderr.String(), "would read as absent") {
		t.Fatalf("stderr = %q, want the empty-tree refusal", stderr.String())
	}
}

// TestAssertPermissionsLocalOnlyAdopter: no declared reusable tree,
// so no tree is read and the join covers the checkout's own calls.
// The universality claim, exercised through the command surface.
func TestAssertPermissionsLocalOnlyAdopter(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	root := t.TempDir()

	policyPath := filepath.Join(root, "policy.json")

	localOnly := strings.Replace(permissionsCLIPolicy,
		`"reusable": {"repo": "acme/shared", "dir": ".github/workflows"},
    "callerDirs"`, `"callerDirs"`, 1)
	if err := os.WriteFile(policyPath, []byte(localOnly), 0o600); err != nil {
		t.Fatal(err)
	}

	wf := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o750); err != nil {
		t.Fatal(err)
	}

	for name, body := range map[string]string{
		"inner.yml": permissionsCLICallee,
		"outer.yml": "permissions: {}\njobs:\n  ci:\n    uses: ./.github/workflows/inner.yml\n",
	} {
		if err := os.WriteFile(filepath.Join(wf, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// No --callers either: the default is the working directory, which
	// is what the gate invocation relies on.
	t.Chdir(root)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{"assert", "permissions", "--policy", policyPath}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf(
			"Run = %d, want %d — the local caller grants nothing\nstdout: %s", code, command.ExitRefused, stdout.String(),
		)
	}

	if !strings.Contains(stdout.String(), "contents: read") {
		t.Fatalf("stdout = %q, want the local under-grant", stdout.String())
	}
}

// TestAssertPermissionsUnreadableInputs: paths that are there and
// will not read. Each is a refusal, never a shorter walk — a walk
// that quietly covered less is the failure this target exists to
// remove.
func TestAssertPermissionsUnreadableInputs(t *testing.T) {
	tests := []struct {
		name  string
		build func(t *testing.T) []string
		want  int
	}{
		{
			name: "an unparsable flag",
			build: func(t *testing.T) []string {
				t.Helper()
				checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

				return []string{"--policy", checkout.policy, "--tree", checkout.root, "--conjure"}
			},
			want: command.ExitUsage,
		},
		{
			name: "a policy that is not a policy",
			build: func(t *testing.T) []string {
				t.Helper()
				root := t.TempDir()
				path := filepath.Join(root, "policy.json")

				if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
					t.Fatal(err)
				}

				return []string{"--policy", path, "--tree", root}
			},
			want: command.ExitUsage,
		},
		{
			name: "a declared tree that is a file",
			build: func(t *testing.T) []string {
				t.Helper()
				checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
				fake := t.TempDir()

				if err := os.MkdirAll(filepath.Join(fake, ".github"), 0o750); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(filepath.Join(fake, ".github", "workflows"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}

				return []string{"--policy", checkout.policy, "--tree", fake, "--callers", checkout.root}
			},
			want: command.ExitUsage,
		},
		{
			name: "a caller directory that is a file",
			build: func(t *testing.T) []string {
				t.Helper()
				checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
				callers := t.TempDir()

				if err := os.MkdirAll(filepath.Join(callers, ".github"), 0o750); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(filepath.Join(callers, ".github", "workflows"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}

				return []string{"--policy", checkout.policy, "--tree", checkout.root, "--callers", callers}
			},
			want: command.ExitBlind,
		},
		{
			name: "a workflow entry that is a directory",
			build: func(t *testing.T) []string {
				t.Helper()
				checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

				if err := os.MkdirAll(filepath.Join(checkout.root, "workflow-templates", "stub.yml"), 0o750); err != nil {
					t.Fatal(err)
				}

				return []string{"--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root}
			},
			want: command.ExitOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), append([]string{"assert", "permissions"}, tt.build(t)...), &stdout, &stderr)
			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}
		})
	}
}

// TestAssertPermissionsCaptureThrough: the capture wrapper records
// the walk it replays later. The forge is scripted, so the
// branch is exercised without a network.
func TestAssertPermissionsCaptureThrough(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
	snap := permissionsSnapshot(t, permissionsCLIGrantingCaller)

	e.reads(clitest.SnapshotAt(t, snap))

	capture := filepath.Join(t.TempDir(), "capture")

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root,
		"--repo", "acme/widget", "--capture", capture,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitOK, stderr.String())
	}

	// The capture must carry the workflow under the name its repository
	// knows it by: a snapshot that numbers its files replays a tree in
	// which no local call can be resolved.
	if _, err := os.Stat(filepath.Join(capture, "acme", "widget", "workflows", "gate.yml")); err != nil {
		t.Fatalf("capture is missing the named workflow: %v", err)
	}
}

// TestAssertPermissionsLiveForge: with neither --snapshot nor
// --capture the walk reads the forge the binary builds for itself.
// The forge is scripted, so the branch is exercised without a
// network.
func TestAssertPermissionsLiveForge(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	e.reads(clitest.SnapshotAt(t, permissionsSnapshot(t, permissionsCLIGrantingCaller)))

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--org", "acme",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitOK, stderr.String())
	}
}

// TestAssertPermissionsUnreadableMember: the population listed a
// repository whose workflows will not read. That is blindness over
// the whole walk, not a shorter one — a member skipped in silence is
// a member reported clean.
func TestAssertPermissionsUnreadableMember(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	snap := t.TempDir()
	if err := os.MkdirAll(filepath.Join(snap, "acme", "widget"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(snap, "acme", "repos.json"), []byte(`[{"name": "widget"}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	// The recorded workflow directory is a file: present, unreadable.
	if err := os.WriteFile(filepath.Join(snap, "acme", "widget", "workflows"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root,
		"--org", "acme", "--snapshot", snap,
	}, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want %d (CANNOT_JUDGE)\nstdout: %s", code, command.ExitBlind, stdout.String())
	}
}

// TestAssertPermissionsUnreadableWorkflowFile: a directory entry the
// walk must read and cannot. The run refuses rather than judging the
// files it managed to open.
func TestAssertPermissionsUnreadableWorkflowFile(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	// A dangling symlink reads as a file to the directory listing and
	// fails to open — the same shape as any file the walk cannot read,
	// without depending on the runner's user.
	if err := os.Symlink(filepath.Join(checkout.root, "nowhere.yml"),
		filepath.Join(checkout.root, ".github", "workflows", "broken.yml")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root,
	}, &stdout, &stderr)
	if code != command.ExitUsage {
		t.Fatalf("Run = %d, want %d (usage)\nstderr: %s", code, command.ExitUsage, stderr.String())
	}
}

// TestWorkflowsOfACheckout: a directory that is not there is an answer,
// and one that will not read is none. Neither says it was found.
func TestWorkflowsOfACheckout(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	clitest.WriteTree(t, root, map[string]string{"file": "", "closed/ci.yml": "", "tree/ci.yml": permissionsCLICallee})

	// A directory that opens and cannot be entered.
	closed := filepath.Join(root, "closed")
	if err := os.Chmod(closed, 0o400); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := os.Chmod(closed, 0o700); err != nil {
			t.Error(err)
		}
	})

	// What the system says of a file opened as a directory is its own to
	// word.
	checkout, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}

	defer command.CloseSession(checkout, t.Output())

	_, notOne := checkout.OpenRoot("file")

	for _, tt := range []struct {
		root, dir string
		names     []string
		found     bool
		want      string // empty: read
	}{
		{root: root, dir: "tree", names: []string{"ci.yml"}, found: true},
		{root: root, dir: "gone"},
		{root: filepath.Join(root, "gone"), dir: "tree"},
		{root: root, dir: "file", want: "reading " + filepath.Join(root, "file") + ": " + notOne.Error()},
		{
			root: filepath.Join(root, "file"), dir: "tree",
			want: "opening the checkout: open " + filepath.Join(root, "file") + ": not a directory",
		},
		{root: root, dir: "closed", found: true, want: "reading " + closed + ": openat .: permission denied"},
	} {
		files, found, err := checkoutWorkflows(tt.root, tt.dir)

		var names []string
		for _, f := range files {
			names = append(names, f.Name)
		}

		said := ""
		if err != nil {
			said = err.Error()
		}

		if !slices.Equal(names, tt.names) || found != tt.found || said != tt.want {
			t.Errorf("%s of %s = %v, %v, %q, want %v, %v, %q", tt.dir, tt.root, names, found, said, tt.names, tt.found, tt.want)
		}
	}
}
