// emit vsa's resolved inputs (stele#392): the canon verdict step's
// shell — the ref resolved to a commit, the signer pin derived from the
// tree, the SBOM manifest read off the release, the plan filtered by
// name — driven end to end over the release world, and every refusal
// asserting its message.

package emitcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	policyCommit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	signerCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// vsaInputsWorld is the release world plus everything the resolved
// inputs read: the policy in its tree, a workflows directory pinning
// the signer, and the release's assets in a forge snapshot.
type vsaInputsWorld struct {
	env                        *emitEnv
	root, subjects             string
	tree, policy, workflows    string
	twoPins, roleTree, outside string
}

func newVSAInputsWorld(t *testing.T) *vsaInputsWorld {
	t.Helper()

	w := clitest.NewReleaseWorld()
	e := scriptedEmit(t, w.BV, w.Store)
	e.tagsRelease()

	px := clitest.NewInputs(t)
	subjects := w.Manifests(t).Subjects

	dir := t.TempDir()
	role := strings.Replace(clitest.Policy, `"acme/signer/.github/workflows/sign.yml"`,
		`"{owner}/{repo}/.github/workflows/sign.yml"`, 1)

	signed := clitest.SignerCall(relSignerWF + "@" + signerCommit)
	otherPin := relSignerWF + "@" + strings.Repeat("c", 40)
	released := map[string][]byte{"app.spdx.json": []byte("sbom bytes"), "notes.md": []byte("notes")}

	// The one release the forge states no digest for, and does not serve.
	torn := ghtest.Listing([]string{"app.spdx.json"}, released)
	torn[0].SHA256 = ""

	clitest.WriteTree(t, dir, map[string]string{
		"canon/slsa/policy.json":      clitest.Policy,
		"canon/slsa/role-policy.json": role,
		"outside.json":                clitest.Policy,
		"workflows/publish.yml":       signed,
		"two/publish.yml":             signed,
		"two/vex-attest.yml":          clitest.SignerCall(otherPin),
		"snap/acme/widget/releases/v1.2.3/assets.json": string(clitest.MustMarshal(t,
			ghtest.Listing([]string{"notes.md", "app.spdx.json", "app.tar.gz"}, released))),
		"snap/acme/bare/releases/v1.2.3/assets.json": string(clitest.MustMarshal(t,
			ghtest.Listing([]string{"app.tar.gz"}, nil))),
		"snap/acme/torn/releases/v1.2.3/assets.json": string(clitest.MustMarshal(t, torn)),
	})

	e.reads(clitest.SnapshotAt(t, filepath.Join(dir, "snap")))

	return &vsaInputsWorld{
		env: e, root: px.Root, subjects: subjects,
		tree:      filepath.Join(dir, "canon"),
		policy:    filepath.Join(dir, "canon", "slsa", "policy.json"),
		workflows: filepath.Join(dir, "workflows"),
		twoPins:   filepath.Join(dir, "two"),
		roleTree:  filepath.Join(dir, "canon", "slsa", "role-policy.json"),
		outside:   filepath.Join(dir, "outside.json"),
	}
}

// args is the verdict step as one call: every resolved form in use.
func (v *vsaInputsWorld) args(extra ...string) []string {
	return append([]string{
		"emit", "vsa", "--policy", v.policy, "--trusted-root", v.root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag, "--git-dir", "the-seam-names-it", "--subjects", v.subjects,
		"--policy-ref", policyCommit, "--policy-repo", "acme/canon", "--policy-tree", v.tree,
		"--signer-workflows", v.workflows,
		"--sbom-assets", ".spdx.json",
		"--inventory-plan", `["app.spdx.json"]`,
	}, extra...)
}

// without drops one flag and its value from the canonical call.
func (v *vsaInputsWorld) without(flag string, extra ...string) []string {
	args := v.args()
	for i := range args {
		if args[i] == flag {
			args = append(args[:i:i], args[i+2:]...)

			break
		}
	}

	return append(args, extra...)
}

func TestEmitVSAResolvedInputs(t *testing.T) {
	v := newVSAInputsWorld(t)

	var stdout, stderr bytes.Buffer
	if code := v.env.run(t.Context(), v.args(), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	for _, want := range []string{
		`"verificationResult":"PASSED"`,
		"https://github.com/acme/canon/blob/" + policyCommit + "/slsa/policy.json",
		"emit: policy ref " + policyCommit + " is commit " + policyCommit,
		"emit: 1 SBOM asset(s) read from the release",
		"emit: planned inventories: 1",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout lacks %q", want)
		}
	}
}

func TestEmitVSAResolvesAPolicyTag(t *testing.T) {
	v := newVSAInputsWorld(t)

	for _, tt := range []struct {
		name string
		sha  string
		ok   bool
		err  error
		code int
		want string
	}{
		{
			"a tag the forge resolves", policyCommit, true, nil, command.ExitOK,
			"emit: policy ref v1.68.8 is commit " + policyCommit,
		},
		{
			"a forge that cannot be read", "", false, errors.New("HTTP 503"), command.ExitRefused,
			"emit: could not resolve the policy ref v1.68.8 to a commit: HTTP 503",
		},
		{
			"a ref the repository does not have", "", false, nil, command.ExitRefused,
			"emit: could not resolve the policy ref v1.68.8 to a commit: acme/canon has no such ref",
		},
		{
			"an answer that is no commit", "main", true, nil, command.ExitRefused,
			`emit: could not resolve the policy ref v1.68.8 to a commit: the forge answered "main"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v.env.resolves(tt.sha, tt.ok, tt.err)

			args := v.without("--policy-ref", "--policy-ref", "v1.68.8")

			var stdout, stderr bytes.Buffer
			if code := v.env.run(t.Context(), args, &stdout, &stderr); code != tt.code {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tt.code, stderr.String())
			}

			if !strings.Contains(stdout.String()+stderr.String(), tt.want) {
				t.Fatalf("output lacks %q\nstdout: %s\nstderr: %s", tt.want, stdout.String(), stderr.String())
			}
		})
	}
}

func TestEmitVSAInputRefusals(t *testing.T) {
	v := newVSAInputsWorld(t)

	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{
			"both SBOM manifests", v.args("--sboms", v.subjects), command.ExitUsage,
			"--sboms and --sbom-assets are exclusive — the SBOM manifest is stated once",
		},
		{
			"no SBOM manifest at all", v.without("--sbom-assets"), command.ExitUsage,
			"--sboms is required unless --sbom-assets names the release's own SBOM assets",
		},
		{
			"both plans", v.args("--inventories", v.subjects), command.ExitUsage,
			"--inventories and --inventory-plan are exclusive — the plan is stated once",
		},
		{
			"a plan that is no list of names", v.without("--inventory-plan", "--inventory-plan", `{"a": 1}`),
			command.ExitUsage, "--inventory-plan is not a JSON array of inventory names",
		},
		{
			"an implausible tag — the version check the step made", v.without("--tag", "--tag", "1.2.3; true"),
			command.ExitUsage, `--tag "1.2.3; true" is not a plausible release tag`,
		},
		{
			"no policy pin at all — 'refusing a verdict with no policy'", v.without("--policy-ref"), command.ExitUsage,
			`--machinery-digest "" is not a commit, and no --policy-ref names one — refusing a verdict with no policy`,
		},
		{
			"a ref beside an explicit digest", v.args("--machinery-digest", policyCommit), command.ExitUsage,
			"--policy-ref resolves the machinery digest and the policy URI — --machinery-digest and --policy-uri" +
				" cannot accompany it",
		},
		{
			"a ref beside an explicit policy URI", v.args("--policy-uri", "https://policy.example"), command.ExitUsage,
			"--policy-ref resolves the machinery digest and the policy URI — --machinery-digest and --policy-uri" +
				" cannot accompany it",
		},
		{
			"a ref beside both", v.args("--machinery-digest", policyCommit, "--policy-uri", "https://policy.example"),
			command.ExitUsage,
			"--policy-ref resolves the machinery digest and the policy URI — --machinery-digest and --policy-uri" +
				" cannot accompany it",
		},
		{
			"a ref in a repository with no owner", v.without("--policy-repo", "--policy-repo", "/canon"),
			command.ExitUsage, "--policy-ref needs --policy-repo owner/repo: the repository the ref is resolved in",
		},
		{
			"a ref in a repository with no name", v.without("--policy-repo", "--policy-repo", "acme/"),
			command.ExitUsage, "--policy-ref needs --policy-repo owner/repo: the repository the ref is resolved in",
		},
		{
			"a ref with no repository to resolve it in", v.without("--policy-repo"), command.ExitUsage,
			"--policy-ref needs --policy-repo owner/repo",
		},
		{"a ref with no tree", v.without("--policy-tree"), command.ExitUsage, "--policy-tree is required"},
		{
			"a policy outside its tree", v.without("--policy", "--policy", v.outside), command.ExitUsage,
			"is not inside --policy-tree",
		},
		{
			"a pin both derived and stated", v.args("--signer-digest", signerCommit), command.ExitUsage,
			"--signer-digest and --signer-workflows are exclusive — the pin is stated once",
		},
		{
			"a workflows directory that cannot be read", v.without("--signer-workflows", "--signer-workflows",
				filepath.Join(v.tree, "absent")), command.ExitUsage, "reading the workflows (--signer-workflows): open",
		},
		{
			"a tree pinning the signer twice — the #314 refusal", v.without("--signer-workflows",
				"--signer-workflows", v.twoPins), command.ExitUsage,
			"deriving the signer digest: " + v.twoPins + " pins sign.yml at more than one digest — a tree states" +
				" the trusted signer once",
		},
		{
			"a role-shaped signer and a repository that names no one",
			append(v.without("--policy", "--policy", v.roleTree), "--repo", "acme/widget/extra"), command.ExitUsage,
			"is a role, so --repo owner/repo must say whose",
		},
		{
			"a release whose assets cannot be listed", v.without("--repo", "--repo", "acme/absent"), command.ExitRefused,
			"emit: listing the release's assets:",
		},
		{
			"a listed SBOM whose digest cannot be taken", v.without("--repo", "--repo", "acme/torn"), command.ExitRefused,
			"emit: the digest of app.spdx.json: gh: snapshot acme/torn/releases/v1.2.3/digests/app.spdx.json.json:",
		},
		{
			"a release with no SBOM asset", v.without("--repo", "--repo", "acme/bare"), command.ExitRefused,
			"emit: the release has no SBOM asset — the decision has no subject to verify against",
		},
		{
			"a plan naming an inventory the release does not publish",
			v.without("--inventory-plan", "--inventory-plan", `["app.spdx.json", "lib.spdx.json"]`), command.ExitRefused,
			"emit: the plan names lib.spdx.json but the release publishes no such inventory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := v.env.run(t.Context(), tt.args, &stdout, &stderr)
			if code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tt.code, stdout.String(), stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tt.want)
			}
		})
	}
}

// TestEmitVSAEmptyPlanIsNoPlan holds the shell's reading of the plan:
// [] and [""] declare no plan, and the whole-release invariant judges.
func TestEmitVSAEmptyPlanIsNoPlan(t *testing.T) {
	v := newVSAInputsWorld(t)

	for _, plan := range []string{`[]`, `[""]`} {
		var stdout, stderr bytes.Buffer

		code := v.env.run(t.Context(), v.without("--inventory-plan", "--inventory-plan", plan), &stdout, &stderr)
		if code != command.ExitOK {
			t.Fatalf("plan %s: exit %d\nstderr: %s", plan, code, stderr.String())
		}

		if strings.Contains(stdout.String(), "planned inventories") {
			t.Fatalf("plan %s was read as a plan:\n%s", plan, stdout.String())
		}
	}
}

// digestForge lists two inventories, and states a digest for one. It
// serves the other's bytes to be hashed and refuses every download.
type digestForge struct {
	gh.Forge

	t *testing.T
}

func (digestForge) ReleaseAssets(context.Context, string, string, string) ([]gh.ReleaseAsset, error) {
	listing := ghtest.Listing([]string{"stated.spdx.json", "hashed.spdx.json"}, map[string][]byte{
		"stated.spdx.json": []byte("stated"),
	})
	listing[1].Size, listing[1].SHA256 = 6, ""

	return listing, nil
}

func (digestForge) AssetSHA256(_ context.Context, owner, repo, tag string, asset gh.ReleaseAsset) (string, error) {
	return sumOf(fmt.Sprintf("%s/%s@%s/%s of %d", owner, repo, tag, asset.Name, asset.Size)), nil
}

func (f digestForge) Asset(_ context.Context, _, _, _, name string) ([]byte, error) {
	f.t.Errorf("%s was downloaded", name)

	return nil, errors.New("downloaded")
}

// TestEmitTakesAnInventorysDigestFromTheListing: no inventory is
// downloaded to learn its digest. The one the forge states is it, and
// one it states none for is hashed as it is served.
func TestEmitTakesAnInventorysDigestFromTheListing(t *testing.T) {
	t.Parallel()

	e := newEmitTestEnv(t)
	e.reads(digestForge{t: t})

	in := vsaInputs{sbomSuffix: ".spdx.json"}
	ea := &emitArgs{coords: verify.Coords{Owner: "acme", Repo: "widget"}, tag: "v1.2.3"}

	if err := in.resolve(t.Context(), e, ea, t.Logf); err != nil {
		t.Fatal(err)
	}

	want := []verify.Subject{
		{Name: "hashed.spdx.json", SHA256: sumOf("acme/widget@v1.2.3/hashed.spdx.json of 6")},
		{Name: "stated.spdx.json", SHA256: sumOf("stated")},
	}
	if !slices.Equal(ea.sbomList, want) {
		t.Errorf("SBOMs = %v, want %v", ea.sbomList, want)
	}
}

// TestVSAInputsReadTheReleasesOwnSBOMs: every asset of the suffix is read
// and no other, in name order whatever order the forge lists them in, and
// each planned inventory is the one of exactly its name.
func TestVSAInputsReadTheReleasesOwnSBOMs(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{
		"snap/acme/widget/releases/v1.2.3/assets.json": string(clitest.MustMarshal(t, ghtest.Listing(
			[]string{"c.spdx.json", "README.md", "a.spdx.json", "b.spdx.json"},
			map[string][]byte{"a.spdx.json": []byte("a"), "b.spdx.json": []byte("b"), "c.spdx.json": []byte("c")},
		))),
	})

	e := newEmitTestEnv(t)
	e.reads(clitest.SnapshotAt(t, filepath.Join(dir, "snap")))

	in := vsaInputs{sbomSuffix: ".spdx.json", planned: []string{"b.spdx.json", "a.spdx.json"}}
	ea := &emitArgs{coords: verify.Coords{Owner: "acme", Repo: "widget"}, tag: "v1.2.3"}

	if err := in.resolve(t.Context(), e, ea, t.Logf); err != nil {
		t.Fatal(err)
	}

	a := verify.Subject{Name: "a.spdx.json", SHA256: sumOf("a")}
	b := verify.Subject{Name: "b.spdx.json", SHA256: sumOf("b")}
	c := verify.Subject{Name: "c.spdx.json", SHA256: sumOf("c")}

	if want := []verify.Subject{a, b, c}; !slices.Equal(ea.sbomList, want) {
		t.Errorf("SBOMs = %v, want %v", ea.sbomList, want)
	}

	if want := []verify.Subject{b, a}; !slices.Equal(ea.inventoryList, want) {
		t.Errorf("planned inventories = %v, want %v", ea.inventoryList, want)
	}

	in.planned = []string{"0.spdx.json"}

	const want = "emit: the plan names 0.spdx.json but the release publishes no such inventory"
	if err := in.resolve(t.Context(), e, ea, t.Logf); err == nil || err.Error() != want {
		t.Errorf("a plan named before every asset = %v, want %q", err, want)
	}
}
