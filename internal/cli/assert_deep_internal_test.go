// The full-depth wiring's own guards: the trust-authority loader's
// refusals, and the engine delegation's fail-closed validation (the
// engine itself is proven in internal/verify).

package cli

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/verify"
)

// noPins is the tag resolver of a test whose walk resolves no pin:
// reaching it is a test defect, said as one.
type noPins struct{}

func (noPins) TagCommit(_ context.Context, _, _, _ string) (string, error) {
	return "", errors.New("this test resolves no release pin")
}

// TestLoadFullDepthHappyPath proves the wiring assembles over the
// policy's trust identities — the verifier is scripted, the policy is
// real.
func TestLoadFullDepthHappyPath(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))
	withVerifier(e.Env, attestorBV{})

	full, _, err := loadFullDepth(e, loadTestPolicy(t), []byte(`{"any": "bytes"}`), noPins{}, false, nil)
	if err != nil {
		t.Fatalf("loadFullDepth = %v", err)
	}

	if _, ok := full.Tags.(noPins); !ok {
		t.Fatalf("Tags = %T, want the resolver the run handed in — pins are read through git", full.Tags)
	}

	if full.MachineryOwner != "acme" || full.MachineryRepo != "canon" {
		t.Fatalf("roots = %s/%s, want the verifier workflow's own repository", full.MachineryOwner, full.MachineryRepo)
	}
}

// passDeep accepts everything — the walk's own branch is under test.
type passDeep struct{}

func (passDeep) Release(context.Context,
	verify.Coords, []verify.Subject, verify.SBOMs, verify.Pins, *verify.StoreView,
) error {
	return nil
}

func (passDeep) VSA(context.Context,
	verify.Coords, []verify.Subject, verify.Pins, *verify.StoreView, verify.EnrichmentDemand,
) error {
	return nil
}

func (passDeep) SourceVSA(context.Context, verify.Coords, []byte, verify.Pins) error { return nil }

// deepSnapshot stages the whole --depth full world and returns the
// argument list one Run needs.
func deepSnapshot(t *testing.T, e *assertEnv, rewrite func(files map[string]string)) []string {
	t.Helper()

	return deepWorld(t, e, rewrite).args
}

// deepFiles is the deep world on disk: the argument list one run over it
// needs, and the snapshot directory its forge reads replay from.
type deepFiles struct {
	args []string
	snap string
}

// deepWorld stages the whole --depth full world and hands it to e, with
// the engine scripted to pass. The forge reads replay through the
// environment's forge, never --snapshot, which full depth refuses: its
// pins are git objects (stele#384).
func deepWorld(t *testing.T, e *assertEnv, rewrite func(files map[string]string)) deepFiles {
	t.Helper()

	w := stageDeep(t, rewrite)

	withVerifier(e.Env, attestorBV{})
	e.reverifies(passDeep{})
	withForge(e.Env, clitest.SnapshotAt(t, w.snap))

	return w
}

// stageDeep writes the deep world's files: the evidence snapshot plus
// what the deep branch reads — the checksum manifest and the two pin
// trees. rewrite, when set, shapes the fixture files before they are
// written.
func stageDeep(t *testing.T, rewrite func(files map[string]string)) deepFiles {
	t.Helper()

	snap := evidenceSnapshotWith(t, rewrite)
	dir := filepath.Dir(snap.dir)

	// Snapshot FileAt stores the path as one escaped segment.
	digest := strings.Repeat("5", 64)
	wfSeg := url.PathEscape(".github/workflows/publish.yml")
	files := map[string]string{
		"acme/widget/releases/v1.0.0/assets/checksums.txt": digest + "  app.tar.gz\n",
		"acme/widget/files/v1.0.0/" + wfSeg: "jobs:\n  publish:\n    uses: acme/canon/.github/workflows/publish.yml@" +
			strings.Repeat("a", 40) + "\n",
		"acme/canon/files/" + strings.Repeat("a", 40) + "/" + wfSeg: "jobs:\n  sign:\n" +
			"    uses: acme/signer/.github/workflows/sign.yml@" + strings.Repeat("b", 40) + "\n",
	}
	for p, c := range files {
		full := filepath.Join(snap.dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The walk's evidence section beside the trust identities the engine
	// judges by: one document, as an auditing adopter commits it.
	evidence := clitest.MustMarshal(t, clitest.PolicyObject(t, clitest.MustRead(t, snap.policy))["evidence"])
	stageFile(t, snap.policy, clitest.WithSections(t, clitest.Policy, `"evidence": `+string(evidence)))

	root := filepath.Join(dir, "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	return deepFiles{snap: snap.dir, args: []string{
		"assert", "evidence", "--org", "acme", "--policy", snap.policy,
		"--trusted-root", root, "--depth", "full",
	}}
}

// TestAssertEvidenceFullDepth drives the whole CLI at --depth full
// over a replayed forge, with the engine scripted to pass — the flag
// path, the trust-authority load and the walk's deep branch in one
// stroke.
func TestAssertEvidenceFullDepth(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), deepSnapshot(t, e, nil), &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	if !strings.Contains(stderr.String()+stdout.String(), "full depth") {
		t.Fatalf("output names no deep leg:\n%s%s", stdout.String(), stderr.String())
	}
}

// TestAssertEvidenceFullDepthOwingNoSourceVerdict: a policy that names no
// source verdict asset needs no history to read one against, so it needs
// no source section either.
func TestAssertEvidenceFullDepthOwingNoSourceVerdict(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	args := deepSnapshot(t, e, nil)

	i := slices.Index(args, "--policy") + 1
	args[i] = clitest.WithoutSection(t, args[i], "source")

	var stdout, stderr bytes.Buffer
	if code := e.run(t.Context(), args, &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}
}

// TestEngineVerifierFailsClosed pins the delegation: the engine's own
// input validation refuses before any network or crypto, so an empty
// subject list can never verify.
func TestEngineVerifierFailsClosed(t *testing.T) {
	t.Parallel()

	ev := &engineVerifier{vp: loadTestPolicy(t), bv: attestorBV{}}
	store := verify.NewStoreView(clitest.ScriptedStore{})
	c := verify.Coords{Owner: "acme", Repo: "widget", Tag: "v1.0.0"}
	pins := verify.Pins{Machinery: strings.Repeat("a", 40), Signer: strings.Repeat("b", 40)}

	if rerr := ev.Release(t.Context(), c, nil, verify.SBOMs{}, pins, store); rerr == nil {
		t.Fatal("Release verified an empty subject list")
	}

	if verr := ev.VSA(t.Context(), c, nil, pins, store, verify.EnrichmentDemand{}); verr == nil {
		t.Fatal("VSA verified an empty subject list")
	}
}

// storeThrottle is the deep world's forge with ONE store read routed to
// a live client: the read for digest goes over HTTP to a server that
// refuses it the way GitHub does, and every other read replays the
// snapshot. The live client is internal/gh's own, so the throttle is
// classified exactly as it is in a real run (stele#339).
//
// The snapshot is embedded by its concrete type, so the population
// still enumerates through the snapshot's own lister.
type storeThrottle struct {
	gh.Snapshot

	store  *gh.Client
	digest string
}

func (f storeThrottle) Attestations(ctx context.Context, owner, repo, sha256Hex string) ([]jsonx.Raw, error) {
	if sha256Hex == f.digest {
		return f.store.Attestations(ctx, owner, repo, sha256Hex)
	}

	return f.Snapshot.Attestations(ctx, owner, repo, sha256Hex)
}

// primaryLimitResponse is the primary-limit refusal in the shape
// GitHub's REST rate-limit page documents
// (https://docs.github.com/rest/using-the-rest-api/rate-limits-for-the-rest-api,
// read 2026-11-15): a 403 with the five x-ratelimit-* headers, remaining
// at 0. The page shows no body; this one is the message GitHub's
// earlier REST overview printed, and it carries no marker.
func primaryLimitResponse(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Ratelimit-Limit", "60")
	h.Set("X-Ratelimit-Remaining", "0")
	h.Set("X-Ratelimit-Used", "60")
	h.Set("X-Ratelimit-Reset", "1377013266")
	h.Set("X-Ratelimit-Resource", "core")
	w.WriteHeader(http.StatusForbidden)
	//nolint:errcheck // test server write
	w.Write([]byte(`{"message":"API rate limit exceeded for xxx.xxx.xxx.xxx. (But here's the good news:` +
		` Authenticated requests get a higher rate limit. Check out the documentation for more details.)",` +
		`"documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"}`))
}

// TestAssertEvidenceThrottledBaseApproval is stele#339's measurement
// at the command surface: `assert evidence --depth full` over a world
// whose store throttles on the base-approval read — or whose transient
// ladder runs out on it — seals CANNOT_JUDGE,
// and no finding is recorded against the pinned base — the walk did
// not see it. The one line the refusal carries is the run's own
// sentence about itself, against the population scope, the shape
// every walk-incomplete run of this verb already has.
func TestAssertEvidenceThrottledBaseApproval(t *testing.T) {
	for _, tc := range []struct {
		name    string
		respond http.HandlerFunc
		says    string
	}{
		{name: "the primary rate limit", respond: primaryLimitResponse, says: "throttled this walk"},
		{name: "a 503 past the ladder", respond: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}, says: "HTTP 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blindBaseApproval(t, tc.respond, tc.says)
		})
	}
}

// blindBaseApproval runs the deep world with the base-approval store
// read answered by respond, and holds the run to CANNOT_JUDGE with no
// finding against the base and a refusal that says what happened.
func blindBaseApproval(t *testing.T, respond http.HandlerFunc, says string) {
	t.Helper()

	e := newAssertEnv(clitest.NewEnv(t))

	baseHex := strings.Repeat("8", 64)
	ref := "docker.io/library/debian:trixie@sha256:" + baseHex

	w := deepWorld(t, e, func(files map[string]string) {
		scoped := strings.Replace(files["policy.json"],
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}}`,
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}, `+
				`"baseImages": {"scopes": [{"name": "pgrx-bases", "mechanism": "pin-file", `+
				`"pinFile": "docker/base-images.toml", "attestorRepo": ".github", `+
				`"attestorIdentity": "https://github.com/acme/.github/.github/workflows/base-attest.yml@refs/heads/main", `+
				`"predicateType": "https://acme.example/attestations/base-image-approval/v1"}]}}}`, 1)

		if scoped == files["policy.json"] {
			t.Fatal("the fixture policy changed shape — the base-scope rewrite matched nothing")
		}

		files["policy.json"] = scoped
	})

	// The forge replays, so the one store read can be
	// routed live.
	pins := filepath.Join(t.TempDir(), "base-images.toml")
	if err := os.WriteFile(pins, []byte("images = [\n  \""+ref+"\",\n]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	args := slices.Concat(w.args, []string{"--base-pins", "pgrx-bases=" + pins, "--json"})

	var reads atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/repos/acme/.github/attestations/sha256:"+baseHex) {
			t.Errorf("the live store was asked for %s, want only the base-approval read", r.URL.Path)
		}

		reads.Add(1)
		respond(w, r)
	}))
	t.Cleanup(srv.Close)

	live := gh.New("")
	live.HTTP = srv.Client()
	live.Base = srv.URL
	live.Sleep = func(context.Context, time.Duration) error { return nil }

	withForge(e.Env, storeThrottle{Snapshot: clitest.SnapshotAt(t, w.snap), store: live, digest: baseHex})

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), args, &stdout, &stderr)
	if code != command.ExitBlind {
		t.Fatalf("Run = %d, want %d (CANNOT_JUDGE)\nstdout: %s\nstderr: %s",
			code, command.ExitBlind, stdout.String(), stderr.String())
	}

	if reads.Load() == 0 {
		t.Fatalf("the base-approval read never reached the store — the row proves nothing\nstdout: %s\nstderr: %s",
			stdout.String(), stderr.String())
	}

	doc := stdout.String()
	if !strings.Contains(doc, `"CANNOT_JUDGE"`) {
		t.Fatalf("report is not CANNOT_JUDGE:\n%s", doc)
	}

	// No finding names the base the run never saw.
	if strings.Contains(doc, `"subject": "`+ref) || strings.Contains(doc, `"subject":"`+ref) {
		t.Fatalf("the report records a finding against %s, which the run never saw:\n%s", ref, doc)
	}

	if !strings.Contains(stderr.String()+doc, says) {
		t.Fatalf("the refusal does not say %q:\nstdout: %s\nstderr: %s", says, doc, stderr.String())
	}
}
