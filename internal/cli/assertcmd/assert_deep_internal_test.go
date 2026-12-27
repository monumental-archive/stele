// The full-depth wiring's own guards: the trust-authority loader's
// refusals, and the engine delegation's fail-closed validation (the
// engine itself is proven in internal/verify).

package assertcmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestLoadFullDepthHappyPath proves the wiring assembles over the
// policy's trust identities — the verifier is scripted, the policy is
// real.
func TestLoadFullDepthHappyPath(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(attestorBV{})

	full, _, err := loadFullDepth(e, enginePolicy(t), []byte(`{"any": "bytes"}`), clitest.NoPins{}, false, nil)
	if err != nil {
		t.Fatalf("loadFullDepth = %v", err)
	}

	if _, ok := full.Tags.(clitest.NoPins); !ok {
		t.Fatalf("Tags = %T, want the resolver the run handed in — pins are read through git", full.Tags)
	}

	if full.MachineryOwner != "acme" || full.MachineryRepo != "canon" {
		t.Fatalf("roots = %s/%s, want the verifier workflow's own repository", full.MachineryOwner, full.MachineryRepo)
	}
}

// TestFullDepthOverADeclaredTrust: a policy that declares no verdict
// owes none, so the walk is handed no verifier's repository; and an
// engine that cannot be built is why no walk starts.
func TestFullDepthOverADeclaredTrust(t *testing.T) {
	t.Parallel()

	vp := enginePolicy(t)
	vp.Trust.Verdict = nil

	full, err := engineFullDepth(vp, clitest.NoPins{}, attestorBV{}, nil)
	if err != nil || full.MachineryOwner != "" || full.MachineryRepo != "" {
		t.Errorf("engineFullDepth = %+v, %v, want no machinery repository", full, err)
	}

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(attestorBV{})
	e.newDeepVerifier = func(
		*policy.Policy, assert.TagResolver, verify.BundleVerifier, sourcechain.Histories,
	) (*assert.FullDepth, error) {
		return nil, errors.New("no engine")
	}

	if _, _, err := loadFullDepth(e, vp, nil, clitest.NoPins{}, false, nil); err == nil || err.Error() != "no engine" {
		t.Errorf("loadFullDepth = %v, want the engine's refusal", err)
	}
}

// passDeep accepts everything — the walk's own branch is under test.
type passDeep struct{}

func (passDeep) Release(context.Context, verify.Coords, *verify.Published, verify.Pins, *verify.StoreView) error {
	return nil
}

func (passDeep) VSA(context.Context,
	verify.Coords, verify.Contents, verify.Pins, *verify.StoreView, verify.EnrichmentDemand,
) error {
	return nil
}

// TagCommit implements assert.TagResolver: every tag is at one commit.
func (passDeep) TagCommit(context.Context, string, string, string) (string, error) {
	return strings.Repeat("c", 40), nil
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

	e.proves(attestorBV{})
	e.passesDeep()
	e.reads(clitest.SnapshotAt(t, w.snap))

	return w
}

// stageDeep records the deep world, and says how a walk over it is asked
// for.
func stageDeep(t *testing.T, rewrite func(files map[string]string)) deepFiles {
	t.Helper()

	w := clitest.DeepSnapshot(t, rewrite)

	return deepFiles{snap: w.Dir, args: []string{
		"assert", "evidence", "--org", "acme", "--policy", w.Policy,
		"--trusted-root", w.Root, "--depth", "full",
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

// TestAssertEvidenceFullDepthOwingASourceVerdict: a policy that names a
// source verdict asset needs the history one is read against, and one that
// declares no source section says of none.
func TestAssertEvidenceFullDepthOwingASourceVerdict(t *testing.T) {
	args := stageDeep(t, nil).args

	i := slices.Index(args, "--policy") + 1
	doc := clitest.PolicyObject(t, clitest.MustRead(t, clitest.WithoutSection(t, args[i], "source")))

	section, ok := doc["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("evidence = %v, want a section", doc["evidence"])
	}

	section["sourceVerdictBundle"] = "source-verdict.json"
	args[i] = clitest.WritePolicy(t, clitest.WithSections(t, string(clitest.MustMarshal(t, doc)),
		`"tags": {"tagPattern": "^v[0-9]", "taggerName": "mint[bot]", "identityPattern": "^https://github\\.com/acme/", `+
			`"proofFloor": {"floor": "certificate-transparency"}}`))

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(attestorBV{})

	refusedAsUsage(t, e, args, "stele assert evidence: the policy owes source verdicts but declares no source section — "+
		"the history they are read against is undeclared\n")
}

// TestEngineVerifierFailsClosed pins the delegation: the engine's own
// input validation refuses before any network or crypto, so an empty
// subject list can never verify.
func TestEngineVerifierFailsClosed(t *testing.T) {
	t.Parallel()

	ev := &engineVerifier{vp: enginePolicy(t), bv: attestorBV{}}
	store := verify.NewStoreView(clitest.ScriptedStore{})
	c := verify.Coords{Owner: "acme", Repo: "widget", Tag: "v1.0.0"}
	pins := verify.Pins{Machinery: strings.Repeat("a", 40), Signer: strings.Repeat("b", 40)}

	if rerr := ev.Release(t.Context(), c, &verify.Published{}, pins, store); rerr == nil {
		t.Fatal("Release verified an empty subject list")
	}

	if verr := ev.VSA(t.Context(), c, verify.Contents{}, pins, store, verify.EnrichmentDemand{}); verr == nil {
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

	e.reads(storeThrottle{Snapshot: clitest.SnapshotAt(t, w.snap), store: live, digest: baseHex})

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
