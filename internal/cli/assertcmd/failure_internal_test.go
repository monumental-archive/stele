// How an assert run ends when it cannot say what it found, when an input
// it needs will not read, and when it is interrupted.

package assertcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/oci"
)

// TestAnAssertThatCannotWriteItsOutputSaysWhy: a run that judged and
// could not say so names the write that failed, whichever way it ends.
func TestAnAssertThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	snap := evidenceSnapshot(t)
	plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
	pub := newPubFixture(t)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"evidence", []string{"--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir}},
		{"plans", []string{"--policy", plans.policy, "--classes", "wasm-npm", plans.plan}},
		{"permissions", []string{"--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root}},
		{"inventory", []string{plans.plan}},
		{"published", []string{"--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects, "--rehearsal"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			code := newAssertEnv(clitest.NewEnv(t)).run(
				t.Context(), append([]string{"assert", tt.name}, tt.args...), clitest.FailWriter{}, &stderr,
			)
			if code != command.ExitIO || stderr.String() != "sink closed\n" {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, "sink closed\n")
			}
		})
	}
}

// TestFailedOutputWriteSaysWhy: a document that could not be placed is
// an output failure naming the flag and the path it was given.
func TestFailedOutputWriteSaysWhy(t *testing.T) {
	plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	pub := newPubFixture(t)
	path := filepath.Join(t.TempDir(), "no-such-dir", "document.json")

	for _, tt := range []struct {
		name, flag string
		args       []string
	}{
		{"the judged plan set", "--out", []string{
			"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm",
		}},
		{"the proven manifest", "--out", []string{
			"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects,
			"--package", ".tgz=@acme/widget@1.0.0",
		}},
		{"a rehearsed manifest", "--out", []string{
			"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects,
			"--rehearsal",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			liveStores().serve(e)

			args := append(slices.Clone(tt.args), tt.flag, path)
			if tt.args[1] == targetPlans {
				args = append(args, plans.plan)
			}

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), args, &stdout, &stderr)
			want := tt.flag + ": open " + path + ": no such file or directory\n"

			if code != command.ExitIO || stderr.String() != want {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, want)
			}
		})
	}
}

// TestAnUnreadableDecisionNamesTheTargetThatReadIt: the two targets that
// join against the VEX decisions share the loader and not each other's
// name.
func TestAnUnreadableDecisionNamesTheTargetThatReadIt(t *testing.T) {
	t.Parallel()

	policy := blastSnapshot(t).Policy

	vex := t.TempDir()
	if err := os.Symlink("gone", filepath.Join(vex, "acme.openvex.json")); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		target string
		args   []string
	}{
		{"advisories", []string{"--scan", "unread.json", "--subject", "acme/widget"}},
		{"blast-radius", []string{"--org", "acme", "--policy", policy}},
	} {
		t.Run(tt.target, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			args := append([]string{"assert", tt.target, "--vex", vex}, tt.args...)
			code := newAssertEnv(clitest.NewEnv(t)).run(t.Context(), args, &stdout, &stderr)
			want := "stele assert " + tt.target + ": vex decisions (--vex): " +
				"openat acme.openvex.json: no such file or directory\n"

			if code != command.ExitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), command.ExitUsage, want)
			}
		})
	}
}

// TestARefusedAssertSaysWhyOnce: a run that could not judge says why and
// that it could not, on stderr and in one piece, whether its report is
// read by a person or a program. The report carries the cause too.
func TestARefusedAssertSaysWhyOnce(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"as text", []string{"assert", "image-facts"}},
		{"as a document", []string{"assert", "image-facts", "--json"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			e.pulls(clitest.ScriptedOCI{IndexErr: errors.New("registry torn")})
			e.handsFacts(`{"rev": "abc"}`)

			var (
				stdout bytes.Buffer
				stderr writes
			)

			code := e.run(t.Context(), tt.args, &stdout, &stderr)
			want := writes{"assert: registry torn\nstele assert: the run could not see enough to judge\n"}

			if code != command.ExitBlind || !slices.Equal(stderr, want) || !strings.Contains(stdout.String(), "registry torn") {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr, command.ExitBlind, want)
			}
		})
	}
}

// writes is a stream that keeps each write apart.
type writes []string

func (w *writes) Write(p []byte) (int, error) {
	*w = append(*w, string(p))

	return len(p), nil
}

// interruptingSource is a registry and a forge the run is interrupted
// while reading.
type interruptingSource struct {
	gh.Forge
	oci.Reader

	interrupt context.CancelFunc
}

func (s *interruptingSource) Index(ctx context.Context, _, _ string) ([]byte, error) {
	s.interrupt()

	return nil, fmt.Errorf("reading the registry: %w", ctx.Err())
}

func (s *interruptingSource) ListRepos(ctx context.Context, _ string) ([]gh.Repo, error) {
	s.interrupt()

	return nil, fmt.Errorf("listing the organisation: %w", ctx.Err())
}

// TestAnInterruptedAssertSealsNoReport: whether the interrupt cut the
// engine's reads, the population's listing or the gathering of what is
// judged, the run says that it was interrupted and nothing else.
func TestAnInterruptedAssertSealsNoReport(t *testing.T) {
	blast := blastSnapshot(t)
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"the engine", []string{"image-facts"}},
		{"the listing", []string{"blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex}},
		{"the callers", []string{"permissions", "--org", "acme", "--policy", checkout.policy, "--tree", checkout.root}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())

			var stdout, stderr bytes.Buffer

			source := &interruptingSource{interrupt: cancel}

			e := newAssertEnv(clitest.NewEnv(t))
			e.pulls(source)
			e.handsFacts(`{"rev": "abc"}`)
			e.reads(source)

			code := e.run(ctx, append([]string{"assert"}, tt.args...), &stdout, &stderr)
			said := stderr.String()

			if code != command.ExitBlind || stdout.Len() != 0 || said != "stele: interrupted before the run could finish\n" {
				t.Fatalf("run = %d, stdout %q, stderr %q, want %d, no report and the one line",
					code, stdout.String(), stderr.String(), command.ExitBlind)
			}
		})
	}
}
