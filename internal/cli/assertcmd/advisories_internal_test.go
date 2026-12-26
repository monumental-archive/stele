// The advisories surface: what it refuses to start on, what it
// judges, and what it must never call clean.
//
// The exit vocabulary is the point of most of these rows. A scan that
// did not happen and a scan that found nothing both hold zero
// findings; only the exit code can tell a reader which one it got, so
// the first is CANNOT_JUDGE and the second is PASS.

package assertcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// scanDoc is a govulncheck stream in the shape a real v1.7.0 run
// emits — measured, not written from the documentation.
const scanConfig = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck",` +
	`"scanner_version":"v1.7.0","db":"https://vuln.go.dev","db_last_modified":"2026-08-19T17:06:06Z",` +
	`"go_version":"go1.26.6","scan_level":"symbol","scan_mode":"source"}}`

// calledFinding reaches a vulnerable symbol in a mixed-case module —
// the only shape that gates, on the module path that made the join
// worth moving.
const calledFinding = `{"finding":{"osv":"GO-2026-9999","trace":[{"module":"github.com/Masterminds/semver/v3",` +
	`"version":"v3.5.0","package":"github.com/Masterminds/semver/v3","function":"NewConstraint"}]}}`

// advisoryFiles is a scan file, and the directory of the decisions made
// about it.
type advisoryFiles struct {
	scan, vex string
}

// advisoryFixture writes a scan file and a decision directory. An empty
// status writes no decision at all.
func advisoryFixture(t *testing.T, stream, status string) advisoryFiles {
	t.Helper()

	dir := t.TempDir()

	scanPath := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(scanPath, []byte(stream), 0o600); err != nil {
		t.Fatal(err)
	}

	vexDir := filepath.Join(dir, "vex")
	if err := os.Mkdir(vexDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if status != "" {
		// The product purl is the LITERAL a published stele SBOM
		// carries — lowercased, and never derived here from the module
		// path the finding names.
		doc := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-08-20T00:00:00Z",` +
			`"statements":[{"vulnerability":{"name":"GO-2026-9999"},"status":"` + status + `",` +
			`"justification":"vulnerable_code_not_present",` +
			`"products":[{"@id":"pkg:golang/github.com/masterminds/semver/v3@v3.5.0"}]}]}`
		if err := os.WriteFile(filepath.Join(vexDir, "d.openvex.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return advisoryFiles{scan: scanPath, vex: vexDir}
}

func TestAssertAdvisoriesUsage(t *testing.T) {
	advisory := advisoryFixture(t, scanConfig, "")

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no scan", []string{"assert", "advisories", "--vex", advisory.vex, "--subject", "."}, "--scan is required"},
		{"no vex", []string{"assert", "advisories", "--scan", advisory.scan, "--subject", "."}, "--vex is required"},
		{
			"no subject",
			[]string{"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex},
			"--subject is required",
		},
		{
			"an unknown scanner names both it knows",
			[]string{
				"assert", "advisories", "--scanner", "osv", "--scan", advisory.scan, "--vex", advisory.vex, "--subject", ".",
			},
			`--scanner is govulncheck or cargo-deny, not "osv"`,
		},
		{
			"unreadable scan",
			[]string{
				"assert", "advisories", "--scan", filepath.Join(t.TempDir(), "absent.json"),
				"--vex", advisory.vex, "--subject", ".",
			},
			"absent.json",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d", code, command.ExitUsage)
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

// The verdict rows: what each input state exits as. A decision that
// denies excuses; one that admits, withholds or claims remediation
// does not; and a stream that is not a scan is neither pass nor fail.
func TestAssertAdvisoriesVerdicts(t *testing.T) {
	for _, tt := range []struct {
		name   string
		stream string
		status string
		want   int
	}{
		{"a called finding with no decision fails", scanConfig + calledFinding, "", command.ExitRefused},
		{"a denying decision excuses it", scanConfig + calledFinding, "not_affected", command.ExitOK},
		{"the other dialect's denial excuses it too", scanConfig + calledFinding, "false_positive", command.ExitOK},
		{"an admission does not excuse", scanConfig + calledFinding, "affected", command.ExitRefused},
		{"an unfinished judgment does not excuse", scanConfig + calledFinding, "under_investigation", command.ExitRefused},
		{"a remediation claim the scan disproves does not excuse", scanConfig + calledFinding, "fixed", command.ExitRefused},
		{"a scan finding nothing passes", scanConfig, "", command.ExitOK},
		{"a stream that is not a scan cannot be judged", `{"results":[]}`, "", command.ExitBlind},
		{"an empty stream cannot be judged", "", "", command.ExitBlind},
		{
			"a truncated stream cannot be judged", scanConfig + `{"finding":{"osv":"GO-1","trace":[{"mod`, "",
			command.ExitBlind,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			advisory := advisoryFixture(t, tt.stream, tt.status)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex, "--subject", "example.com/mod",
			}, &stdout, &stderr)

			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}
		})
	}
}

// A non-excusing decision must be named on the finding it failed to
// excuse: a red line whose reader cannot tell somebody already looked
// is how one advisory gets triaged twice.
func TestAssertAdvisoriesNamesANonExcusingDecision(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	advisory := advisoryFixture(t, scanConfig+calledFinding, "affected")

	var stdout, stderr bytes.Buffer

	if code := e.run(t.Context(), []string{
		"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex, "--subject", "example.com/mod",
	}, &stdout, &stderr); code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d", code, command.ExitRefused)
	}

	for _, want := range []string{"affected", "does not excuse", "d.openvex.json"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout = %q, want it to name %q", stdout.String(), want)
		}
	}
}

// --json puts the document on stdout and moves progress to stderr, so
// a caller can pipe one without the other.
func TestAssertAdvisoriesJSON(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	advisory := advisoryFixture(t, scanConfig+calledFinding, "not_affected")

	var stdout, stderr bytes.Buffer

	if code := e.run(t.Context(), []string{
		"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex,
		"--subject", "example.com/mod", "--json",
	}, &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("Run = %d, want %d: %s", code, command.ExitOK, stderr.String())
	}

	doc, err := jsonx.DecodeForeign[clitest.Report](stdout.Bytes())
	if err != nil {
		t.Fatalf("stdout is not one report document: %v", err)
	}

	if doc.Target == nil || *doc.Target != "assert advisories" {
		t.Errorf("target = %v, want the verb that sealed it", doc.Target)
	}

	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Errorf("verdict = %v, want PASS", doc.Verdict)
	}

	if strings.Contains(stdout.String(), "govulncheck v1.7.0, db") {
		t.Error("progress reached stdout in a --json run")
	}

	if !strings.Contains(stderr.String(), "govulncheck v1.7.0") {
		t.Errorf("stderr = %q, want the scanner banner", stderr.String())
	}
}

// A malformed decision refuses the run rather than deciding nothing
// silently — the vexjoin law, reached through this surface.
func TestAssertAdvisoriesRefusesAMalformedDecision(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	advisory := advisoryFixture(t, scanConfig, "")

	if err := os.WriteFile(filepath.Join(advisory.vex, "broken.openvex.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	if code := e.run(t.Context(), []string{
		"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex, "--subject", ".",
	}, &stdout, &stderr); code == command.ExitOK {
		t.Fatalf("Run = %d, want a refusal: %s", code, stderr.String())
	}
}

// The stream contract, on every path that writes: a dead sink is
// reported as an I/O failure, never as a verdict.
func TestAssertAdvisoriesOutputFailures(t *testing.T) {
	advisory := advisoryFixture(t, scanConfig+calledFinding, "not_affected")

	args := []string{"assert", "advisories", "--scan", advisory.scan, "--vex", advisory.vex, "--subject", "."}

	t.Run("dead stdout during a passing run", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		var stderr bytes.Buffer

		if code := e.run(t.Context(), args, clitest.FailWriter{}, &stderr); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stdout during a --json run", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		var stderr bytes.Buffer

		if code := e.run(
			t.Context(), append(append([]string{}, args...), "--json"), clitest.FailWriter{}, &stderr,
		); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		if code := e.run(
			t.Context(), []string{"assert", "advisories"}, clitest.FailWriter{}, clitest.FailWriter{},
		); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stderr while refusing an unreadable scan", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		unreadable := []string{
			"assert", "advisories", "--scan", filepath.Join(t.TempDir(), "absent.json"),
			"--vex", advisory.vex, "--subject", ".",
		}
		if code := e.run(t.Context(), unreadable, clitest.FailWriter{}, clitest.FailWriter{}); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})
}
