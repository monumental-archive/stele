// The runner's exit-code contract against scripted stand-in binaries:
// 0 and 1 are answers, 128 is the typed zero-packages fault, anything
// else is a scanner failure.

package osv_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/standin"
)

// scannerDir plants a stand-in scanner with the given exit code into a
// fresh directory, under the name the belt installs, and returns the
// directory — so the same world serves both a Runner pointed at an
// explicit path and a PATH lookup. The stand-in is the test binary
// itself behind a symlink (internal/standin): a written script races
// on "text file busy" under a concurrent fork (stele#320).
func scannerDir(t *testing.T, exit int) string {
	t.Helper()

	return standin.Plant(t, "osv-scanner", &standin.Spec{Stdout: "{\"results\": []}\n", Exit: exit})
}

// TestMain lets this test binary serve as its own stand-in scanner.
func TestMain(m *testing.M) {
	os.Exit(standin.Main(m))
}

// scriptScanner returns a Runner pointed at that stand-in by path.
func scriptScanner(t *testing.T, exit int) osv.Runner {
	t.Helper()

	return osv.Runner{Bin: filepath.Join(scannerDir(t, exit), "osv-scanner")}
}

func TestRunnerExitContract(t *testing.T) {
	t.Parallel()

	for _, exit := range []int{0, 1} {
		report, err := scriptScanner(t, exit).Scan(t.Context(), []byte("{}"))
		if err != nil || report == nil {
			t.Fatalf("exit %d: report=%v err=%v — an answer, not an error", exit, report, err)
		}
	}

	// Each answer is read, and one that cannot be is no answer.
	for _, exit := range []int{0, 1} {
		dir := standin.Plant(t, "osv-scanner", &standin.Spec{Stdout: "not json", Exit: exit})

		if report, err := (osv.Runner{Bin: filepath.Join(dir, "osv-scanner")}).Scan(t.Context(), nil); err == nil {
			t.Fatalf("exit %d with no report = %v, want an error", exit, report)
		}
	}

	if _, err := scriptScanner(t, 128).Scan(t.Context(), []byte("{}")); !errors.Is(err, osv.ErrZeroPackages) {
		t.Fatalf("exit 128: err=%v, want ErrZeroPackages", err)
	}

	if _, err := scriptScanner(t, 2).Scan(t.Context(), []byte("{}")); err == nil || errors.Is(err, osv.ErrZeroPackages) {
		t.Fatalf("exit 2: err=%v, want a scanner failure", err)
	}

	if _, err := (osv.Runner{Bin: "/no/such/scanner"}).Scan(t.Context(), []byte("{}")); err == nil {
		t.Fatal("a missing binary did not refuse")
	}
}

// TestRunnerDefaultsToPATH pins the zero-value Runner's stance: an
// unset Bin is the binary the belt installs, resolved from PATH — not
// an empty argv[0] the exec layer would refuse before any scan.
func TestRunnerDefaultsToPATH(t *testing.T) {
	t.Setenv("PATH", scannerDir(t, 0))

	report, err := (osv.Runner{}).Scan(t.Context(), []byte("{}"))
	if err != nil || report == nil {
		t.Fatalf("Scan = %v, %v — an unset Bin must resolve osv-scanner from PATH", report, err)
	}
}

// TestRunnerRefusesUnwritableScratch: the scanner reads paths, so an
// SBOM that never reaches a scratch file is a fault BEFORE the scan —
// never a scan of nothing reported clean.
func TestRunnerRefusesUnwritableScratch(t *testing.T) {
	scanner := scriptScanner(t, 0)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))

	_, err := scanner.Scan(t.Context(), []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "scratch file") {
		t.Fatalf("Scan = %v, want the scratch-file refusal", err)
	}
}

// TestAnInterruptedScanIsTheContextsError: a scan cut short is neither
// a clean one nor one with findings.
func TestAnInterruptedScanIsTheContextsError(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	bin := filepath.Join(standin.Plant(t, "osv-scanner", &standin.Spec{Stdout: "{}", Exit: 1}), "osv-scanner")

	if _, err := (osv.Runner{Bin: bin}).Scan(ctx, []byte("{}")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Scan = %v, want the context's error", err)
	}
}
