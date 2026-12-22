// What a command is handed when no test has scripted it.
//
// Every verb here reaches the network, the toolchain or the working
// tree through a constructor that tests replace: a field of env, or a
// package variable where the command is not handed an env yet. That
// makes the tests hermetic and leaves exactly one thing unasserted: the
// PRODUCTION value. A stub left behind as a default would not fail a
// single test in this package — every one of them installs its own —
// and would ship a binary that derives empty inventories, reads no
// rules, and resolves no publication times, all of it looking like a
// clean run.
//
// The token lookup is asserted for the same reason. Two spellings are
// in use across the org's runners (GITHUB_TOKEN is what a workflow
// sets by default, GH_TOKEN what the CLI and a developer's shell use),
// and a client built with an empty token is anonymous — which does not
// fail, it just gets rate-limited into a degraded read that the walk
// then reports as CANNOT_JUDGE.

package cli

import (
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/pkgtime"
)

// TestSeamsDefaultToProduction: each seam, unswapped, is the real
// thing rather than nil or a stand-in.
func TestSeamsDefaultToProduction(t *testing.T) {
	e := newEnv(io.Discard, io.Discard)

	if _, ok := e.newScanner().(osv.Runner); !ok {
		t.Errorf("newScanner = %T, want the osv-scanner binary", e.newScanner())
	}

	resolver, ok := newEnv(io.Discard, io.Discard).newPkgTime().(*pkgtime.Client)
	if !ok {
		t.Fatal("newPkgTime is not the registry client")
	}

	// The registry the package doc rests its trust argument on: the
	// same checksummed proxy a Go build already fetches through, never
	// a host this tool introduced.
	if resolver.GoProxy != "https://proxy.golang.org" {
		t.Errorf("newPkgTime resolves against %q", resolver.GoProxy)
	}

	if newForge() == nil {
		t.Error("newForge produced no forge client")
	}
}

// TestForgeClientsReadEitherTokenSpelling. GITHUB_TOKEN is what a
// workflow gets for free; GH_TOKEN is what the CLI and a developer's
// shell set. Both clients must accept either, and prefer the first
// where both are present — an anonymous client does not fail loudly,
// it degrades into rate-limited reads that surface much later as an
// unjudgeable population.
func TestForgeClientsReadEitherTokenSpelling(t *testing.T) {
	for _, tt := range []struct {
		name              string
		github, gh, plain string
	}{
		{"the workflow's spelling", "from-github-token", "", "from-github-token"},
		{"the shell's spelling", "", "from-gh-token", "from-gh-token"},
		{"both, the workflow's wins", "from-github-token", "from-gh-token", "from-github-token"},
		{"neither, which is anonymous", "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", tt.github)
			t.Setenv("GH_TOKEN", tt.gh)

			e := newEnv(io.Discard, io.Discard)

			if got := e.newClient().Token; got != tt.plain {
				t.Errorf("newClient's token = %q, want %q", got, tt.plain)
			}

			if got := e.newMetaClient("https://github.example").Token; got != tt.plain {
				t.Errorf("newMetaClient's token = %q, want %q", got, tt.plain)
			}
		})
	}
}

// TestOpenFactsGitReadsARealCheckout: the released checkout is opened
// through the same git boundary every other verb uses, so a directory
// that is not a repository refuses here rather than producing facts
// about nothing.
func TestOpenFactsGitReadsARealCheckout(t *testing.T) {
	t.Parallel()

	if _, err := newEnv(io.Discard, io.Discard).openFactsGit(t.Context(), t.TempDir()); err == nil {
		t.Error("openFactsGit accepted a directory git does not recognise")
	}
}
