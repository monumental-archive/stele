// Fuzz target for the level reader (#510): a verdict's levels are
// strings another verifier wrote, and a policy's are strings its author
// typed. The seeds are the values the package's own tests read.

package policy_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/policy"
)

func FuzzParseLevel(f *testing.F) {
	for _, level := range []string{
		"SLSA_BUILD_LEVEL_3",
		"SLSA_SOURCE_LEVEL_0",
		"SLSA_DEPENDENCY_LEVEL_10",
		"UNEVALUATED",
		"FAILED",
		"SLSA_BUILD_LEVEL_three",
		"slsa_build_level_3",
		"SLSA_BUILD_LEVEL_3 ",
		"SLSA_BUILD_LEVEL_99999999999999999999999",
	} {
		f.Add(level)
	}

	f.Fuzz(func(_ *testing.T, level string) {
		if _, _, ok := policy.ParseLevel(level); !ok {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
