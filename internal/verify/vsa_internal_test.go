package verify

import (
	"slices"
	"testing"
)

func TestCommonLevels(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		claimed [][]string
		want    []string
	}{
		{
			"one list",
			[][]string{{"SLSA_BUILD_LEVEL_3", "ORG_SCANNED"}},
			[]string{"ORG_SCANNED", "SLSA_BUILD_LEVEL_3"},
		},
		{
			"nothing in common beyond the target",
			[][]string{{"SLSA_BUILD_LEVEL_3", "ORG_SCANNED"}, {"ORG_REPRODUCED", "SLSA_BUILD_LEVEL_3"}},
			[]string{"SLSA_BUILD_LEVEL_3"},
		},
		{
			// Custom values carry no one-per-track rule, so a verdict
			// may repeat one: it is still one value, and a repeat is
			// not a second subject's claim.
			"a value one list repeats",
			[][]string{
				{"ORG_SCANNED", "ORG_SCANNED", "SLSA_BUILD_LEVEL_3", "ORG_REPRODUCED", "ORG_REPRODUCED"},
				{"SLSA_BUILD_LEVEL_3", "ORG_SCANNED"},
			},
			[]string{"ORG_SCANNED", "SLSA_BUILD_LEVEL_3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := commonLevels(tt.claimed); !slices.Equal(got, tt.want) {
				t.Errorf("commonLevels = %v, want %v", got, tt.want)
			}
		})
	}
}
