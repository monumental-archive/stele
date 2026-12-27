// The previous block as a value: what it states, and what it refuses
// to state as an empty string.

package derive_test

import (
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/jsonx"
)

func TestPreviousOf(t *testing.T) {
	for _, tc := range []struct {
		name string
		base derive.Base
		want derive.Previous
	}{
		// A first release has no predecessor. Every field stays absent
		// rather than empty: a consumer told version "" and tag "" has
		// to decide what those mean, which is the interpretation this
		// block exists to remove.
		{
			name: "a namespace that has never released",
			base: derive.Base{},
			want: derive.Previous{},
		},
		{
			name: "a release under the v namespace",
			base: derive.Base{Version: semver.MustParse("0.19.1"), Tag: "v0.19.1"},
			want: derive.Previous{Exists: true, Version: "0.19.1", Tag: "v0.19.1"},
		},
		// The imported repository: the version is ordinary, the tag is
		// whatever its old scheme minted, and the block reports the tag
		// it was read from rather than the one a scheme predicts.
		{
			name: "a release under a per-crate namespace",
			base: derive.Base{Version: semver.MustParse("1.2.3"), Tag: "edtf-postgres-v1.2.3"},
			want: derive.Previous{Exists: true, Version: "1.2.3", Tag: "edtf-postgres-v1.2.3"},
		},
		// Debris beside the base changes nothing about the previous
		// release: it was skipped and named where it was found.
		{
			name: "debris in the namespace does not reach the block",
			base: derive.Base{
				Version: semver.MustParse("1.0.0"), Tag: "v1.0.0",
				Skipped: []string{"v0.9-pre-import"},
			},
			want: derive.Previous{Exists: true, Version: "1.0.0", Tag: "v1.0.0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := derive.PreviousOf(tc.base)

			if got != tc.want {
				t.Errorf("PreviousOf(%+v) = %+v, want %+v", tc.base, got, tc.want)
			}
		})
	}
}

// The encoding is the contract — a consumer decodes this, so the
// distinctions have to survive the round trip to JSON rather than
// living only in the Go type.
func TestPreviousEncodesItsAbsences(t *testing.T) {
	for _, tc := range []struct {
		name     string
		previous derive.Previous
		want     string
	}{
		{
			name:     "a first release says so; no empty version, no empty tag",
			previous: derive.Previous{},
			want:     `{"exists":false}`,
		},
		{
			name:     "a release, its version and its tag verbatim",
			previous: derive.Previous{Exists: true, Version: "1.2.3", Tag: "edtf-postgres-v1.2.3"},
			want:     `{"exists":true,"version":"1.2.3","tag":"edtf-postgres-v1.2.3"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := jsonx.Marshal(tc.previous)
			if err != nil {
				t.Fatalf("Marshal = %v", err)
			}

			if string(encoded) != tc.want {
				t.Errorf("encoded =\n%s\nwant\n%s", encoded, tc.want)
			}

			// One line, always: the block travels as one key=value pair
			// through a job output, and a newline inside it would split
			// one fact into two the reader cannot rejoin.
			if strings.ContainsAny(string(encoded), "\n\r") {
				t.Errorf("the encoded block spans lines:\n%s", encoded)
			}
		})
	}
}
