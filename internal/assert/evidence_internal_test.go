// The evidence walk's inner readings, where a caller cannot see the
// value that comes beside a refusal or a "no".

package assert

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

// statementLine is one bundle line whose statement covers the digests.
func statementLine(digests ...string) string {
	subjects := make([]string, 0, len(digests))
	for _, d := range digests {
		subjects = append(subjects, `{"name": "app", "digest": {"sha256": "`+d+`"}}`)
	}

	return payloadLine(base64.StdEncoding.EncodeToString([]byte(`{"subject": [` + strings.Join(subjects, ", ") + `]}`)))
}

// payloadLine is one bundle line carrying the payload given.
func payloadLine(payload string) string { return `{"dsseEnvelope": {"payload": "` + payload + `"}}` }

// TestSubjectDigestsReadsEveryLine: every line that is not blank is one
// statement, and a refusal counts those lines alone.
func TestSubjectDigestsReadsEveryLine(t *testing.T) {
	t.Parallel()

	one, two := strings.Repeat("1", 64), strings.Repeat("2", 64)

	for _, tc := range []struct {
		name, asset string
		want        []string
		// refuses opens the refusal; "" is an answer.
		refuses string
	}{
		{name: "one line", asset: statementLine(one, two), want: []string{one, two}},
		{
			name:  "blank lines before, between and after",
			asset: "\n" + statementLine(one) + "\n \n" + statementLine(two) + "\n",
			want:  []string{one, two},
		},
		{
			name: "a digest that is not one names no subject", asset: statementLine("sha256:"+one, two),
			want: []string{two},
		},
		{name: "nothing", refuses: "the bundle asset is empty"},
		{name: "blank lines alone", asset: "\n \n", refuses: "the bundle asset is empty"},
		{
			name: "a second line that is no bundle", asset: statementLine(one) + "\n\nnot json",
			refuses: "bundle line 2: jsonx: decode: ",
		},
		{
			name: "a payload in no alphabet", asset: payloadLine("!!"),
			refuses: "bundle line 1: not base64 in any accepted alphabet",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := subjectDigests([]byte(tc.asset))
			if !slices.Equal(got, tc.want) {
				t.Errorf("subjectDigests = %v, want %v", got, tc.want)
			}

			if tc.refuses == "" {
				if err != nil {
					t.Error(err)
				}

				return
			}

			if err == nil || !strings.HasPrefix(err.Error(), tc.refuses) {
				t.Errorf("err = %v, want a refusal opening %q", err, tc.refuses)
			}
		})
	}
}

// TestStoreHasVSAFindsNothingBesideARefusal: a store that could not be
// read holds no verdict this walk saw.
func TestStoreHasVSAFindsNothingBesideARefusal(t *testing.T) {
	t.Parallel()

	torn := errors.New("store torn")
	rel := NewReleaseView(attestationForge{err: torn}, "acme", "widget", "v1.0.0")

	held, err := (&evidenceWalk{}).storeHasVSA(t.Context(), rel, "aa")
	if held || !errors.Is(err, torn) || !strings.HasPrefix(err.Error(), "assert: store for sha256:aa: ") {
		t.Fatalf("storeHasVSA = %v, %v, want the store's own refusal", held, err)
	}
}

// TestBurnedBy: the failed run that burns a release, and no name where
// none does.
func TestBurnedBy(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name              string
		publishes, failed []string
		want              string
		burned            bool
	}{
		{name: "no run failed"},
		{name: "any run burns where none is named", failed: []string{"ci", "publish"}, want: "ci", burned: true},
		{
			name: "the named run burns", publishes: []string{"publish"}, failed: []string{"ci", "publish"},
			want: "publish", burned: true,
		},
		{name: "another run does not", publishes: []string{"publish"}, failed: []string{"ci"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := &evidenceWalk{pol: &EvidencePolicy{PublishWorkflows: tc.publishes}}
			if got, burned := w.burnedBy(tc.failed); got != tc.want || burned != tc.burned {
				t.Errorf("burnedBy = %q, %v, want %q, %v", got, burned, tc.want, tc.burned)
			}
		})
	}
}
