package published_test

import (
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestParseSubjectsAndPlan: both read one record form. A manifest may
// name nothing; a declared plan may not.
func TestParseSubjectsAndPlan(t *testing.T) {
	t.Parallel()

	two := []verify.Subject{{Name: "a.tgz", SHA256: hexA}, {Name: "b.tgz", SHA256: hexB}}

	for _, tt := range []struct {
		name, text             string
		subjects               []verify.Subject
		manifestErr, planError string
	}{
		{name: "two records", text: hexA + "  a.tgz\n" + hexB + "  b.tgz\n", subjects: two},
		{
			name: "none", text: "\n",
			planError: "the inventory plan names no document — a declared plan that plans nothing is not an absent plan",
		},
		{
			name: "no record", text: "junk\n",
			manifestErr: "manifest: subject line 1 is not a sha256sum record",
			planError:   "manifest: subject line 1 is not a sha256sum record",
		},
	} {
		for _, read := range []struct {
			name  string
			parse func(string) ([]verify.Subject, error)
			want  string
		}{{"ParseSubjects", published.ParseSubjects, tt.manifestErr}, {"ParsePlan", published.ParsePlan, tt.planError}} {
			got, err := read.parse(tt.text)
			if read.want != "" {
				if got != nil || err == nil || err.Error() != read.want {
					t.Errorf("%s, %s = %v, %v, want %q", tt.name, read.name, got, err, read.want)
				}

				continue
			}

			if err != nil || !slices.Equal(got, tt.subjects) {
				t.Errorf("%s, %s = %v, %v, want %v", tt.name, read.name, got, err, tt.subjects)
			}
		}
	}
}
