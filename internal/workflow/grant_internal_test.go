package workflow

import (
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// TestAbsentGrantIsFoundFalse: a `permissions:` key the file does not
// have is an answer — not found, no grant, no error — and one it has is
// found even when it grants nothing.
func TestAbsentGrantIsFoundFalse(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		doc   string
		found bool
	}{
		{name: "no block", doc: "jobs: {}", found: false},
		{name: "an empty block", doc: "permissions: {}", found: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var f wfFile
			if err := yaml.Unmarshal([]byte(tt.doc), &f); err != nil {
				t.Fatalf("Unmarshal = %v", err)
			}

			grant, found, err := parseGrant(&f.Permissions)
			if err != nil || found != tt.found || (grant != nil) != tt.found {
				t.Fatalf("parseGrant = %v, %v, %v, want found %v", grant, found, err, tt.found)
			}
		})
	}
}
