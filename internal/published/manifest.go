package published

import (
	"errors"
	"fmt"

	"github.com/monumental-archive/stele/internal/verify"
)

// ParseSubjects reads a checksum file, the format the build writes and
// the signer attests, through ParseFiles, so every manifest input is
// held to a digest and a name with no white space in it.
func ParseSubjects(text string) ([]verify.Subject, error) {
	files, err := ParseFiles(text)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}

	subjects := make([]verify.Subject, 0, len(files))
	for _, f := range files {
		subjects = append(subjects, verify.Subject{Name: f.Name, SHA256: f.SHA256})
	}

	return subjects, nil
}

// ParsePlan reads the inventory plan manifest — the same sha256sum
// shape as every other manifest input, because the plan reaches the
// engine as digests. A plan document that names nothing is refused:
// declaring a plan and planning nothing is not the same claim as
// declaring no plan, and only the second one may soften the gate.
func ParsePlan(text string) ([]verify.Subject, error) {
	planned, err := ParseSubjects(text)
	if err != nil {
		return nil, err
	}

	if len(planned) == 0 {
		return nil, errors.New(
			"the inventory plan names no document — a declared plan that plans nothing is not an absent plan",
		)
	}

	return planned, nil
}
