package clitest_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestNewInputs: a run's files, each what the run takes it for.
func TestNewInputs(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)

	subjects, err := command.DigestManifest("the subjects", px.Subjects)
	if err != nil || len(subjects) != 1 || subjects[0].Name != "app.tar.gz" || subjects[0].SHA256 != clitest.SubjectSHA {
		t.Errorf("the subjects = %+v, %v, want the one", subjects, err)
	}

	if clitest.MustRead(t, px.Policy) != clitest.Policy || clitest.MustRead(t, px.Root) == "" {
		t.Errorf("the policy or the root is not what a run reads")
	}
}
