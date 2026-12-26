package clitest_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/tbtest"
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

// TestNewInputsNeedsSomewhereToWrite: the refusal is the test's that
// asked.
func TestNewInputsNeedsSomewhereToWrite(t *testing.T) {
	t.Parallel()

	got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.NewInputs(tb) })
	if len(got.Said) != 1 || got.Blamed != "" {
		t.Errorf("refused %+v, want one refusal at the call", got)
	}
}
