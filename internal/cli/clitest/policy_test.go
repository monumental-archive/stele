package clitest_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestThePoliciesLoad: both documents are ones the loader accepts, and
// Policy declares what the smallest does not.
func TestThePoliciesLoad(t *testing.T) {
	t.Parallel()

	whole, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil || whole.Source == nil || whole.Verify().Build == nil {
		t.Errorf("Policy = %+v, %v, want a source and a build section", whole, err)
	}

	smallest, err := policyfile.Load([]byte("{" + clitest.MinimalMembers + "}"))
	if err != nil || smallest.Source != nil {
		t.Errorf("MinimalMembers = %+v, %v, want no source section", smallest, err)
	}
}

// TestSections: a section is declared beside the others, and taken away
// from them, in documents a run can read.
func TestSections(t *testing.T) {
	t.Parallel()

	both := clitest.WithSections(t, `{"a": 1}`, `"b": 2`)
	if both != `{"a":1,"b":2}` {
		t.Errorf("WithSections = %s", both)
	}

	path := clitest.WritePolicy(t, both)

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != command.OwnerRW || clitest.MustRead(t, path) != both {
		t.Errorf("WritePolicy wrote %q, %v", clitest.MustRead(t, path), err)
	}

	if got := clitest.MustRead(t, clitest.WithoutSection(t, path, "a")); got != `{"b":2}` {
		t.Errorf("WithoutSection = %s", got)
	}
}

// TestUndecidedPolicy: it declares what Policy does, but for the decision.
func TestUndecidedPolicy(t *testing.T) {
	t.Parallel()

	whole, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	got, err := policyfile.Load([]byte(clitest.MustRead(t, clitest.UndecidedPolicy(t))))
	if err != nil {
		t.Fatal(err)
	}

	if whole.Trust.Decision == nil || got.Trust.Decision != nil {
		t.Errorf("the decision is %+v, was %+v, want it taken out", got.Trust.Decision, whole.Trust.Decision)
	}

	whole.Trust.Decision = nil
	if !reflect.DeepEqual(got, whole) {
		t.Errorf("UndecidedPolicy = %+v, want %+v", got, whole)
	}

	// With nowhere to write it, the test that asked for it fails.
	refused := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.UndecidedPolicy(tb) })
	if len(refused.Said) != 1 || refused.Blamed != "" {
		t.Errorf("refused %+v, want one refusal at the call", refused)
	}
}

// TestPolicyRefusals: a fixture that is not what the test took it for
// fails that test, and says why.
func TestPolicyRefusals(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "gone")
	path := clitest.WritePolicy(t, `{"a": 1}`)

	for _, tt := range []struct {
		name string
		ask  func(tb testing.TB)
		want string
	}{
		{"not JSON", func(tb testing.TB) { tb.Helper(); clitest.PolicyObject(tb, "{") }, "the policy fixture is not JSON: "},
		{"not an object", func(
			tb testing.TB,
		) {
			tb.Helper()
			clitest.PolicyObject(tb, "[]")
		}, "the policy fixture is not an object: []"},
		{
			"a section stated twice", func(tb testing.TB) { tb.Helper(); clitest.WithSections(tb, `{"a": 1}`, `"a": 2`) },
			"the base policy already declares a — a section is stated once",
		},
		{
			"a section not there to remove", func(tb testing.TB) { tb.Helper(); clitest.WithoutSection(tb, path, "b") },
			"the policy fixture declares no b to remove",
		},
		{"nowhere to write", func(
			tb testing.TB,
		) {
			tb.Helper()
			clitest.WritePolicy(tb, "{}")
		}, "open " + missing + "/policy.json: "},
		{"nothing to read", func(tb testing.TB) { tb.Helper(); clitest.MustRead(tb, missing) }, "reading gone: open"},
		{"nothing JSON can say", func(tb testing.TB) { tb.Helper(); clitest.MustMarshal(tb, func() {}) }, "jsonx: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tbtest.Refused(t, missing, tt.ask)
			if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], tt.want) || got.Blamed != "" {
				t.Errorf("refused %+v, want %q at the call", got, tt.want)
			}
		})
	}
}
