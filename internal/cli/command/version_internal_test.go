package command

import (
	"runtime/debug"
	"testing"
)

// The version a binary reports, for each thing the toolchain can have
// left in it.
func TestBuildVersion(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{name: "a build a tag names", info: &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, want: "v1.2.3"},
		{name: "a build with no stamp", info: &debug.BuildInfo{}, want: "(devel)"},
		{name: "a binary with no build information", want: "(devel)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := buildVersion(tt.info); got != tt.want {
				t.Errorf("buildVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestVersionIsThisBinarys: what Version reports is what the running
// binary's own build information states.
func TestVersionIsThisBinarys(t *testing.T) {
	t.Parallel()

	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("the test binary carries no build information")
	}

	if got, want := Version(), buildVersion(info); got != want {
		t.Errorf("Version() = %q, want %q", got, want)
	}
}
