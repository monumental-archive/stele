package command

import (
	"cmp"
	"runtime/debug"
)

// Version is the module version the Go toolchain stamped into this
// binary — read from the shipped bytes, never from a constant that could
// drift from them.
func Version() string {
	info, _ := debug.ReadBuildInfo()

	return buildVersion(info)
}

// buildVersion is the version info states. A binary with no stamp, or
// with no build information at all (nil), is one no tag names.
func buildVersion(info *debug.BuildInfo) string {
	// The toolchain's own stamp for a build no tag names.
	const devel = "(devel)"

	if info == nil {
		return devel
	}

	return cmp.Or(info.Main.Version, devel)
}
