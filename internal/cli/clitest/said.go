package clitest

import (
	"fmt"
	"strings"
	"testing"
)

// Said holds how a run ended to the golden at path, whole: its exit code
// and what it wrote to each stream. swaps are the pairs a
// strings.Replacer takes, for what differs between two runs of one
// command line, such as a temporary directory. A text changed on purpose
// is changed in its golden too.
func Said(tb testing.TB, got Ran, path string, swaps ...string) {
	tb.Helper()

	said := strings.NewReplacer(swaps...).Replace(
		fmt.Sprintf("exit %d\n--- stdout\n%s--- stderr\n%s", got.Code, got.Stdout, got.Stderr),
	)

	if want := MustRead(tb, path); said != want {
		tb.Errorf("the run said\n%s\nwant\n%s", said, want)
	}
}
