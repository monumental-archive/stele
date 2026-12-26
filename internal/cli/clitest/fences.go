package clitest

import (
	"regexp"
	"strings"
	"testing"
)

// fenceLine is a line that opens or closes a fenced block: what holds
// the block (indentation, a quote, a list item's marker), the fence, and
// the info string.
var fenceLine = regexp.MustCompile("^((?:[ \t>]|(?:[-*+]|\\d+[.)])[ \t])*)(`{3,}|~{3,})(.*)$")

// fence is one such line, read.
type fence struct{ held, marks, info string }

// readFence reads a line as a fence, found false when it is none.
func readFence(line string) (fence, bool) {
	found := fenceLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if found == nil {
		return fence{}, false
	}

	return fence{held: found[1], marks: found[2], info: strings.TrimSpace(found[3])}, true
}

// Fence is the content of the one fenced block of the document at path
// whose info string is info. A document that holds two refuses as one
// that holds none does: which of them is meant is not the test's to say.
func Fence(tb testing.TB, path, info string) string {
	tb.Helper()

	fences := Fences(tb, path, info)
	if len(fences) > 1 {
		tb.Fatalf("%s holds %d ```%s fences, want one", path, len(fences), info)
	}

	return fences[0]
}

// Fences is the content of every fenced block of the Markdown document
// at path whose info string is info, whole, in the document's order. A
// block inside a list item or a quote is read as its reader sees it,
// without what holds it. A document that holds none refuses, so a test
// over them cannot pass by reading nothing, and so does one with a block
// that never ends, whose text would be read as nobody means it.
func Fences(tb testing.TB, path, info string) []string {
	tb.Helper()

	var (
		fences []string
		open   fence
		text   strings.Builder
	)

	inside := false

	for line := range strings.Lines(MustRead(tb, path)) {
		at, found := readFence(line)

		switch {
		case !inside:
			open, inside = at, found
		case found && strings.HasPrefix(at.marks, open.marks) && at.info == "":
			if open.info == info {
				fences = append(fences, text.String())
			}

			inside = false

			text.Reset()
		default:
			text.WriteString(within(line, len(open.held)))
		}
	}

	switch {
	case inside:
		tb.Fatalf("%s holds a %s%s block that never ends", path, open.marks, open.info)
	case fences == nil:
		tb.Fatalf("%s holds no ```%s fence", path, info)
	}

	return fences
}

// within is a line of a block without what holds the block, which is
// width wide.
func within(line string, width int) string {
	held := len(line) - len(strings.TrimLeft(line, " \t>"))

	return line[min(width, held):]
}
