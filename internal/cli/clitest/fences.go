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

// fence is one such line, read, the words of its info string one space
// apart. The zero value is a line that is none.
type fence struct{ held, marks, info string }

// readFence reads a line as a fence, found false when it is none.
func readFence(line string) (fence, bool) {
	found := fenceLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if found == nil {
		return fence{}, false
	}

	return fence{held: found[1], marks: found[2], info: strings.Join(strings.Fields(found[3]), " ")}, true
}

// Fence is the content of the one fenced block of the document at path
// whose info string is info. A document that holds two refuses as one
// that holds none does: which of them is meant is not the test's to say.
func Fence(tb testing.TB, path, info string) string {
	tb.Helper()

	fences := Fences(tb, path, info)
	//mutants:equivalent conditional_binary 5 > != Fences refuses a document with none
	if len(fences) > 1 {
		tb.Fatalf("%s holds %d ```%s fences, want one", path, len(fences), info)
	}

	return fences[0]
}

// Block is one fenced block: what its info string says after the tag it
// was asked for by, "" where that is all of it, and its content.
type Block struct{ Rest, Body string }

// Fences is the content of every fenced block of the Markdown document
// at path whose whole info string is info, as Tagged reads them.
func Fences(tb testing.TB, path, info string) []string {
	tb.Helper()

	var fences []string

	for _, block := range Tagged(tb, path, info) {
		if block.Rest == "" {
			fences = append(fences, block.Body)
		}
	}

	if fences == nil {
		tb.Fatalf("%s holds no ```%s fence", path, info)
	}

	return fences
}

// Tagged is every fenced block of the Markdown document at path whose
// info string is tag, alone or with more after it, whole, in the
// document's order. A block inside a list item or a quote is read as its
// reader sees it, without what holds it. A document that holds none
// refuses, so a test over them cannot pass by reading nothing, and so
// does one with a block that never ends, whose text would be read as
// nobody means it.
func Tagged(tb testing.TB, path, tag string) []Block {
	tb.Helper()

	var (
		blocks []Block
		open   fence
		text   strings.Builder
	)

	inside := false

	for line := range strings.Lines(MustRead(tb, path)) {
		at, found := readFence(line)

		switch {
		case !inside:
			open, inside = at, found
		case strings.HasPrefix(at.marks, open.marks) && at.info == "":
			if rest, tagged := strings.CutPrefix(open.info+" ", tag+" "); tagged {
				blocks = append(blocks, Block{Rest: strings.TrimSuffix(rest, " "), Body: text.String()})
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
	case blocks == nil:
		tb.Fatalf("%s holds no ```%s fence", path, tag)
	}

	return blocks
}

// within is a line of a block without what holds the block, which is
// width wide.
func within(line string, width int) string {
	held := len(line) - len(strings.TrimLeft(line, " \t>"))

	return line[min(width, held):]
}
