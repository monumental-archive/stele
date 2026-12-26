package clitest

import (
	"regexp"
	"testing"
)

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
// document that holds none refuses, so a test over them cannot pass by
// reading nothing.
func Fences(tb testing.TB, path, info string) []string {
	tb.Helper()

	block := regexp.MustCompile("(?ms)^```" + regexp.QuoteMeta(info) + "\n(.*?)^```$")

	var fences []string
	for _, found := range block.FindAllStringSubmatch(MustRead(tb, path), -1) {
		fences = append(fences, found[1])
	}

	if fences == nil {
		tb.Fatalf("%s holds no ```%s fence", path, info)
	}

	return fences
}
