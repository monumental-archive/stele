package clitest

import (
	"regexp"
	"testing"
)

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
