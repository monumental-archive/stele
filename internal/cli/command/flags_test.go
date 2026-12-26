package command_test

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/verify"
)

// place writes content in a fresh directory, under name.
func place(t *testing.T, name, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestSplitTypes(t *testing.T) {
	t.Parallel()

	for in, want := range map[string][]string{
		"": nil, "feat": {"feat"}, "feat,fix": {"feat", "fix"}, " feat , fix ": {"feat", "fix"},
		"feat,,fix,": {"feat", "fix"}, " , ": nil,
	} {
		if got := command.SplitTypes(in); !slices.Equal(got, want) {
			t.Errorf("SplitTypes(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestLineFlagKeepsEveryLineInOrder, one given twice included.
func TestLineFlagKeepsEveryLineInOrder(t *testing.T) {
	t.Parallel()

	var lines command.LineFlag

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Var(&lines, "also", "")

	if err := fs.Parse([]string{"--also", "b", "--also", "a", "--also", "b"}); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(lines, []string{"b", "a", "b"}) || lines.String() != "b\na\nb" {
		t.Errorf("lines = %q, printed %q", lines, lines.String())
	}
}

// TestNamedTellsEmptyFromAbsent: a flag given an empty value was given,
// and its neighbours were not.
func TestNamedTellsEmptyFromAbsent(t *testing.T) {
	t.Parallel()

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.String("given", "", "")
	fs.String("before", "", "")
	fs.String("other", "", "")

	if err := fs.Parse([]string{"--given", ""}); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]bool{"given": true, "before": false, "other": false} {
		if got := command.Named(fs, name); got != want {
			t.Errorf("Named(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestDigestManifest: the records of the file, or a refusal that says
// which manifest it was and which flag named it.
func TestDigestManifest(t *testing.T) {
	t.Parallel()

	const what = "the subject manifest (--subjects)"

	sha := strings.Repeat("a", 64)
	missing := filepath.Join(t.TempDir(), "gone")

	got, err := command.DigestManifest(what, place(t, "subjects", sha+"  app.tar.gz\n"))
	if want := []verify.Subject{{Name: "app.tar.gz", SHA256: sha}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("DigestManifest = %v, %v, want %v", got, err, want)
	}

	for name, tt := range map[string]struct{ path, want string }{
		"a file that is not there": {missing, "reading " + what + ": open " + missing + ": no such file or directory"},
		"a file of something else": {place(t, "subjects", "not a record\n"), "manifest: "},
	} {
		if _, err := command.DigestManifest(what, tt.path); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// TestSubjectShape: a class's declared shape, and each way a policy can
// fail to declare one, by name.
func TestSubjectShape(t *testing.T) {
	t.Parallel()

	shapes := filepath.Join("..", "..", "release", "testdata", "subjects", "policy.json")

	got, err := command.SubjectShape(&command.PolicyFlag{Path: shapes}, "go-binary")
	if err != nil || got.Files == nil || got.Registry != nil {
		t.Errorf("SubjectShape = %+v, %v, want a class of files", got, err)
	}

	bare := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")
	shapeless := clitest.WritePolicy(t, clitest.WithSections(t, "{"+clitest.MinimalMembers+"}",
		`"evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
		  "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
		  "classes": {"oci-image": {"bundles": ["b.jsonl"]}}}`))

	for _, tt := range []struct{ name, policy, class, want string }{
		{"no policy", "gone.json", "oci-image", "reading the policy (--policy): open gone.json: no such file or directory"},
		{"no evidence section", bare, "oci-image", "the policy declares no evidence section"},
		{"no such class", shapeless, "npm", `class "npm" is not declared in ` + shapeless + "'s evidence.classes"},
		{"no shape", shapeless, "oci-image", "evidence.classes.oci-image in " + shapeless + " declares no subjects"},
	} {
		if _, err := command.SubjectShape(&command.PolicyFlag{Path: tt.policy}, tt.class); err == nil ||
			!strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
	}
}

// TestDecisions: the directory's decisions, or a refusal under the flag
// that named it, whether the directory would not read or a document in
// it would not parse.
func TestDecisions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	none, err := command.Decisions(dir)
	if err != nil || none == nil || none.Len() != 0 {
		t.Errorf("Decisions = %v, %v, want none from a directory of none", none, err)
	}

	file := place(t, "not-a-directory", "")
	malformed := filepath.Dir(place(t, "acme.openvex.json", "{"))

	for name, tt := range map[string]struct{ dir, want string }{
		"a file in the directory's place":   {file, "vex decisions (--vex): open " + file + ": not a directory"},
		"a document that is not a decision": {malformed, "vex decisions (--vex): vexjoin: acme.openvex.json: "},
	} {
		if _, err := command.Decisions(tt.dir); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// TestPolicyFlagLoad: the one read. A file that will not read names the
// flag that named it, and one that will not load names the path beside
// the loader's own words.
func TestPolicyFlagLoad(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "policy.json")
	malformed := clitest.WritePolicy(t, `{"trust": null}`)
	smallest := "{" + clitest.MinimalMembers + "}"

	for _, tt := range []struct{ name, path, want string }{
		{"a missing file", missing, "reading the policy (--policy): open " + missing + ": no such file or directory"},
		{"a document that does not load", malformed, malformed + ": policy: issuer must be present and https"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d, err := (&command.PolicyFlag{Path: tt.path}).Load()
			if d != nil || err == nil || err.Error() != tt.want {
				t.Fatalf("Load = %v, %v; want %q", d, err, tt.want)
			}
		})
	}

	var good command.PolicyFlag

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	good.Register(fs, " (required)")

	if err := fs.Parse([]string{"--policy", clitest.WritePolicy(t, smallest)}); err != nil {
		t.Fatal(err)
	}

	d, err := good.Load()
	if err != nil {
		t.Fatalf("Load = %v", err)
	}

	if *d.Issuer != "https://token.example.com" {
		t.Errorf("issuer = %q", *d.Issuer)
	}

	raw, err := good.Read()
	if err != nil {
		t.Fatalf("Read = %v", err)
	}

	if string(raw) != smallest {
		t.Errorf("Read = %q, want the document as written: %q", raw, smallest)
	}
}

// TestSharedFlagsHelp holds what the flags several commands take say of
// themselves. A text changed on purpose is changed in its golden too.
func TestSharedFlagsHelp(t *testing.T) {
	t.Parallel()

	var (
		help   bytes.Buffer
		policy command.PolicyFlag
		root   command.RootFlags
	)

	fs := flag.NewFlagSet("stele", flag.ContinueOnError)
	fs.SetOutput(&help)
	policy.Register(fs, " (required)")
	root.Register(fs)
	fs.String("inventories", "", command.InventoriesUsage)
	fs.Usage()

	// The flag package indents with a tab, which no text file of this
	// tree holds.
	got := strings.ReplaceAll(help.String(), "\t", "    ")
	if want := clitest.MustRead(t, filepath.Join("testdata", "shared-flags.golden")); got != want {
		t.Errorf("help =\n%s\nwant\n%s", got, want)
	}
}

// parseRoot registers the shared flags on a throwaway set and parses
// one argument vector through them — the surface every verifying verb
// gets from Register.
func parseRoot(t *testing.T, args ...string) *command.RootFlags {
	t.Helper()

	rf := &command.RootFlags{}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rf.Register(fs)

	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse(%v) = %v", args, err)
	}

	return rf
}
