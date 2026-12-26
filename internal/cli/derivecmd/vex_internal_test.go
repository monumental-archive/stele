// `derive vex` at the command surface.
//
// The row that carries the leg's design is the plural one: two
// subjects, each with its own inventory, each statement naming the
// artifact a consumer actually holds. It passes today with one pair
// and will pass unchanged with N, which is the whole reason the input
// is pairs rather than a glob.

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/osv"
)

// fakeScanner answers per inventory content, so one run can give two
// subjects different findings.
type fakeScanner struct {
	byInventory map[string]string
	err         error
}

func (f fakeScanner) Scan(_ context.Context, inventory []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}

	// The fixture inventories are admissible SPDX documents whose NAME
	// keys the scripted report.
	label := strings.TrimSpace(string(inventory))
	if doc, err := jsonx.DecodeForeign[struct {
		Name string `json:"name"`
	}](inventory); err == nil {
		label = doc.Name
	}

	if report, ok := f.byInventory[label]; ok {
		return []byte(report), nil
	}

	return []byte(`{"results": []}`), nil
}

// finding renders a scanner report naming one advisory.
func finding(advisory, pkg, version, ecosystem string) string {
	return `{"results": [{"packages": [{"package": {"name": "` + pkg +
		`", "version": "` + version + `", "ecosystem": "` + ecosystem +
		`"}, "vulnerabilities": [{"id": "` + advisory + `"}]}]}]}`
}

// vexFixture lays out inventories and a decision directory.
func vexFixture(t *testing.T, decisions string) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vex"), 0o750); err != nil {
		t.Fatal(err)
	}

	if decisions != "" {
		if err := os.WriteFile(filepath.Join(dir, "vex", "d.openvex.json"), []byte(decisions), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(vexPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// vexPolicy is the policy the derivation reads: the base-layer
// ecosystems and the author come from blastRadius, the inventory
// suffix from evidence.
var vexPolicy = `{` + clitest.MinimalMembers + `,
  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}},
  "blastRadius": {"osEcosystems": ["debian", "alpine"], "vexAuthor": "acme"}}`

// labelled is an admissible SPDX document named for the label the
// fake scanner keys on: every inventory derive vex reads is admitted
// first (stele#396), so a fixture carries one versioned PURL.
func labelled(label string) string { return spdx(label) }

func inventory(t *testing.T, dir, name, body string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

const decidedLeftPad = `{"timestamp": "2026-01-02T03:04:05Z",
  "statements": [{"vulnerability": {"name": "CVE-1"},
   "status": "not_affected", "justification": "vulnerable_code_not_present",
   "products": [{"@id": "pkg:npm/left-pad@1.0.0"}]}]}`

func vexArgsFor(dir string, subjects ...string) []string {
	return []string{
		"vex",
		"--subjects", strings.Join(subjects, ","),
		"--vex", filepath.Join(dir, "vex"),
		"--policy", filepath.Join(dir, "policy.json"),
		"--id", "https://example.test/vex/1",
		"--released", "2026-08-18T12:00:00Z",
	}
}

// The design row: two artifacts, two inventories, statements naming
// the artifact each finding actually belongs to.
func TestDeriveVEXIsPerArtifact(t *testing.T) {
	dir := vexFixture(t, decidedLeftPad+"\n")

	binary := inventory(t, dir, "binary.spdx.json", labelled("BINARY"))
	pkgInv := inventory(t, dir, "npm.spdx.json", labelled("NPM"))

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{byInventory: map[string]string{
		"BINARY": `{"results": []}`,
		"NPM":    finding("CVE-1", "left-pad", "1.0.0", "npm"),
	}})

	var stdout, stderr bytes.Buffer

	args := vexArgsFor(dir, "pkg:github/acme/widget@v1#bin="+binary, "pkg:npm/widget@1.0.0="+pkgInv)
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	out := stdout.String()

	// The statement names the npm package, not the release: the
	// binary's inventory carries no such finding.
	if !strings.Contains(out, `"@id":"pkg:npm/widget@1.0.0"`) {
		t.Errorf("the statement does not name the artifact that ships it:\n%s", out)
	}

	if strings.Contains(out, `"@id":"pkg:github/acme/widget@v1#bin"`) {
		t.Errorf("a statement was attributed to an artifact with no such finding:\n%s", out)
	}

	// The subcomponent is the purl the human recorded, verbatim.
	if !strings.Contains(out, `"subcomponents":[{"@id":"pkg:npm/left-pad@1.0.0"}]`) {
		t.Errorf("the subcomponent is not the recorded purl:\n%s", out)
	}

	// The statement is dated by the JUDGMENT, the document by the
	// RELEASE — so the same inputs render the same bytes.
	if !strings.Contains(out, `"timestamp":"2026-01-02T03:04:05Z"`) {
		t.Errorf("the statement is not dated by the decision:\n%s", out)
	}

	if !strings.Contains(out, `"timestamp":"2026-08-18T12:00:00Z"`) {
		t.Errorf("the document is not dated by the release:\n%s", out)
	}
}

// covered is the fixture the rows below break one fact of: one
// artifact, one finding, and a recorded decision that covers it — so
// the derivation reaches the renderer with something to say.
type covered struct {
	e *deriveEnv
	// dir is the fixture's directory; subject is its one subject spec.
	dir, subject string
}

func coveredRelease(t *testing.T) covered {
	t.Helper()

	dir := vexFixture(t, decidedLeftPad+"\n")
	inv := inventory(t, dir, "npm.spdx.json", labelled("NPM"))

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{byInventory: map[string]string{
		"NPM": finding("CVE-1", "left-pad", "1.0.0", "npm"),
	}})

	return covered{e: e, dir: dir, subject: "pkg:npm/widget@1.0.0=" + inv}
}

// TestDeriveVEXRefusesAnUnreadableDecisionSet: the decisions are the
// human judgments this document exists to publish. A directory holding
// one that will not parse must stop the run — deriving from the rest
// would publish a coverage document that silently omits a decision
// somebody made, and the finding it covered would resurface as
// untriaged on the next release.
func TestDeriveVEXRefusesAnUnreadableDecisionSet(t *testing.T) {
	c := coveredRelease(t)

	broken := filepath.Join(c.dir, "vex", "broken.openvex.json")
	if err := os.WriteFile(broken, []byte("{not openvex"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, c.e, vexArgsFor(c.dir, c.subject), &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitRefused, stderr.String())
	}

	if !strings.Contains(stderr.String(), "reading decisions from") {
		t.Errorf("stderr = %q, want the decision set named", stderr.String())
	}
}

// TestDeriveVEXRefusesTheZeroInstant: the zero time parses as RFC 3339
// but is not a release instant. The document is dated by the release
// it describes precisely so two renders agree; a document stamped with
// the epoch is one whose date means nothing, and the renderer refuses
// it rather than publishing a reproducible lie.
func TestDeriveVEXRefusesTheZeroInstant(t *testing.T) {
	c := coveredRelease(t)

	args := vexArgsFor(c.dir, c.subject)
	for i, a := range args {
		if a == "2026-08-18T12:00:00Z" {
			args[i] = "0001-01-01T00:00:00Z"
		}
	}

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, c.e, args, &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitRefused, stderr.String())
	}

	if !strings.Contains(stderr.String(), "release instant is required") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

// TestDeriveVEXWriteFailure: a coverage document that could not be
// written must fail the run. Reporting success would leave the
// previous release's decisions in place while telling the release its
// VEX had been refreshed.
func TestDeriveVEXWriteFailure(t *testing.T) {
	c := coveredRelease(t)

	args := append(vexArgsFor(c.dir, c.subject),
		"--out", filepath.Join(c.dir, "absent-dir", "v.openvex.json"))

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, c.e, args, &stdout, &stderr); got == command.ExitOK {
		t.Fatalf("deriveCmd reported success writing into a directory that is not there (stderr: %s)",
			stderr.String())
	}
}

// A gate-class finding with no decision refuses the derivation: a
// coverage document for an untriaged release would be a false claim.
func TestDeriveVEXRefusesUndecided(t *testing.T) {
	dir := vexFixture(t, "")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{byInventory: map[string]string{"A": finding("CVE-9", "x", "1", "npm")}})

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, vexArgsFor(dir, "p="+inv), &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d", got, command.ExitRefused)
	}

	if !strings.Contains(stderr.String(), "CVE-9:x@1") || !strings.Contains(stderr.String(), "triage before releasing") {
		t.Fatalf("stderr = %q", stderr.String())
	}

	if stdout.Len() != 0 {
		t.Fatalf("a refused derivation still wrote a document: %q", stdout.String())
	}
}

// A base-layer finding with no published fix is reported, never
// gated: there is nothing to upgrade to, so a decision would decide
// nothing.
func TestDeriveVEXReportsTheRebuildCadence(t *testing.T) {
	dir := vexFixture(t, "")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))

	e := newDeriveTestEnv(t)
	scan := fakeScanner{byInventory: map[string]string{"A": finding("CVE-9", "libc", "1", "Debian:12")}}
	clitest.WithScanner(e.Env, scan)

	var stdout, stderr bytes.Buffer

	args := vexArgsFor(dir, "p="+inv)
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	// Nothing decided, so nothing to render — reported in
	// machine-readable form so the caller need not glob for a file.
	if !strings.Contains(stderr.String(), "derived=false") {
		t.Fatalf("stderr = %q, want the no-coverage report", stderr.String())
	}
}

func TestDeriveVEXRefusals(t *testing.T) {
	tests := []struct {
		name    string
		subject string
		scanner osv.Scanner
		want    string
	}{
		{
			name:    "a subject that is not product=path",
			subject: "justapath",
			scanner: fakeScanner{},
			want:    "is not <product-id>=<inventory-path>",
		},
		{
			name:    "an inventory that does not exist",
			subject: "p=/nonexistent/a.spdx.json",
			scanner: fakeScanner{},
			want:    "no such file",
		},
		{
			name:    "an inventory that parses to zero packages",
			scanner: fakeScanner{err: osv.ErrZeroPackages},
			want:    "parsed to zero packages",
		},
		{
			name:    "an inventory carrying a versionless PURL",
			subject: "versionless",
			scanner: fakeScanner{},
			want: "derive vex: p: sbom: img has 1 PURLs, 1 versionless (pkg:deb/debian/libc6) — a versionless PURL" +
				" is invisible to every scanner",
		},
		{
			name:    "an inventory that is not SPDX",
			subject: "notspdx",
			scanner: fakeScanner{},
			want:    "derive vex: p: sbom: not an SPDX JSON document",
		},
		{
			name:    "a scanner that died",
			scanner: fakeScanner{err: errors.New("scanner exploded")},
			want:    "scanner exploded",
		},
		{
			// The list is assembled by a shell, so a bare comma is an
			// empty entry rather than a subject at the empty path — but
			// a list of NOTHING but empties names no subject, and a
			// document describing nothing covers nothing.
			name:    "a subject list that is all separators",
			subject: " , ,",
			scanner: fakeScanner{},
			want:    "no subjects",
		},
		{
			name:    "a subject with no product",
			subject: "=/tmp/a.spdx.json",
			scanner: fakeScanner{},
			want:    "is not <product-id>=<inventory-path>",
		},
		{
			name:    "a subject with neither",
			subject: "=",
			scanner: fakeScanner{},
			want:    "is not <product-id>=<inventory-path>",
		},
		{
			name:    "a subject with no inventory",
			subject: "p=",
			scanner: fakeScanner{},
			want:    "is not <product-id>=<inventory-path>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := vexFixture(t, "")
			inv := inventory(t, dir, "a.spdx.json", labelled("A"))
			e := newDeriveTestEnv(t)
			clitest.WithScanner(e.Env, tt.scanner)

			subject := tt.subject
			switch subject {
			case "":
				subject = "p=" + inv
			case "versionless", "notspdx":
				body := `{"name": "img", "packages": [{"name": "libc6", "externalRefs": [` +
					`{"referenceType": "purl", "referenceLocator": "pkg:deb/debian/libc6"}]}]}`
				if subject == "notspdx" {
					body = "A"
				}

				path := filepath.Join(dir, subject+".spdx.json")
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}

				subject = "p=" + path
			}

			var stdout, stderr bytes.Buffer

			if got := runDeriveIn(t, e, vexArgsFor(dir, subject), &stdout, &stderr); got != command.ExitRefused {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to mention %q", stderr.String(), tt.want)
			}
		})
	}
}

// A release instant that is not RFC 3339 is refused: the document's
// date is a fact, and a renderer that shrugged would substitute a
// clock.
func TestDeriveVEXRefusesABadInstant(t *testing.T) {
	dir := vexFixture(t, "")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{})

	args := vexArgsFor(dir, "p="+inv)
	for i, a := range args {
		if a == "2026-08-18T12:00:00Z" {
			args[i] = "last tuesday"
		}
	}

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d", got, command.ExitRefused)
	}

	if !strings.Contains(stderr.String(), "not RFC 3339") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// vexPolicyWith writes a policy beside the fixture, replacing
// the blastRadius section.
func vexPolicyWith(t *testing.T, dir, blastRadius string) string {
	t.Helper()

	doc := vexPolicy
	if i := strings.Index(doc, `,
  "blastRadius"`); i >= 0 {
		doc = doc[:i] + blastRadius + "}"
	}

	path := filepath.Join(dir, "custom-policy.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func withPolicy(args []string, path string) []string {
	out := append([]string{}, args...)
	for i := range out {
		if out[i] == "--policy" {
			out[i+1] = path
		}
	}

	return out
}

// TestDeriveVEXReadsThePolicy (stele#397): the ecosystems and the
// author are the policy's, and a policy that does not carry
// them is refused by name rather than read as an empty answer.
func TestDeriveVEXReadsThePolicy(t *testing.T) {
	base := finding("CVE-9", "libc", "1", "Debian:12")

	tests := []struct {
		name        string
		blastRadius string
		code        int
		want        string
	}{
		{
			"debian declared a base layer: reported, never gated",
			`, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "acme"}`, command.ExitOK, "derived=false",
		},
		{
			"debian not declared: the same finding gates",
			`, "blastRadius": {"osEcosystems": ["alpine"], "vexAuthor": "acme"}`, command.ExitRefused, "CVE-9",
		},
		{
			"no blastRadius section", "", command.ExitRefused,
			"declares no blastRadius section — the base-layer classification this derivation reads has no source",
		},
		{
			"no author", `, "blastRadius": {"osEcosystems": ["debian"]}`, command.ExitRefused,
			"declares no blastRadius.vexAuthor",
		},
		{
			"an empty author", `, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": ""}`, command.ExitRefused,
			"blastRadius.vexAuthor is empty",
		},
		{
			"no ecosystems", `, "blastRadius": {"osEcosystems": [], "vexAuthor": "acme"}`, command.ExitRefused,
			"blastRadius.osEcosystems is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := vexFixture(t, "")
			inv := inventory(t, dir, "a.spdx.json", labelled("A"))
			e := newDeriveTestEnv(t)
			clitest.WithScanner(e.Env, fakeScanner{byInventory: map[string]string{"A": base}})

			args := withPolicy(vexArgsFor(dir, "p="+inv), vexPolicyWith(t, dir, tt.blastRadius))

			var stdout, stderr bytes.Buffer

			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != tt.code ||
				!strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("derive = %d, stderr %q — want %d and %q", got, stderr.String(), tt.code, tt.want)
			}
		})
	}
}

// TestDeriveVEXNamesThePolicyAuthor: the rendered document names the
// policy's author.
func TestDeriveVEXNamesThePolicyAuthor(t *testing.T) {
	dir := vexFixture(t, decidedLeftPad+"\n")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))
	e := newDeriveTestEnv(t)
	scan := fakeScanner{byInventory: map[string]string{"A": finding("CVE-1", "left-pad", "1.0.0", "npm")}}
	clitest.WithScanner(e.Env, scan)

	args := withPolicy(vexArgsFor(dir, "p="+inv), vexPolicyWith(t, dir,
		`, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "Example Org"}`))

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	if !strings.Contains(stdout.String(), `"author":"Example Org"`) {
		t.Fatalf("document = %s, want the policy's author", stdout.String())
	}
}

// TestDeriveVEXRemovedFlags: the two values the policy now carries are
// no longer flags — a caller still passing one is refused as unknown,
// never silently ignored beside the policy's answer.
func TestDeriveVEXRemovedFlags(t *testing.T) {
	for _, flag := range []string{"--base-ecosystems", "--author"} {
		t.Run(flag, func(t *testing.T) {
			dir := vexFixture(t, "")
			inv := inventory(t, dir, "a.spdx.json", labelled("A"))

			var stdout, stderr bytes.Buffer

			args := append(vexArgsFor(dir, "p="+inv), flag, "x")
			if got := runDeriveIn(t, newDeriveTestEnv(t), args, &stdout, &stderr); got != command.ExitUsage ||
				!strings.Contains(stderr.String(), "flag provided but not defined: "+strings.TrimPrefix(flag, "-")) {
				t.Fatalf("derive = %d, stderr %q — want the unknown flag refused", got, stderr.String())
			}
		})
	}
}

// inventoriesArgs is vexArgsFor with the subject list discovered from
// a directory instead.
func inventoriesArgs(dir, inventories string) []string {
	args := vexArgsFor(dir)

	for i := range args {
		if args[i] == "--subjects" {
			args[i], args[i+1] = "--inventories", inventories
		}
	}

	return args
}

// spdx renders a minimal inventory document carrying a name.
// spdx is an inventory document named name, carrying one versioned
// PURL so it passes the admissibility rule (stele#396).
func spdx(name string) string {
	return `{"spdxVersion": "SPDX-2.3", "name": "` + name + `", "packages": [{"name": "x", "externalRefs": [` +
		`{"referenceType": "purl", "referenceLocator": "pkg:generic/x@1.0.0"}]}]}`
}

// TestDeriveVEXDiscoversInventories (stele#397): every file carrying
// the policy's SBOM suffix is a subject, in name order, under its own
// document name — the product a consumer holds, never a name composed
// beside it. Other files and directories are not inventories.
func TestDeriveVEXDiscoversInventories(t *testing.T) {
	dir := vexFixture(t, "")
	invs := filepath.Join(dir, "dist")

	if err := os.MkdirAll(filepath.Join(invs, "nested.spdx.json"), 0o750); err != nil {
		t.Fatal(err)
	}

	inventory(t, invs, "zeta.spdx.json", spdx("ghcr.io/acme/widget@sha256:"+strings.Repeat("b", 64)))
	inventory(t, invs, "alpha.spdx.json", spdx("widget-alpha"))
	inventory(t, invs, "notes.txt", "not an inventory")
	inventory(t, invs, "release.vex.openvex.json", `{"statements": []}`)

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{})

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, inventoriesArgs(dir, invs), &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	log := stderr.String()

	alpha := strings.Index(log, "widget-alpha: ")
	zeta := strings.Index(log, "ghcr.io/acme/widget@sha256:"+strings.Repeat("b", 64)+": ")

	if alpha < 0 || zeta < 0 || alpha > zeta {
		t.Fatalf("log = %q — want both inventories under their own names, in name order", log)
	}

	if strings.Count(log, " decided, ") != 2 {
		t.Fatalf("log = %q — want exactly the two inventories, nothing else in the directory", log)
	}
}

// TestDeriveVEXDiscoveryRefusals: each discovery guard refuses by name.
func TestDeriveVEXDiscoveryRefusals(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		dir   string
		want  string
	}{
		{
			"a nameless inventory",
			map[string]string{"a.spdx.json": `{"spdxVersion": "SPDX-2.3"}`},
			"",
			"a.spdx.json carries no name — its statements would name no product",
		},
		{
			"a blank name",
			map[string]string{"a.spdx.json": spdx("  ")},
			"",
			"a.spdx.json carries no name",
		},
		{
			"an inventory that is not JSON",
			map[string]string{"a.spdx.json": "<xml/>"},
			"",
			"a.spdx.json is not an inventory document",
		},
		{
			"a directory holding no inventory",
			map[string]string{"notes.txt": "x"},
			"",
			"holds no *.spdx.json inventory — a document describing nothing covers nothing",
		},
		{"a directory that does not exist", nil, "/nonexistent/dist", "--inventories:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := vexFixture(t, "")
			invs := filepath.Join(dir, "dist")

			if err := os.MkdirAll(invs, 0o750); err != nil {
				t.Fatal(err)
			}

			for name, body := range tt.files {
				inventory(t, invs, name, body)
			}

			if tt.dir != "" {
				invs = tt.dir
			}

			e := newDeriveTestEnv(t)
			clitest.WithScanner(e.Env, fakeScanner{})

			var stdout, stderr bytes.Buffer

			if got := runDeriveIn(t, e, inventoriesArgs(dir, invs), &stdout, &stderr); got != command.ExitRefused ||
				!strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("derive = %d, stderr %q — want %q", got, stderr.String(), tt.want)
			}
		})
	}
}

// TestDeriveVEXRefusesAnUnreadablePolicy: the policy is loaded through
// the one loader, whose refusal is the run's.
func TestDeriveVEXRefusesAnUnreadablePolicy(t *testing.T) {
	dir := vexFixture(t, "")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))

	var stdout, stderr bytes.Buffer

	args := withPolicy(vexArgsFor(dir, "p="+inv), "/nonexistent/policy.json")
	if got := runDeriveIn(t, newDeriveTestEnv(t), args, &stdout, &stderr); got != command.ExitRefused ||
		!strings.Contains(stderr.String(), "derive vex:") {
		t.Fatalf("derive = %d, stderr %q", got, stderr.String())
	}
}

// The id templates as the canon would declare them, and the ids the
// canon's shell composes today for the same release and stream —
// written here the way the shell writes them, so the comparison is
// with today's bytes, not with a second reading of the template.
const (
	canonReleaseIDTemplate = "https://openvex.dev/docs/public/vex-{owner}-{repo}-v{version}-derived"
	canonStreamIDTemplate  = "https://openvex.dev/docs/public/vex-{owner}-{repo}-continuous-{run}-derived"
	vexIDBlastRadius       = `, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "acme", "vexId": {` +
		`"release": "` + canonReleaseIDTemplate + `", "stream": "` + canonStreamIDTemplate + `"}}`
)

// canonID renders what publish.yml / continuous.yml compose:
// vex-${GITHUB_REPOSITORY//\//-}-v${VERSION}-derived and
// vex-${GITHUB_REPOSITORY//\//-}-continuous-${GITHUB_RUN_ID}-derived.
func canonID(repository, middle string) string {
	return "https://openvex.dev/docs/public/vex-" + strings.ReplaceAll(repository, "/", "-") + middle + "-derived"
}

// derivedDocument runs a decided derivation with the given extra flags
// and no --id, returning the document.
// derivation is one run's outputs.
type derivation struct {
	doc, stderr string
	code        int
}

func derivedDocument(t *testing.T, blastRadius string, extra ...string) derivation {
	t.Helper()

	dir := vexFixture(t, decidedLeftPad+"\n")
	inv := inventory(t, dir, "a.spdx.json", labelled("A"))
	e := newDeriveTestEnv(t)
	scan := fakeScanner{byInventory: map[string]string{"A": finding("CVE-1", "left-pad", "1.0.0", "npm")}}
	clitest.WithScanner(e.Env, scan)

	args := withPolicy(vexArgsFor(dir, "p="+inv), vexPolicyWith(t, dir, blastRadius))
	for i := range args {
		if args[i] == "--id" {
			args = append(args[:i], args[i+2:]...)

			break
		}
	}

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, e, append(args, extra...), &stdout, &stderr)

	return derivation{doc: stdout.String(), stderr: stderr.String(), code: code}
}

// TestDeriveVEXDerivesTheID (stele#397): the id is the policy's
// template for the release or the stream, and equals what the canon
// writes today character for character.
func TestDeriveVEXDerivesTheID(t *testing.T) {
	tests := []struct {
		name  string
		extra []string
		want  string
	}{
		{"a release", []string{"--repo", "acme/widget", "--version", "1.2.3"}, canonID("acme/widget", "-v1.2.3")},
		{
			"a stream",
			[]string{"--repo", "acme/widget", "--run", "16123456789"},
			canonID("acme/widget", "-continuous-16123456789"),
		},
		{
			"--id overrides the template",
			[]string{"--repo", "acme/widget", "--version", "1.2.3", "--id", "urn:x"},
			"urn:x",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := derivedDocument(t, vexIDBlastRadius, tt.extra...)
			if d.code != command.ExitOK {
				t.Fatalf("derive = %d (stderr: %s)", d.code, d.stderr)
			}

			if !strings.Contains(d.doc, `"@id":"`+tt.want+`"`) {
				t.Fatalf("document = %s, want @id %q", d.doc, tt.want)
			}
		})
	}
}

// TestDeriveVEXIDRefusals: an id nobody can derive is refused by name.
func TestDeriveVEXIDRefusals(t *testing.T) {
	releaseOnly := `, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "acme", "vexId": {` +
		`"release": "` + canonReleaseIDTemplate + `"}}`
	streamOnly := `, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "acme", "vexId": {` +
		`"stream": "` + canonStreamIDTemplate + `"}}`
	none := `, "blastRadius": {"osEcosystems": ["debian"], "vexAuthor": "acme"}`

	tests := []struct {
		name        string
		blastRadius string
		extra       []string
		code        int
		want        string
	}{
		{
			"a release with no release template", streamOnly,
			[]string{"--repo", "acme/widget", "--version", "1"},
			command.ExitRefused, "blastRadius.vexId.release is not declared — pass --id or declare the template",
		},
		{
			"a stream with no stream template", releaseOnly,
			[]string{"--repo", "acme/widget", "--run", "1"},
			command.ExitRefused, "blastRadius.vexId.stream is not declared",
		},
		{
			"no vexId at all", none,
			[]string{"--repo", "acme/widget", "--version", "1"},
			command.ExitRefused, "blastRadius.vexId.release is not declared",
		},
		{
			"no --repo", vexIDBlastRadius,
			[]string{"--version", "1"},
			command.ExitUsage,
			"--id is required unless --repo with --version or --run derives it",
		},
		{
			"neither version nor run", vexIDBlastRadius,
			[]string{"--repo", "acme/widget"},
			command.ExitUsage,
			"--id is required unless --repo with --version or --run derives it",
		},
		{
			"both version and run", vexIDBlastRadius,
			[]string{"--repo", "acme/widget", "--version", "1", "--run", "2"},
			command.ExitUsage, "--version and --run are exclusive",
		},
		{
			"a repo that is not owner/name", vexIDBlastRadius,
			[]string{"--repo", "widget", "--version", "1"},
			command.ExitUsage, "--repo must be owner/name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := derivedDocument(t, tt.blastRadius, tt.extra...)
			if d.code != tt.code || !strings.Contains(d.stderr, tt.want) {
				t.Fatalf("derive = %d, stderr %q — want %d and %q", d.code, d.stderr, tt.code, tt.want)
			}
		})
	}
}

// releaseViewPolicy is vexPolicy with the build section that names the
// release's resource.
func releaseViewPolicy(t *testing.T) string {
	t.Helper()

	build := clitest.MustMarshal(t, clitest.PolicyObject(t, clitest.Policy)["build"])

	return clitest.WritePolicy(t, clitest.WithSections(t, vexPolicy, `"build": `+string(build)))
}

// TestDeriveVEXReleaseView (stele#397): the view leads under the
// release's resource — the policy's build.resourceUri, equal to
// the purl the canon composes today — and discovery never lists it a
// second time under its own name.
func TestDeriveVEXReleaseView(t *testing.T) {
	dir := vexFixture(t, "")
	invs := filepath.Join(dir, "dist")

	if err := os.MkdirAll(invs, 0o750); err != nil {
		t.Fatal(err)
	}

	view := inventory(t, invs, "widget-1.2.3.spdx.json", spdx("widget@v1.2.3"))
	inventory(t, invs, "sbom-cli-1.2.3.spdx.json", spdx("widget-cli"))

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{})

	args := append(withPolicy(inventoriesArgs(dir, invs), releaseViewPolicy(t)),
		"--repo", "acme/widget", "--version", "1.2.3", "--release-view", view)

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	log := stderr.String()

	// pkg:github/${GITHUB_REPOSITORY}@v${VERSION}, as publish.yml writes it.
	release := strings.Index(log, "pkg:github/acme/widget@v1.2.3: ")
	artifact := strings.Index(log, "widget-cli: ")

	switch {
	case release < 0 || artifact < 0 || release > artifact:
		t.Fatalf("log = %q — want the release view under the release purl, first", log)
	case strings.HasPrefix(log, "widget@v1.2.3: ") || strings.Contains(log, "\nwidget@v1.2.3: "):
		t.Fatalf("log = %q — the view was also discovered under its own name", log)
	case strings.Count(log, " decided, ") != 2:
		t.Fatalf("log = %q — want the view and the one artifact, nothing twice", log)
	}
}

// TestDeriveVEXAReleaseDescribedWhole: a release whose only inventory
// is its view (no per-artifact documents) is described whole, not
// refused as an empty directory.
func TestDeriveVEXAReleaseDescribedWhole(t *testing.T) {
	dir := vexFixture(t, "")
	invs := filepath.Join(dir, "dist")

	if err := os.MkdirAll(invs, 0o750); err != nil {
		t.Fatal(err)
	}

	view := inventory(t, invs, "widget-1.2.3.spdx.json", spdx("widget@v1.2.3"))

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{})

	args := append(withPolicy(inventoriesArgs(dir, invs), releaseViewPolicy(t)),
		"--repo", "acme/widget", "--version", "1.2.3", "--release-view", view)

	var stdout, stderr bytes.Buffer

	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK ||
		!strings.Contains(stderr.String(), "pkg:github/acme/widget@v1.2.3: ") {
		t.Fatalf("derive = %d, stderr %q", got, stderr.String())
	}
}

// TestDeriveVEXReleaseViewRefusals: each guard of the view refuses by
// name.
func TestDeriveVEXReleaseViewRefusals(t *testing.T) {
	dir := vexFixture(t, "")
	invs := filepath.Join(dir, "dist")

	if err := os.MkdirAll(invs, 0o750); err != nil {
		t.Fatal(err)
	}

	view := inventory(t, invs, "widget-1.2.3.spdx.json", spdx("widget@v1.2.3"))
	declared := releaseViewPolicy(t)

	coords := []string{"--repo", "acme/widget", "--version", "1.2.3"}

	tests := []struct {
		name  string
		extra []string
		code  int
		want  string
	}{
		{
			"a view with no version",
			[]string{"--release-view", view, "--repo", "acme/widget", "--run", "1"},
			command.ExitUsage, "--release-view needs --repo and --version",
		},
		{
			"a policy naming no release resource",
			append([]string{"--release-view", view, "--policy", clitest.WithoutSection(t, declared, "build")}, coords...),
			command.ExitRefused, "declares no build.resourceUri",
		},
		{
			"a policy with no evidence section to discover the inventories by",
			append([]string{"--release-view", view, "--policy", clitest.WithoutSection(t, declared, "evidence")}, coords...),
			command.ExitRefused, "derive vex: --inventories: the policy declares no evidence section",
		},
		{
			"a view that does not exist",
			append([]string{"--release-view", filepath.Join(invs, "gone.spdx.json")}, coords...),
			command.ExitRefused, "reading its inventory (--release-view): open ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			clitest.WithScanner(e.Env, fakeScanner{})

			var stdout, stderr bytes.Buffer

			args := append(withPolicy(inventoriesArgs(dir, invs), declared), tt.extra...)
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != tt.code ||
				!strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("derive = %d, stderr %q — want %d and %q", got, stderr.String(), tt.code, tt.want)
			}
		})
	}
}

// TestDeriveVEXSaysWhyItRefuses: each way a subject or a finding stops the
// document, held whole.
func TestDeriveVEXSaysWhyItRefuses(t *testing.T) {
	t.Parallel()

	const undecided = ": 0 decided, 1 undecided, 0 on the rebuild cadence\n"

	view := []string{"--repo", "acme/widget", "--version", "1.2.3", "--release-view", "DIR/a.spdx.json"}
	noID := []string{"--id", "", "--repo", "acme/widget", "--version", "1.2.3"}

	for _, tt := range []struct {
		name    string
		scanner osv.Scanner
		extra   []string
		want    string
	}{
		{
			name: "two findings nobody decided", scanner: fakeScanner{byInventory: map[string]string{
				"A": finding("CVE-9", "x", "1", "npm"), "B": finding("CVE-8", "y", "2", "npm"),
			}},
			want: "a" + undecided + "b" + undecided + "derive vex: triage before releasing: vex: 2 finding(s) have no" +
				" recorded decision, so this inventory is not covered: a: CVE-9:x@1, b: CVE-8:y@2",
		},
		{
			name: "a scan of no packages", scanner: fakeScanner{err: osv.ErrZeroPackages},
			want: "derive vex: a: a.spdx.json parsed to zero packages",
		},
		{
			name: "a scan that died", scanner: fakeScanner{err: errors.New("scanner exploded")},
			want: "derive vex: scanning a: scanner exploded",
		},
		{
			name: "no template for the id", extra: noID,
			want: "derive vex: blastRadius.vexId.release is not declared — pass --id or declare the template",
		},
		{name: "a policy naming no release resource", extra: view, want: "derive vex: verify: the policy declares no" +
			" build.resourceUri — the release names no resource"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := vexFixture(t, "")
			subjects := []string{
				"a=" + inventory(t, dir, "a.spdx.json", labelled("A")), "b=" + inventory(t, dir, "b.spdx.json", labelled("B")),
			}

			e := newDeriveTestEnv(t)
			if tt.scanner != nil {
				clitest.WithScanner(e.Env, tt.scanner)
			}

			args := append(append([]string{"derive"}, vexArgsFor(dir, subjects...)...), tt.extra...)
			for i := range args {
				args[i] = strings.Replace(args[i], "DIR", dir, 1)
			}

			want := clitest.Ran{Code: command.ExitRefused, Stderr: tt.want + "\n"}
			if got := e.ran(t, args); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}

// TestDeriveVEXDiscoveryReadsEveryInventory: a directory that cannot be
// entered and an inventory that cannot be read are refused, never
// skipped.
func TestDeriveVEXDiscoveryReadsEveryInventory(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, locked string
		mode         os.FileMode
		want         string
	}{
		{"a directory that cannot be entered", ".", 0o400, "listing them: openat .: permission denied"},
		{"an inventory that cannot be read", "b.spdx.json", 0, "reading b.spdx.json: openat b.spdx.json: permission denied"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := vexFixture(t, "")
			clitest.WriteTree(t, dir, map[string]string{"dist/a.spdx.json": spdx("a"), "dist/b.spdx.json": spdx("b")})

			locked := filepath.Join(dir, "dist", tt.locked)
			if err := os.Chmod(locked, tt.mode); err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() {
				if err := os.Chmod(locked, 0o700); err != nil {
					t.Error(err)
				}
			})

			args := append([]string{"derive"}, inventoriesArgs(dir, filepath.Join(dir, "dist"))...)
			want := clitest.Ran{Code: command.ExitRefused, Stderr: "derive vex: --inventories: " + tt.want + "\n"}

			if got := newDeriveTestEnv(t).ran(t, args); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}

// TestDeriveVEXCountsEachSubjectOnce: an empty entry is passed over and
// not the list's end, the view is passed over and not the directory's,
// and every subject's rebuilds are counted.
func TestDeriveVEXCountsEachSubjectOnce(t *testing.T) {
	t.Parallel()

	dir := vexFixture(t, "")
	clitest.WriteTree(t, dir, map[string]string{
		"dist/a.spdx.json": spdx("A"), "dist/m.spdx.json": spdx("M"), "dist/z.spdx.json": spdx("Z"), "dist/sub/x": "",
	})

	tagged := strings.Replace(clitest.MustRead(t, releaseViewPolicy(t)), "@v{version}", "@{tag}", 1)
	policy := clitest.WritePolicy(t, tagged)
	dist := filepath.Join(dir, "dist")
	base := finding("CVE-9", "libc", "1", "Debian:12")

	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, fakeScanner{byInventory: map[string]string{"A": base, "M": base, "Z": base}})

	const line = ": 0 decided, 0 undecided, 1 on the rebuild cadence\n"

	for _, tt := range []struct {
		name  string
		args  []string
		first string
	}{
		{
			"listed", vexArgsFor(dir, "A="+filepath.Join(dist, "a.spdx.json"), "", " ", "M="+filepath.Join(dist, "m.spdx.json"),
				"Z="+filepath.Join(dist, "z.spdx.json")),
			"A" + line + "M" + line + "Z" + line,
		},
		{
			"discovered", append(withPolicy(inventoriesArgs(dir, dist), policy),
				"--repo", "acme/widget", "--version", "1.2.3", "--release-view", filepath.Join(dist, "m.spdx.json")),
			"pkg:github/acme/widget@v1.2.3" + line + "A" + line + "Z" + line,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			want := clitest.Ran{Stderr: tt.first + "derived=false\n" +
				"no recorded decision applies to this release; 3 finding(s) on the rebuild cadence\n"}
			if got := e.ran(t, append([]string{"derive"}, tt.args...)); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}

// TestDeriveVEXRefusesAReportThatDoesNotRead: what the scanner answered is
// no finding and no clean scan, so no document is written over it.
func TestDeriveVEXRefusesAReportThatDoesNotRead(t *testing.T) {
	t.Parallel()

	dir := vexFixture(t, "")
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: "{"})

	args := append([]string{"derive"}, vexArgsFor(dir, "a="+inventory(t, dir, "a.spdx.json", labelled("A")))...)
	if got := e.ran(t, args); got.Code != command.ExitRefused || got.Stdout != "" {
		t.Errorf("%+v, want exit %d and no document", got, command.ExitRefused)
	}
}
