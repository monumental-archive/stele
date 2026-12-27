package verify_test

import (
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vsa"
)

// releaseWorld is one mutable, fully valid release: tests mutate a
// single fact and assert the guard that fires — the mutation-built
// table row pattern.
type releaseWorld struct {
	appSHA, sbomSHA string
	subjects        []verify.Subject
	sboms           []verify.Subject
	planned         []verify.Subject
	provStmt        map[string]any
	provExt         certificate.Extensions
	provSAN         string
	decStmt         map[string]any
	decSAN          string
	// assembled by build():
	store fakeStore
}

func newReleaseWorld() *releaseWorld {
	appSHA := digestHex([]byte("app bytes"))
	sbomSHA := digestHex([]byte("sbom bytes"))

	w := &releaseWorld{
		appSHA:  appSHA,
		sbomSHA: sbomSHA,
		subjects: []verify.Subject{
			{Name: "app.tar.gz", SHA256: appSHA},
			{Name: "widget-1.2.3.spdx.json", SHA256: sbomSHA},
		},
		sboms: []verify.Subject{
			{Name: "widget-1.2.3.spdx.json", SHA256: sbomSHA},
		},
		provSAN: "https://github.com/" + signerWF + "@" + signerPin,
		decSAN:  "https://github.com/" + publishWF + "@" + machineryPin,
		provExt: certificate.Extensions{
			BuildSignerDigest:   signerPin,
			RunnerEnvironment:   "github-hosted",
			SourceRepositoryURI: "https://github.com/acme/widget",
			BuildConfigURI:      "https://github.com/acme/widget/.github/workflows/publish.yml@refs/tags/v1.2.3",
		},
	}

	w.provStmt = map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []any{
			map[string]any{"name": "app.tar.gz", "digest": map[string]any{"sha256": appSHA}},
			map[string]any{"name": "widget-1.2.3.spdx.json", "digest": map[string]any{"sha256": sbomSHA}},
		},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": buildType,
				"externalParameters": map[string]any{
					"workflow": map[string]any{
						"repository": "https://github.com/acme/widget",
						"ref":        "refs/tags/v1.2.3",
						"path":       ".github/workflows/publish.yml",
					},
					"inputs": map[string]any{},
				},
				// The decoy sits FIRST so a positional read can never
				// agree with the content-based one by accident — the
				// provenance package's own fixture rule, carried here.
				"resolvedDependencies": []any{
					map[string]any{"uri": "pkg:decoy/first"},
					map[string]any{
						"uri":    "git+https://github.com/acme/widget@refs/tags/v1.2.3",
						"digest": map[string]any{"gitCommit": srcRev},
					},
				},
			},
			"runDetails": map[string]any{
				"builder": map[string]any{"id": "https://github.com/" + signerWF + "@" + signerPin},
			},
		},
	}

	w.decStmt = map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []any{
			map[string]any{"name": "widget-1.2.3.spdx.json", "digest": map[string]any{"sha256": sbomSHA}},
		},
		"predicateType": decisionType,
		"predicate": map[string]any{
			"tag":        "v1.2.3",
			"classes":    []any{"crates"},
			"conclusion": "OPEN",
			"decidedAt":  "2026-08-01T00:00:00Z",
			"proofs":     map[string]any{},
		},
	}

	return w
}

// build assembles the store from the current (possibly mutated)
// statements. The same provenance bundle serves both subjects, so
// the dedup-by-content path runs on every happy pass.
func (w *releaseWorld) build(t *testing.T) {
	t.Helper()

	prov := (&fakeBundle{
		Stmt:    mustJSON(t, w.provStmt),
		SAN:     w.provSAN,
		Issuer:  issuer,
		Digests: []string{w.appSHA, w.sbomSHA},
		Ext:     w.provExt,
	}).bytes(t)

	dec := (&fakeBundle{
		Stmt:    mustJSON(t, w.decStmt),
		SAN:     w.decSAN,
		Issuer:  issuer,
		Digests: []string{w.sbomSHA},
		Ext:     certificate.Extensions{BuildSignerDigest: machineryPin},
	}).bytes(t)

	w.store = fakeStore{bundles: map[string][]verify.StoredBundle{
		w.appSHA:  {{URI: "https://store.example/app", Bundle: prov}},
		w.sbomSHA: {{URI: "https://store.example/sbom", Bundle: prov}, {URI: "https://store.example/dec", Bundle: dec}},
	}}
}

// plan renders the world's SBOM evidence as the engine takes it:
// every asset, and the planned inventories among them. Default
// worlds plan nothing — the whole-release invariant every release
// before per-artifact inventories was published under — and the plan
// rows below set w.planned to enter the other world.
func (w *releaseWorld) plan() verify.SBOMs {
	return verify.SBOMs{Assets: w.sboms, Planned: w.planned}
}

// published is the world's release as its caller read it: its tag at the
// commit the provenance names, and its manifest stated.
func (w *releaseWorld) published() *verify.Published {
	return &verify.Published{Commit: srcRev, Contents: exactly(w.subjects), SBOMs: w.plan()}
}

// exactly is a release that states it shipped these subjects.
func exactly(subjects []verify.Subject) verify.Contents {
	return verify.Contents{Subjects: subjects, Coverage: verify.CoverageExact}
}

func (w *releaseWorld) run(t *testing.T) (*verify.ReleaseVerdict, error) {
	t.Helper()
	w.build(t)

	return w.release(t)
}

// release verifies the world over the store as it stands, so a test may
// spoil what build assembled.
func (w *releaseWorld) release(t *testing.T) (*verify.ReleaseVerdict, error) {
	t.Helper()

	return verify.Release(
		t.Context(), loadPolicy(t), coords, w.published(), pins, w.store.view(), fakeBV{}, discardLog,
	)
}

// mutate reaches into the provenance statement by path — the rows
// below each flip exactly one fact.
func dig(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		m = asMap(m[p])
	}

	return m
}

func TestRelease(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()

	verdict, err := w.run(t)
	if err != nil {
		t.Fatalf("Release = %v", err)
	}

	if got := verdict.SourceRevision(); got != srcRev {
		t.Errorf("SourceRevision = %q, want %q", got, srcRev)
	}

	// One provenance bundle (deduped across two subjects) plus the
	// decision: the evidence list names exactly what was opened.
	if got := verdict.InputAttestations(); len(got) != 2 {
		t.Errorf("InputAttestations = %d entries, want 2", len(got))
	}
}

// TestReleaseRunnerEnvironmentIsDeclared: which runner environments a
// release's provenance may carry is the policy's list, compared as the
// certificate writes it (stele#463). A forge spelling its hosted
// runner another way verifies under a policy naming that spelling, and
// is refused under one that does not.
func TestReleaseRunnerEnvironmentIsDeclared(t *testing.T) {
	t.Parallel()

	const forgeHosted = "forge-hosted"

	declared, err := policyfile.Load([]byte(strings.Replace(policyJSON,
		`"runnerEnvironments": ["github-hosted"]`, `"runnerEnvironments": ["`+forgeHosted+`"]`, 1)))
	if err != nil {
		t.Fatal(err)
	}

	w := newReleaseWorld()
	w.provExt.RunnerEnvironment = forgeHosted
	w.build(t)

	if _, err := verify.Release(
		t.Context(), declared.Verify(), coords, w.published(), pins, w.store.view(), fakeBV{}, discardLog,
	); err != nil {
		t.Fatalf("Release = %v — a runner environment the policy lists must verify", err)
	}

	if _, err := w.run(t); err == nil || !strings.Contains(err.Error(),
		`runner environment "forge-hosted" is not one the policy admits (github-hosted)`) {
		t.Fatalf("Release = %v — a runner environment the policy does not list must refuse, naming both", err)
	}
}

// TestReleaseWithoutDecisionPolicy pins the optional obligation: a
// policy declaring no trust.decision gets the provenance half whole
// from Release itself — nothing invented beyond what the policy asks.
func TestReleaseWithoutDecisionPolicy(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()
	w.build(t)

	p := loadPolicy(t)
	p.Trust.Decision = nil

	verdict, err := verify.Release(
		t.Context(), p, coords, &verify.Published{Commit: srcRev, Contents: exactly(w.subjects)}, pins, w.store.view(),
		fakeBV{}, discardLog,
	)
	if err != nil {
		t.Fatalf("Release without a decision policy = %v", err)
	}

	if got := verdict.InputAttestations(); len(got) != 1 {
		t.Errorf("InputAttestations = %d entries, want the provenance bundle alone", len(got))
	}
}

func TestReleaseRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(w *releaseWorld)
		want   string
	}{
		{
			"provenance signed under another identity",
			func(w *releaseWorld) { w.provSAN = "https://github.com/mallory/signer/sign.yml@" + signerPin },
			"provenance bundle refused",
		},
		{
			"certificate pinned at a different signer commit",
			func(w *releaseWorld) { w.provExt.BuildSignerDigest = machineryPin },
			"provenance signed at",
		},
		{
			"a runner environment the policy does not list",
			func(w *releaseWorld) { w.provExt.RunnerEnvironment = "self-hosted" },
			`runner environment "self-hosted" is not one the policy admits (github-hosted)`,
		},
		{
			"certificate names a fork as source",
			func(w *releaseWorld) { w.provExt.SourceRepositoryURI = "https://github.com/mallory/widget" },
			"certificate source repository",
		},
		{
			"build config in a foreign repository",
			func(w *releaseWorld) {
				w.provExt.BuildConfigURI = "https://github.com/mallory/widget/x.yml@refs/tags/v1.2.3"
			},
			"not in the release repository",
		},
		{
			"build config without path@ref",
			func(w *releaseWorld) { w.provExt.BuildConfigURI = "https://github.com/acme/widget/publish.yml" },
			"no path@ref",
		},
		{
			"builder.id names a workflow whose name begins with the signer's",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "runDetails", "builder")["id"] = "https://github.com/" + signerWF + "x@" + signerPin
			},
			"builder.id does not name the trusted signer",
		},
		{
			"builder.id names a foreign builder",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "runDetails", "builder")["id"] = "https://github.com/mallory/b@x"
			},
			"builder.id does not name the trusted signer",
		},
		{
			"buildType outside the policy",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition")["buildType"] = "https://mallory.example/buildtypes/v1"
			},
			"not one the policy accepts",
		},
		{
			"unrecognised externalParameters field",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition", "externalParameters")["novel"] = map[string]any{}
			},
			"unrecognised field",
		},
		{
			"externalParameters without a workflow object",
			func(w *releaseWorld) {
				delete(dig(w.provStmt, "predicate", "buildDefinition", "externalParameters"), "workflow")
			},
			"no workflow object",
		},
		{
			"workflow ref is not the release tag",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition", "externalParameters", "workflow")["ref"] = "refs/heads/main"
			},
			"verify: app.tar.gz: the build ran at refs/heads/main, and the policy admits refs/tags/v1.2.3",
		},
		{
			"workflow names no ref",
			func(w *releaseWorld) {
				delete(dig(w.provStmt, "predicate", "buildDefinition", "externalParameters", "workflow"), "ref")
			},
			"verify: app.tar.gz: externalParameters.workflow names no ref",
		},
		{
			"workflow that is not one",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition", "externalParameters")["workflow"] = []any{}
			},
			"verify: app.tar.gz: externalParameters.workflow: ",
		},
		{
			"workflow repository is a fork",
			func(w *releaseWorld) {
				wf := dig(w.provStmt, "predicate", "buildDefinition", "externalParameters", "workflow")
				wf["repository"] = "https://github.com/mallory/widget"
			},
			"does not match the release coordinates: repository",
		},
		{
			"workflow path disagrees with the certificate",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition", "externalParameters", "workflow")["path"] = "other.yml"
			},
			"does not match the release coordinates: path",
		},
		{
			"certificate build config ref is not the one stated",
			func(w *releaseWorld) {
				w.provExt.BuildConfigURI = "https://github.com/acme/widget/.github/workflows/publish.yml@refs/heads/main"
			},
			"does not match the release coordinates: configRef",
		},
		{
			"provenance covers an unclaimed subject",
			func(w *releaseWorld) {
				w.provStmt["subject"] = append(asList(w.provStmt["subject"]),
					map[string]any{"name": "smuggled", "digest": map[string]any{"sha256": digestHex([]byte("x"))}})
			},
			"does not claim",
		},
		{
			"statement subject without sha256",
			func(w *releaseWorld) {
				w.provStmt["subject"] = append(asList(w.provStmt["subject"]),
					map[string]any{"name": "odd", "digest": map[string]any{"gitCommit": srcRev}})
			},
			"verify: app.tar.gz: statement subject carries no sha256 digest",
		},
		{
			"a subject no provenance covers",
			func(w *releaseWorld) { w.provStmt["subject"] = asList(w.provStmt["subject"])[:1] },
			"no verified provenance covers",
		},
		{
			"statement without subjects",
			func(w *releaseWorld) { w.provStmt["subject"] = []any{} },
			"statement about nothing",
		},
		{
			"predicate that does not decode",
			func(w *releaseWorld) { w.provStmt["predicate"] = []any{} },
			"provenance predicate",
		},
		{
			"no resolvedDependencies entry names the source",
			func(w *releaseWorld) {
				dig(w.provStmt, "predicate", "buildDefinition")["resolvedDependencies"] = []any{
					map[string]any{"uri": "pkg:decoy/first"},
				}
			},
			"names the source repository",
		},
		{
			"source revision is not the tag's commit",
			func(w *releaseWorld) {
				deps := asList(dig(w.provStmt, "predicate", "buildDefinition")["resolvedDependencies"])
				dig(asMap(deps[1]), "digest")["gitCommit"] = "not-a-revision"
			},
			"verify: app.tar.gz: provenance attests source revision not-a-revision, and v1.2.3 is commit " + srcRev,
		},
		{
			"decision conclusion is not the required one",
			func(w *releaseWorld) { dig(w.decStmt, "predicate")["conclusion"] = "CLOSED" },
			"does not name conclusion OPEN",
		},
		{
			"decision names another tag",
			func(w *releaseWorld) { dig(w.decStmt, "predicate")["tag"] = "v9.9.9" },
			"does not name tag",
		},
		{
			"decision signed under another identity",
			func(w *releaseWorld) { w.decSAN = "https://github.com/mallory/canon/publish.yml@" + machineryPin },
			"decision bundle refused",
		},
		{
			"decision predicate that does not decode",
			func(w *releaseWorld) { dig(w.decStmt)["predicate"] = []any{} },
			"decision predicate",
		},
		{
			"no SBOM assets declared",
			func(w *releaseWorld) { w.sboms = nil },
			"decision has no subject to verify against",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := newReleaseWorld()
			tt.mutate(w)

			if _, err := w.run(t); err == nil {
				t.Fatal("Release accepted what it must refuse")
			} else if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Release error = %q, want it to name %q", err, tt.want)
			}
		})
	}
}

func TestReleaseInputRefusals(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()
	w.build(t)

	valid := w.subjects

	tests := []struct {
		name     string
		coords   verify.Coords
		subjects []verify.Subject
		commit   string
		pins     verify.Pins
		want     string
	}{
		{
			"implausible tag",
			verify.Coords{Owner: "acme", Repo: "widget", Tag: "1.2.3"},
			valid, srcRev, pins, "not a plausible release tag",
		},
		{
			"implausible repo",
			verify.Coords{Owner: "acme", Repo: "wi dget", Tag: "v1.2.3"},
			valid, srcRev, pins, "not a plausible repository",
		},
		{"no subjects", coords, nil, srcRev, pins, "an empty proof is not a proof"},
		{
			"malformed subject digest", coords,
			[]verify.Subject{{Name: "a", SHA256: "zz"}},
			srcRev, pins, "not 64 lowercase hex",
		},
		{
			"subject name with whitespace", coords,
			[]verify.Subject{{Name: "a b", SHA256: digestHex([]byte("x"))}},
			srcRev, pins, "carries whitespace",
		},
		{"short pin", coords, valid, srcRev, verify.Pins{Signer: "abc", Machinery: machineryPin}, "40-hex"},
		{"a tag at no commit", coords, valid, "", pins, `verify: "" is not the full commit v1.2.3 points at`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rel := &verify.Published{Commit: tt.commit, Contents: exactly(tt.subjects), SBOMs: w.plan()}

			_, err := verify.Release(
				t.Context(), loadPolicy(t), tt.coords, rel, tt.pins, w.store.view(), fakeBV{}, discardLog,
			)
			if err == nil {
				t.Fatal("Release accepted what it must refuse")
			} else if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Release error = %q, want it to name %q", err, tt.want)
			}
		})
	}
}

// TestReleaseStoreAndBundleFailures pins the fetch-side guards:
// a digest the store cannot serve, an unreadable bundle, a payload
// that is not a statement, and one bundle of several built elsewhere.
func TestReleaseStoreAndBundleFailures(t *testing.T) {
	t.Parallel()

	t.Run("store cannot serve a digest", func(t *testing.T) {
		t.Parallel()

		w := newReleaseWorld()
		w.build(t)
		delete(w.store.bundles, w.appSHA)

		_, err := w.release(t)
		if err == nil || !strings.Contains(err.Error(), "no attestation retrievable") {
			t.Errorf("Release error = %v, want the fetch refusal", err)
		}
	})

	t.Run("unreadable bundle in the store", func(t *testing.T) {
		t.Parallel()

		w := newReleaseWorld()
		w.build(t)

		for _, unread := range [][]byte{[]byte("not a bundle"), (&fakeBundle{Broken: true}).bytes(t)} {
			w.store.bundles[w.appSHA] = []verify.StoredBundle{{URI: "u", Bundle: unread}}

			_, err := w.release(t)
			if err == nil || !strings.HasPrefix(err.Error(), "verify: app.tar.gz: unreadable bundle at u: ") {
				t.Errorf("Release error = %v, want the unreadable-bundle refusal", err)
			}
		}
	})

	t.Run("bundle payload is not a statement", func(t *testing.T) {
		t.Parallel()

		w := newReleaseWorld()
		w.build(t)
		bad := (&fakeBundle{Stmt: []byte(`[]`), SAN: w.provSAN, Issuer: issuer}).bytes(t)
		w.store.bundles[w.appSHA] = []verify.StoredBundle{{URI: "u", Bundle: bad}}

		_, err := w.release(t)
		if err == nil || !strings.Contains(err.Error(), "not a statement") {
			t.Errorf("Release error = %v, want the not-a-statement refusal", err)
		}
	})

	t.Run("one bundle of two is built from another commit", func(t *testing.T) {
		t.Parallel()

		// Two provenance bundles, each covering one subject, attesting
		// different revisions: subject coverage holds, and the one that is
		// not the tag's commit is refused.
		w := newReleaseWorld()
		w.provStmt["subject"] = asList(w.provStmt["subject"])[:1]
		w.build(t)
		first := w.store.bundles[w.appSHA]

		w2 := newReleaseWorld()
		w2.provStmt["subject"] = asList(w2.provStmt["subject"])[1:]
		deps := asList(dig(w2.provStmt, "predicate", "buildDefinition")["resolvedDependencies"])
		dig(asMap(deps[1]), "digest")["gitCommit"] = leafRev
		w2.build(t)

		store := fakeStore{bundles: map[string][]verify.StoredBundle{
			w.appSHA:  first,
			w.sbomSHA: w2.store.bundles[w.sbomSHA],
		}}

		_, err := verify.Release(
			t.Context(), loadPolicy(t), coords, w.published(), pins, store.view(), fakeBV{}, discardLog,
		)

		want := "verify: widget-1.2.3.spdx.json: provenance attests source revision " + leafRev +
			", and v1.2.3 is commit " + srcRev
		if err == nil || err.Error() != want {
			t.Errorf("Release error = %v, want %q", err, want)
		}
	})

	t.Run("two SBOM subjects both carry decisions", func(t *testing.T) {
		t.Parallel()

		w := newReleaseWorld()
		w.subjects[0].Name = "widget-image.spdx.json"
		w.sboms = append(w.sboms, verify.Subject{Name: "widget-image.spdx.json", SHA256: w.appSHA})
		asMap(asList(w.provStmt["subject"])[0])["name"] = "widget-image.spdx.json"
		asMap(asList(w.decStmt["subject"])[0])["name"] = "widget-image.spdx.json"
		w.build(t)

		// A second decision over the image SBOM's digest.
		dec2 := (&fakeBundle{
			Ext: certificate.Extensions{BuildSignerDigest: machineryPin},
			Stmt: mustJSON(t, map[string]any{
				"_type": "https://in-toto.io/Statement/v1",
				"subject": []any{
					map[string]any{"name": "widget-image.spdx.json", "digest": map[string]any{"sha256": w.appSHA}},
				},
				"predicateType": decisionType,
				"predicate": map[string]any{
					"tag": "v1.2.3", "classes": []any{}, "conclusion": "OPEN",
					"decidedAt": "2026-08-01T00:00:00Z", "proofs": map[string]any{},
				},
			}),
			SAN: w.decSAN, Issuer: issuer, Digests: []string{w.appSHA},
		}).bytes(t)
		w.store.bundles[w.appSHA] = append(w.store.bundles[w.appSHA], verify.StoredBundle{URI: "d2", Bundle: dec2})

		_, err := w.release(t)
		if err == nil || !strings.Contains(err.Error(), "more than one SBOM asset carries a release decision") {
			t.Errorf("Release error = %v, want the ambiguity refusal", err)
		}
	})

	t.Run("no SBOM subject carries a decision", func(t *testing.T) {
		t.Parallel()

		w := newReleaseWorld()
		w.build(t)
		w.store.bundles[w.sbomSHA] = w.store.bundles[w.sbomSHA][:1] // drop the decision bundle

		_, err := w.release(t)
		if err == nil || !strings.Contains(err.Error(), "no SBOM asset carries a verifiable release decision") {
			t.Errorf("Release error = %v, want the missing-decision refusal", err)
		}
	})
}

// TestReleaseVSAPredicate proves the verdict's render: only a verdict
// Release returned can produce a predicate, and what it produces is
// exactly what the consumer read (verify.VSA) demands — the verifier
// identity, the expanded resource, the pinned policy, the target
// level, and the opened evidence.
func TestReleaseVSAPredicate(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()

	verdict, err := w.run(t)
	if err != nil {
		t.Fatalf("Release = %v", err)
	}

	const policyURI = "https://github.com/acme/canon/blob/" + machineryPin + "/slsa/policy.json"

	pred, err := verdict.VSAPredicate(loadPolicy(t), coords, policyURI, machineryPin, "2026-08-15T12:00:00Z")
	if err != nil {
		t.Fatalf("VSAPredicate = %v", err)
	}

	got, err := vsa.Parse(pred)
	if err != nil {
		t.Fatalf("the rendered predicate does not decode: %v", err)
	}

	if err := got.Validate(); err != nil {
		t.Fatalf("Validate(rendered) = %v", err)
	}

	if *got.Verifier.ID != "https://github.com/"+verifierWF {
		t.Errorf("verifier.id = %q, want the policy's verifier workflow", *got.Verifier.ID)
	}

	if *got.ResourceURI != "pkg:github/acme/widget@v1.2.3" {
		t.Errorf("resourceUri = %q", *got.ResourceURI)
	}

	if *got.VerificationResult != vsa.ResultPassed {
		t.Errorf("verificationResult = %q", *got.VerificationResult)
	}

	if len(got.VerifiedLevels) != 1 || got.VerifiedLevels[0] != "SLSA_BUILD_LEVEL_3" {
		t.Errorf("verifiedLevels = %v, want exactly the target", got.VerifiedLevels)
	}

	if got.Policy.Digest["gitCommit"] != machineryPin {
		t.Errorf("policy.digest = %v, want the canon pin", got.Policy.Digest)
	}

	if len(got.InputAttestations) != 2 {
		t.Errorf("inputAttestations = %d entries, want the 2 the verdict opened", len(got.InputAttestations))
	}

	if got.SlsaVersion == nil || *got.SlsaVersion != vsa.SpecVersion {
		t.Errorf("slsaVersion = %v, want the assembler's pin", got.SlsaVersion)
	}
}

func TestReleaseVSAPredicateRefusals(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()

	verdict, err := w.run(t)
	if err != nil {
		t.Fatalf("Release = %v", err)
	}

	const when = "2026-08-15T12:00:00Z"

	if _, err := verdict.VSAPredicate(loadPolicy(t), coords, "https://p.example", "not-a-pin", when); err == nil {
		t.Error("VSAPredicate accepted a policy digest that is not a commit")
	}

	if _, err := verdict.VSAPredicate(loadPolicy(t), coords, "", machineryPin, "2026-08-15T12:00:00Z"); err == nil {
		t.Error("VSAPredicate accepted an empty policy URI — a verdict naming no policy must never recur")
	}
}
