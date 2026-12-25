# The policy document: schema

One committed file states everything org-shaped `stele` reads: who may
sign what, what a release publishes, and what the organisation's audits
walk. It is the universality boundary: **everything org-shaped lives
here, zero org names in code**. Standard formats (in-toto Statement/v1,
DSSE and its PAE, Sigstore bundle JSONL, the SLSA provenance and VSA
predicates, the `SLSA_<TRACK>_LEVEL_<N>` result syntax, sha256 and
gitCommit digest algorithms) are defined by public specs and live in
code; this file carries only what the specs leave open and what the tool
cannot know without being told.

Every mode that reads it takes it as `--policy`, and there is one
loader, `internal/policyfile`. Each section's type and own rules live in
the package that judges by it: `internal/policy` for `trust`, `build`,
`source` and `slsaRootsOfTrust`, `internal/population` for `population`,
`internal/assert` for the rest.

Derivation rule, stated once: every field below cites either a spec
choice-point (the spec says the verifier decides) or an org
convention (the org decided). A field that is neither does not
belong in the policy and was not added.

Four more formats are defined here because the policy names them: the
release evidence manifest, the debt file, the inventory plan, and the
signer watch's checkpoint. A change to any is a reviewed edit to this
document first.

## Shape

One JSON document, decoded strictly (`internal/jsonx`): a key is
matched exactly, so an unknown one, or a known one in another letter
case, is refused, and so is a key stated twice in one object or text
that is not valid Unicode.
Must-be-present fields are pointers in the decode type and nil is
refused — absent and zero never conflate.

Templates are substituted verbatim, nothing else interpolated, and
which placeholders a field takes follows from what it names. The two
that describe a release, `build.resourceUri` and
`build.sourceRepository`, take `{owner}`, `{repo}`, `{tag}` and
`{version}`. The three that describe a source chain
(`source.identity`, `source.legacyIdentity.identity`,
`source.resourceUri`) and the workflow identities take `{owner}` and
`{repo}` only. A placeholder a field does not take is refused at
load, by field and placeholder. A literal is used where the org
states one value (the signer workflow).

Every field templated with `{name}` placeholders is a type in
`internal/placeholder`, one per vocabulary, which holds both what the
field admits and how it is filled. The `${name}` templates further
down are another mechanism, filled from a pattern's named groups.

The example below shows the sections `verify` and `emit` judge by. Every
other section is shown in full under its own heading, as is
`source.claims`, rather than copied into two places in one file, which
is the drift this schema exists to refuse. Its values are drawn from the
first conforming consumer's committed policy — a worked example, never
vocabulary: nothing in this schema knows those names.

Every policy example here is EXECUTED: the test suite splices the `json
policy-fragment` fences into the `json policy` document at the object
each names and runs the result through `policyfile.Load`
(`internal/policyfile/schema_doc_test.go`). A shape this file teaches
and the loader refuses is a red build, and so is a document whose
examples stop composing — the load-time cross-check below reads the
property names and the claims table together. This file went on teaching
the pre-#125 branch shape until stele#150 because nothing executed it,
and the canon's own migration was written against the loader's error
message rather than against the doc.

```json policy
{
  "schema": 11,

  "issuer": "https://token.actions.githubusercontent.com",

  "trust": {
    "provenance": {
      "signerWorkflow": "monumental-archive/signer/.github/workflows/sign.yml"
    },
    "verdict": {
      "verifierWorkflow": "monumental-archive/.github/.github/workflows/verify-release.yml",
      "legacyVerdicts": [
        { "repository": "monumental-archive/release-lab", "tag": "v0.16.3", "signerWorkflow": "monumental-archive/signer/.github/workflows/sign.yml" }
      ]
    },
    "decision": {
      "signerWorkflow": "monumental-archive/.github/.github/workflows/publish.yml",
      "predicateType": "https://monumental-archive.github.io/attestations/release-decision/v1",
      "requiredConclusion": "OPEN"
    }
  },

  "build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {
        "externalParameterKeys": ["workflow", "inputs"]
      }
    },
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_3",
    "runnerEnvironments": ["github-hosted"],
    "enrichment": {
      "predicateType": "https://monumental-archive.github.io/attestations/build-enrichment/v2",
      "required": ["toolbelt-lock"],
      "permitted": ["pgrx-base-images", "pgrx-base", "Cargo.lock", "package-lock.json", "mise.toml"]
    }
  },

  "source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://monumental-archive.github.io/attestations/source-provenance/v1",
    "propertyPrefix": "ORG_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    "protectedBranches": [
      {
        "name": "main",
        "notesRef": "refs/notes/commits",
        "targetLevel": "SLSA_SOURCE_LEVEL_3",
        "levels": [
          {
            "level": "SLSA_SOURCE_LEVEL_3",
            "requiredProperties": [
              { "name": "ORG_SOURCE_GATED", "since": "2026-08-10T21:41:46+01:00" },
              { "name": "ORG_SOURCE_DCO", "since": "2026-08-09T16:29:06+01:00" },
              { "name": "ORG_SOURCE_CAPABILITY_BOUNDARY", "since": "2026-08-09T16:29:06+01:00" },
              { "name": "ORG_SOURCE_HISTORY_PROTECTED", "since": "2026-08-09T16:29:06+01:00" },
              { "name": "ORG_SOURCE_SIGNED", "since": "2026-08-09T16:29:06+01:00" },
              { "name": "ORG_SOURCE_REVIEWED_THREADS", "since": "2026-08-10T21:41:46+01:00" },
              { "name": "ORG_SOURCE_TAG_IMMUTABLE", "since": "2026-08-09T16:29:06+01:00" },
              { "name": "ORG_SOURCE_RELEASE_TAG_MINTED", "since": "2026-08-09T16:29:06+01:00" }
            ]
          }
        ],
        "legacyLeaves": [
          { "repository": "monumental-archive/.github", "revision": "e1ad2dde9fd24fc521b4b37453dac052e655212b", "reason": "pre-v2 healed fork, #349 finding 3" }
        ]
      }
    ],
    "healedContinuity": true,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_2"
  }
}
```

## Declared obligations (the universality principle, #79/#82)

**Obligations are declared; identities are roles; only provenance is
intrinsic.** The minimal valid policy is `schema` + `issuer` +
`trust.provenance` — everything an adopter needs on day one, with the
provenance identity possibly templated to the repository itself.
Everything else is a section an org declares when it builds the
mechanism: absent means the obligation does not exist; declared means
every field of it, validated strictly. The verbs refuse at USE when the
section they need is undeclared (`verify release` needs `build`; `verify
vsa` needs `build` and `trust.verdict`; the chain walk and emitter need
`source`; each audit needs the section it walks), so a missing section
is a named refusal, never a load failure and never a silent skip.

**A rule that spans two sections is a load-time rule.** The rule above
is about ABSENT sections. A declared obligation that another part of the
same file makes impossible is a malformed policy, not a missing one, and
the honest place to say so is where the document is read:

- `build.enrichment` declared while `trust.verdict` is absent: the
  enrichment verifies under the verdict identity, so no evidence
  whatsoever could meet it.
- `evidence.classes.<name>.enrichment` naming a dependency outside
  `build.enrichment`'s `required` ∪ `permitted`, where that section is
  declared: one vocabulary, stated twice and differently.
- `evidence.sourceVerdictFromVersion` declared while `tags` is absent: a
  source verdict binds a signed tag, and the policy owes none.
- `build.targetLevel` or a protected branch's `targetLevel` above what
  any `slsaRootsOfTrust` entry is trusted to, where that map is
  declared: every judgment would cap below the demand.

Workflow identity fields (`signerWorkflow`, `verifierWorkflow`)
accept `{owner}` and `{repo}` — and only those two — so "each
repository signs for itself" is expressible: a self-attesting
repository's certificate names its own workflow at the release tag,
and the SAN derivation composes through the same self-vs-foreign
rule every literal identity already follows. A placeholder outside
that vocabulary refuses at load: a per-tag identity would be a
wildcard, not a role.

## Field by field

### `schema`

Refusal boundary. A verifier reading a policy version it does not
implement refuses; it never best-efforts a newer schema — and it refuses
with a **version error from the gate**, which runs before strict
decoding, never incidentally with an unknown-field error (stele#107).
When the number moves is governed by
[docs/versioning.md](versioning.md). Current: **11** — ONE epoch shared
by every live-read document, so a bump cannot land on one and miss
another (the drift #107 found). Identifiers written into history — the
chain note version, the evidence-manifest schema — keep their own
numbers, because the documents carrying them already exist and moving a
number orphans every one of them until it is re-emitted.

### `issuer`

The OIDC issuer every Fulcio certificate in every trust root must
carry. Spec choice-point: Sigstore identity is (issuer, SAN) — the
pair is policy, per root of trust. One org value today; it sits at
top level and applies to all roots until a root needs its own.

### `trust.provenance`

The first root of trust: build provenance and producer evidence verify
against this workflow identity (the certificate's signer workflow), a
release's artifacts and a rolling image's alike
([`evidence.continuous`](#the-store-resident-halves)). **The
commit-level pin is deliberately NOT in this file.** The rule (the #314
lesson) is that the trusted signer digest is derived at run time from
the consuming tree's own `uses:` pins — a literal digest in a config
drifts from the pin the certificate actually carries. `stele verify`
therefore takes the pinned tree (or an explicit digest) as an invocation
input and asserts the derivation is single-valued; the policy names only
the identity that must match. `stele derive signer-digest` is that
derivation: it reads the tree's job-level `uses:` lines through the one
workflow reader (`internal/workflow`) and prints the one commit they
call `signerWorkflow` at, refusing a tree that pins none, more than one,
or the signer at a reference that is not a full commit.

For a published release a consumer holds neither tree, so `verify
release` and `verify vsa` derive an absent digest from the publisher's
own trees at the tag (stele#447): the publish stub the policy declares
(`evidence.publish`, stele#448) names the machinery commit, and the
machinery workflow it calls, at that commit, names the signer commit —
the two-hop read the deep corpus walk makes, through the same code, or
the tag's own commit where the signer identity is templated, which needs
no stub. A digest given on the command line is used as given.

### `trust.verdict`

The second root of trust: VSAs verify against the verifier's own
workflow identity — `verifier.id` is the certificate subject, a
tautology rather than a field taken on faith.

`legacyVerdicts` handles an adopter's frozen history — verdicts
signed under an earlier identity before the current one existed —
the same way a branch's `legacyLeaves` handles a chain fork: as a
named, enumerated exception list, one entry per grandfathered
release (repository, tag, the root it verifies under), frozen at
cutover. The set is closed forever, so it earns no live machinery:
an epoch rule keyed on "which machinery version cut this release"
was considered and rejected because deciding it requires deriving
the machinery pin from each tag's tree — permanent derivation, a
network dependency and a new refusal surface in every verification,
in service of a finite frozen list. A try-each identity fallback is
forbidden outright: a verifier that accepts whichever root happens
to verify has no boundary at all. A release absent from this list
verifies under the current root or refuses, loudly.

In the first conforming consumer, the enumeration happened at the verify
cutover (stele#3 / .github#436) and closed at exactly two entries —
`.github v1.13.0` and `release-lab v0.20.1` — each verified against its
published bytes as it was added; the committed list lives in that org's
policy. The epoch's shape, settled by that shadow: a grandfathered
verdict is SIGNED by the entry's `signerWorkflow` but its predicate
CLAIMS the current `verifierWorkflow` as `verifier.id` — the signer
signed on the verifier's behalf, and the claim never moved. The verifier
therefore switches only the signing identity and its pin on a legacy
match; the claimed verifier URI is constant across both epochs.

The same identity signs the source verdict for a release tag
(stele#391), the second verdict beside the release verdict: it binds the
tag to its commit and to the level that commit's chain link holds, under
this section's `verifierWorkflow` and `source.resourceUri`. Whether one
is owed is `evidence.sourceVerdictFromVersion`'s; what it carries and
how it is read is specified under [the tags
section](#the-source-verdict-for-a-release-tag). Never a legacy root:
grandfathered verdicts predate the mechanism.

### `trust.decision` (optional)

The release-decision gate: a release's SBOM documents must carry a
decision attestation, signed by this workflow, whose predicate names
`conclusion == requiredConclusion` for the release tag. The
predicate type is an org URI, so it lives here, not in code. What
carries a decision, and how many, is verifier logic against the
release's own INVENTORY PLAN — it stays in code, and the plan
arrives as an input, not a policy field:

- a release that declares **no plan** owes one decision for the
  whole release: exactly one SBOM asset carries it, found by
  verifying candidates and never by filename, and two bearers is a
  refusal. This is the invariant every release published before
  per-artifact inventories existed shipped under.
- a release that declares a **plan** — the documents its build legs
  planned to inventory (stele#158, the `planned` obligations of [the
  inventory plan](#the-inventory-plan)) — owes one decision per planned
  document, and the verdict aggregates over the plan. A planned
  inventory no decision covers is a refusal; so is a decision naming
  anything the plan does not, read from the decision's own signed
  subject list. The per-release view aggregated from those documents
  bears no decision of its own: it is a view, and nothing plans it.

Which documents a release planned is per-release data, so it is
never declared here: `verify release` and `emit vsa` take it as
`--inventories`, a sha256sum manifest of the planned documents, and
the evidence walk derives it from the planned obligations each
declared class owed at that release's machinery version. Absent is a
declaration — "this release planned no inventories" — not a default
that softens the gate: the whole-release invariant then applies in
full.

`stele emit decision` produces the record this section judges, and
reads the same two fields: the predicate it writes carries
`conclusion` = `requiredConclusion` (with `tag`, `classes`,
`decidedAt` and every proof by `name` and `result`; a stream's
decision carries no `tag`), and it prints `predicateType` for the
signer. It refuses unless every required proof succeeded, and it
reads its own record back through the reader `verify release` uses
before writing it, so a decision the verdict would refuse cannot be
emitted. The section adds no key for it.

**The whole section is optional**: a release decision is an
obligation an org declares, not a precondition of using the
verifier. A fresh adopter — or a single repository — with no such
mechanism omits the section and `verify release` proves the
provenance half whole, nothing invented beyond it. Declared means
every field of it, validated strictly; there is no partial
declaration.

### `build.buildTypes`

Spec choice-point: SLSA's verifying-artifacts page leaves accepted
buildTypes and expected externalParameters to the verifier's
expectations. A map so a second buildType is an entry, not a code
change. Per buildType, `externalParameterKeys` is the closed set —
the spec's SHOULD ("reject unrecognized fields in
externalParameters") is enforced as MUST here, which the org
already does. An empty key list would mean "reject all", never
"allow all"; allow-all is unrepresentable by design. Everything outside
`externalParameters` is read as the specification says: a field stele
does not recognize is ignored, and changes no verdict.

The *values* expected for externalParameters (workflow repository,
ref, path) are derived from the verification subject — the release
repository and tag under verification — not written here: the bash
derived them from its own run identity, which a stranger's verifier
does not have; the honest equivalent is derivation from the claimed
release coordinates, and any mismatch is a refusal.

### `build.sourceRepository`

The second of verifying-artifacts' four comparisons — the canonical
source repository, guarding against an unofficial fork building
under the right identity. A template because the common case is
that a release's canonical source IS the repository under
verification; making it a policy field rather than an implicit
derivation keeps the comparison visible and lets an org whose
canonical source differs from its release repo say so. All four
comparisons are now named: builder identity (`trust.provenance`),
source repository (here), `buildType` and `externalParameters`
(`build.buildTypes`).

### `build.resourceUri`, `source.resourceUri`

Org conventions for the VSA's required `resourceUri`: a purl for
release verdicts, the SPDX download-location form for the source
track (the source form is a spec MUST in shape; the exact value is
the SCS's documented choice). Verified by exact match after
substitution.

`source.resourceUri` takes `{owner}` and `{repo}` only: a chain
belongs to a branch, not to a release, so its links are signed
before any tag exists and nothing that reads one has a tag to fill
in.

### `build.targetLevel`, `source.protectedBranches[].targetLevel`

What the org claims when every check passes, and what `stele
verify` requires a fetched VSA's `verifiedLevels` to contain. The
`SLSA_<TRACK>_LEVEL_<N>` syntax and the one-level-per-track rule
are spec, in code; which level is policy.

### `slsaRootsOfTrust` (optional)

The spec's own root-of-trust map, bounding what `stele verify` will
ACCEPT. Deliberately NOT read by `stele level`, which measures rather
than gates: a measurement handed the answer is a restatement of the
claim ([level.md](level.md)). Verifying-artifacts
step 1 is precise: a verifier holds a preconfigured map and then
**looks the level up**, defaulting to Build L1; verifying-source
step 1 says the same for the source track. A level is therefore
never derived from an artifact, and this section is where the org
says how far it vouches for each attester.

```json policy-fragment
"slsaRootsOfTrust": [
  {
    "attesterId": "https://github.com/acme/.github/.github/workflows/verify-release.yml",
    "maxLevels": ["SLSA_BUILD_LEVEL_3", "SLSA_SOURCE_LEVEL_3"]
  }
]
```

- `attesterId` — the provenance's `builder.id` or the summary's
  `verifier.id`. One role-neutral name because it is one field in
  two roles.
- `maxLevels` — at most one level per track. A level implies every
  level below it, so two entries for one track are a contradiction,
  not emphasis; the loader refuses them.

The spec keys this map on the PAIR (signer key identity, attester
id). Here the pair collapses to the attester id alone, because the
engine already asserts the tautology the pair exists to prevent: a
verdict's `verifier.id` must BE the identity whose certificate
signed it (the spec's step 4, `internal/verify/vsa.go`). Keying on
a value proven equal to the signing identity is keying on the
signing identity.

**Absent means the obligation does not exist** and no ceiling is
applied. Declared means the map is complete: an attester missing
from it is not vouched for, which on the build track is the spec's
L1 default and on the source track is undetermined, because the
spec states no default there and inventing one would be this tool
asserting a level nobody declared.

Refused at load: a `targetLevel` no declared attester reaches. That
policy is unsatisfiable by construction — every run would cap below
the demand — so the disagreement is in the file, not in the
evidence, and it is refused once rather than reported nightly.

### `build.runnerEnvironments`

The runner environments a release's provenance may carry: a
non-empty list of strings, each compared exactly as the signing
certificate writes its runner-environment extension and never
interpreted (stele#463). Which value a forge writes for a hosted
runner is that forge's vocabulary, so it is declared here, never
held in code: a GitHub-hosted build carries `github-hosted`, and a
policy that admits only hosted runners lists exactly that. A
certificate whose value is not in the list is refused, naming the
value and the list.

The stance is declared, never defaulted: the key is required
wherever `build` is declared. Absent, empty, or carrying an empty
entry each refuse at load — an empty entry would admit a
certificate that states no runner environment at all. It replaces
the boolean `denySelfHostedRunners`, which is now an unknown key: a
yes/no over a value held in code could not say which runner it
meant.

### `build.enrichment` (optional)

The build-enrichment obligation: which resolved dependencies a signed
enrichment claim must carry, and which it may. The org signs a
build-enrichment predicate beside every verdict — the toolbelt
lock every tool version and checksum derives from, base-image digests
for the majors a build actually instantiated, the released
repository's lockfiles at the attested source revision — computed
entirely in the verification control plane, because SLSA makes
`resolvedDependencies` completeness a SHOULD and requires L3
provenance fields to be control-plane generated. Until stele#86
nothing consumer-side read it, and a signed claim nobody reads is
decoration with a signature on it.

- `predicateType` — an org URI, so it lives here, like
  `trust.decision.predicateType` and
  `source.provenancePredicateType`. The predicate's SHAPE is code
  (`internal/enrichment`), typed to its documentation, and shared with
  the emitter: a policy cannot make an undocumented predicate
  verifiable, and two definitions of one predicate would be two
  answers. The shape this implementation reads is the neutral one
  (`policy` as a resource descriptor, `sourceRevision.uri`), which is
  a key-set change from what the org signed before it — so the URI's
  version segment moves with it, per
  [versioning.md](versioning.md#predicate-type-uris). Pre-bump
  attestations stay signed under the old URI as the accurate name of
  the old shape, and are simply not found: which releases owe a claim
  at all is the epoch's question, not this field's.
- `required` — names that must appear. Empty is refused at load: an
  obligation requiring nothing would let a claim resolving nothing
  pass, which is the decoration this section ends.
- `permitted` — names that may appear. May be absent, meaning the
  required names are the whole set.

`required` ∪ `permitted` is a **closed set**, the same stance
`build.buildTypes[].externalParameterKeys` takes: a claim naming
anything outside it is refused, because a signed FALSE dependency is
worse than an omitted one — the org has the finding history to prove
it (a boolean once emitted the entire pinned base-image set for every
declaring class, `FROM scratch` images included). A name appearing in
both lists refuses at load: it is one set, and a name is in it once.

**From when.** This section carries no epoch, deliberately: `verify vsa`
judges the one release it is pointed at, so a stranger verifying today's
release is owed the whole obligation. WHICH historical releases owe a
claim is the corpus walk's question, and it is answered where the corpus
is — `evidence.enrichmentFromVersion`, derived through the same
`owedFrom` the store-VSA and decision epochs use, and carried to the
engine on the evidence contract. The engine takes it as one nilable
demand rather than a flag or a second entry point: `verify.VSA` receives
an `EnrichmentDemand` that is nil when the obligation is not owed at
all, empty when only the universal names are owed (a stranger, or a
class declaring nothing extra), and non-empty when the release's
declared classes owe more — three states a boolean cannot carry, and a
shape in which "not owed" and "owed nothing extra" cannot be confused
(the absent-vs-zero discipline the decode types already keep).
Withholding is whole — a pre-epoch release carrying a malformed claim is
not quietly held to a standard the walk decided it does not owe.

**Where it is proven.** Inside `verify vsa`, not a mode of its own. A
mode a caller can decline is an obligation a caller can decline. It
costs no extra fetch — the attestation store returns the verdict and
the enrichment together, over the same subjects, under the same
identity — and it gives `verify vsa` a source revision a bare verdict
never carries, folded across subjects so disagreement refuses rather
than surviving.

**What it proves, and what it does not.** The leg proves the claim is
BOUND and COMPLETE: signed under the verdict identity at the
machinery pin, over the same subject, naming the declared resource
and source repository, carrying exactly the declared names with
well-formed digests. It never re-derives what those digests cover —
that needs the policy tree at the claimed pin, and a check that
re-runs the writer's derivation is the writer inverted, passing its
own exam. The `uri` on every entry is what makes the values checkable
by someone who trusts none of this.

**Not keyed by class here.** "Which dependencies for which evidence
class" needs a class, and `verify vsa` has none — a stranger cannot
supply one, so the CLI passes the empty demand and gets the whole
universal obligation. That half of the obligation is declared where the
class declaration already lives: the release's own evidence manifest,
read by `assert`, joined against the
`evidence.classes.<name>.enrichment` lists into a demand keyed PER
ARTIFACT — each artifact owing the names of the class the manifest says
built it, and an artifact whose class nothing states owing none of them
(stele#206). The extras extend only what is REQUIRED, never what is
allowed: every class name must already live inside this section's
`required` ∪ `permitted`, or class expectations and the closed set would
be two truths about one vocabulary. The document is refused at load
where the two disagree, and nowhere later: a policy at odds with itself
is never a finding pinned on a release that did nothing wrong. A class
that names extras while the policy declares no `build.enrichment` at all
is refused at use, before any subject is judged.

### `source.identity`

The per-repo reserved workflow SAN — the frozen root-of-trust
contract for chain links. A template because the convention is
structural across repos; the ref is pinned inside the template
(`@refs/heads/main`) because the identity contract includes it.
`{owner}` and `{repo}` only: a chain belongs to a branch, not to a
release, and an identity templated on a tag would be a different
signer for every release that reads the chain.

### `source.legacyIdentity` (optional)

The one identity a chain's links were signed under BEFORE
`source.identity` — a renamed emitter workflow, or a move from each
repository's own workflow to a shared signing workflow. Absent, every
link verifies under `source.identity` alone, exactly as before the key
existed.

```json policy-fragment source
"legacyIdentity": {
  "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-emit.yml@refs/heads/main",
  "until": "2026-11-17T12:00:00Z"
}
```

- `identity` (required inside the block) is a template under the
  same rules as `source.identity` (`{owner}` and `{repo}` only, since
  a chain belongs to a branch, not to a release), and must differ
  from it: a change to the same signer changes nothing.
- `until` (optional) is an RFC 3339 instant.

**The rule**, applied walking a chain from its genesis: a link
verifies under `source.identity`, or under `legacyIdentity.identity`
when both hold —

1. no earlier link in the chain verified under `source.identity`: the
   change happens once and never goes back;
2. `until` is absent, or the moment the transparency log observed the
   link's signing (the latest such observation, when there are
   several) is not after it.

A link under neither identity is refused exactly as an unknown
identity always was. A legacy link after a current one is refused
naming both revisions; a legacy link logged after `until` is refused
naming both instants. Both halves of a link, and its summary's
`verifier.id`, carry the one identity its provenance half was signed
under.

No per-repository boundary is declared. The chain itself shows where
the change happened, and the walk names the first link signed under
`source.identity` — once per chain, and only when a legacy link
precedes it — so a ledger can record it. Two shapes were rejected:
a per-repository cut-over revision in policy needs an edit per
repository at the moment each moves, and is wrong either way inside
that window; an unordered list of accepted identities would keep the
old identity verifying after the change, which is the weakness a move
exists to remove. Old links are never re-emitted under the new
identity: they are true records of who signed then.

The rule lives once, in the chain verifier (`internal/verify`).
Every reader of the source identity goes through it: the `verify`
chain walk, `assert chains` (which runs that walk), and `emit chain`'s
check of the link it extends — which, with a legacy identity
declared, classifies every link back to genesis so the order is
judged on the whole chain, not the tail alone. `level` reads no
source identity at all: it measures who signed and takes no
declaration.

### `source.provenancePredicateType`, `source.propertyPrefix`

The org's documented source-provenance predicate URI, and the claims
namespace. The chain-link note format (`ledgerPrev`, noteSha256 over
raw blob bytes, genesis exactly once, coverage and linkage as
independent walks) is a *documented format*
([chain-format](chain-format.md)) — it is data-model, and it lives in
code typed to the documentation, not in policy: a policy cannot make an
undocumented note format verifiable.

### `source.protectedBranches`

Each branch names itself, the notes ref its ledger lives in, the level
it targets, and — under `levels[]` — what establishes each level it
claims.

`name` is the branch without `refs/heads/`, slashes and all, and an
entry is that one ref: `release/1.x` is `refs/heads/release/1.x` and
never `refs/heads/hotfix/1.x`. Every mode that takes `--ref` finds its
entry by the whole ref and refuses one that no entry names.

The order of the entries matters in one place: a release tag's source
verdict is minted from the first declared branch that holds a link on
the tag's commit ([below](#the-source-verdict-for-a-release-tag)).

`notesRef` is where the branch's chain links are kept: one fully
qualified ref, no wildcard, and no two branches may share one. A notes
ref holds one note per commit, and one commit can be on two branches,
each of which owes it a link attesting its own controls. So a branch's
ledger is every link in its own ref and nothing else, and each branch
founds its own chain there. A second branch is one more entry:

```json
"protectedBranches": [
  {"name": "main", "notesRef": "refs/notes/chain/main", "targetLevel": "…", "levels": ["…"]},
  {"name": "release/1.x", "notesRef": "refs/notes/chain/release-1.x", "targetLevel": "…", "levels": ["…"]}
]
```

A branch whose links are already in git's default `refs/notes/commits`
names that ref and re-emits nothing.

The claims under `levels[]` are one entry per
level, carrying that level's `requiredProperties`. The claims hang
off the level rather than off the branch (#125) because WHICH level
an organization's controls establish is that organization's claim;
a tool that fixed requirements to rungs in code would make every
other shape unclaimable. A level the spec makes structurally
judgeable from evidence stele already holds needs no entry, and a
level with neither an entry nor a structural judgment is UNCLAIMED
— the policy said nothing, which is not the judge deciding nobody
could.

The target level is claimed only when every
required property appears in the link's `controls[].property`;
otherwise the link under-claims `underclaimLevel`. `since` times
are continuity starts and only move backwards with evidence.
The section descends from the first consumer's
`source-policies/default.json` and superseded it whole at the
cutover: the shadow diff asserted the two agreed, then the old file
was deleted — agreement was the proof bar, never the steady state.

### `source.claims`

Where the frozen control table lives, and the reason this section
exists: before this section, the property *names* lived here (on the
branch itself, before #125 moved them under `levels[]`) while the
rules that decide
whether each one is live lived in the first consumer's `claims.sh`
script and in prose in its source-track document. One vocabulary,
three places,
coupled only by a human reading all three. Declaring the matchers
beside the requirement makes them one document, and the load-time
cross-check below makes disagreement refuse rather than under-claim
silently.

An org convention throughout — every property name, every rule
parameter and every actor id below is the declaring org's own, and
none of it is in code.

The section is an obligation like every other: absent means the org
does not derive claims with this tool. Declared means each property
carries a scope and a matcher, validated strictly.

```json policy-fragment source
"claims": {
  "properties": [
    {
      "name": "ORG_SOURCE_HISTORY_PROTECTED",
      "scope": "branchRules",
      "match": { "$contains": [
        { "type": "deletion" },
        { "type": "non_fast_forward" },
        { "type": "required_linear_history" }
      ] }
    },
    {
      "name": "ORG_SOURCE_SIGNED",
      "scope": "branchRules",
      "match": { "$contains": [ { "type": "required_signatures" } ] }
    },
    {
      "name": "ORG_SOURCE_GATED",
      "scope": "branchRules",
      "match": { "$contains": [ {
        "type": "required_status_checks",
        "parameters": {
          "strict_required_status_checks_policy": true,
          "required_status_checks": { "$contains": [
            { "context": "ci / ci", "integration_id": 15368 }
          ] }
        }
      } ] }
    },
    {
      "name": "ORG_SOURCE_REVIEWED_THREADS",
      "scope": "branchRules",
      "match": { "$contains": [ {
        "type": "pull_request",
        "parameters": {
          "required_review_thread_resolution": true,
          "allowed_merge_methods": ["squash"]
        }
      } ] }
    },
    {
      "name": "ORG_SOURCE_TAG_IMMUTABLE",
      "scope": "tagRulesets",
      "match": { "$contains": [ {
        "conditions": { "ref_name": { "include": ["~ALL"], "exclude": [] } },
        "rules": { "$contains": [
          { "type": "update" }, { "type": "deletion" }, { "type": "non_fast_forward" }
        ] },
        "bypass_actors": []
      } ] }
    },
    {
      "name": "ORG_SOURCE_RELEASE_TAG_MINTED",
      "scope": "tagRulesets",
      "match": { "$contains": [ {
        "conditions": { "ref_name": { "include": ["refs/tags/v*"] } },
        "rules": { "$contains": [ { "type": "creation" } ] },
        "bypass_actors": [
          { "actor_id": 4534781, "actor_type": "Integration", "bypass_mode": "always" }
        ]
      } ] }
    },
    {
      "name": "ORG_SOURCE_DCO",
      "scope": "gatedTask",
      "requiresProperty": "ORG_SOURCE_GATED",
      "file": "mise/config.toml",
      "tablePath": ["tasks", "lint:dco"]
    },
    {
      "name": "ORG_SOURCE_CAPABILITY_BOUNDARY",
      "scope": "gatedTask",
      "requiresProperty": "ORG_SOURCE_GATED",
      "file": "mise/config.toml",
      "tablePath": ["tasks", "lint:capability-boundary"]
    }
  ]
}
```

#### Matching by content, never by name

Ground truth is the forge's rules API at emission time, never
configuration intent, and every property is matched by the
parameters that make the control what it is. A renamed ruleset still
enforces; a gutted one still carries the name. No matcher may
reference a ruleset's name or id, and the schema gives it nowhere to
put one.

#### The match language

A matcher is a JSON value, matched against a candidate value by four
rules and nothing else:

- **object** — the candidate must be an object, and every key in the
  matcher must be present in it and match recursively. A *subset*:
  fields the matcher does not name are not examined.
- **array** — the candidate must be an array of the same length,
  matched elementwise in order. *Exact*. This is where two of the
  controls actually live: `"bypass_actors": []` means **nobody
  bypasses**, and `"allowed_merge_methods": ["squash"]` means
  **squash and nothing else**. A subset reading of those would claim
  a control the org does not have.
- **scalar** — equality on the decoded JSON value.
- **`{"$contains": [...]}`** — the one escape: the candidate must be
  an array, and for *each* matcher in the list some element of it
  must match. This is "at least these", and it is what every
  property's top-level matcher uses, since a property asks whether
  the rules the org requires are among the rules that are live.

`$contains` is reserved vocabulary: an object carrying it may carry
nothing else, refused at load otherwise. A forge that one day serves
a field literally named `$contains` would be unmatchable; the
alternative is a general query language, and this is the
`build.buildTypes.externalParameterKeys` trade made again —
expressive enough for the table the org froze, too small to express
nonsense.

#### Scopes

- **`branchRules`** — the effective rules for the branch being
  claimed, as the forge computes them (all contributing rulesets
  already merged). The matcher runs against that whole array.
- **`tagRulesets`** — each active tag ruleset, fetched in full.
  Effective per-ref rules exist only for branches, so tag properties
  are matched against ruleset *content*: conditions, rules and
  bypass actors together.
- **`gatedTask`** — a control the org enforces inside its own gate
  rather than through a forge rule. Claimable exactly when the named
  property is claimed (`requiresProperty`, which must name a
  rules-scoped property in this same table — one level, no chains,
  validated at load) and the declared TOML table path exists in the
  declared file of the machinery tree this run resolved. `tablePath`
  is
  a path, not a pattern: the file is parsed, never grepped, so a
  legitimately different spelling of the same table cannot
  under-claim.

#### Evidence is the matcher's witness

Each claim carries evidence, and the engine derives it: the matched
elements restricted to exactly the paths the matcher examined,
recorded as it traverses. Nothing that decided the claim is omitted
and nothing that did not is carried. A policy-declared projection
would be a second place to be wrong about what the claim rests on —
and one that omitted a deciding field would turn the evidence into
decoration. Evidence is therefore not in the schema at all.

#### Absence, blindness and failure are three outcomes

A property whose rule is not live is simply absent from the claim
set, which is how a lapse under-claims and resets its own clock by
construction. That is the *only* thing absence may mean, so the two
ways of not-knowing are refusals, and the second one derives from
this section rather than from any fact about a particular org:

- **failure** — the read errored, or a listed ruleset's detail was
  unreadable. Refused: claiming from a blind read asserts controls
  nobody checked.
- **blindness** — a scope some declared property matches against
  came back empty. Declaring a property against a scope *is* the
  statement that the scope is populated, so an empty read there is
  the credential proving its own incapability, not an absent
  control. Refused. A scope no property names is never read at all.

#### Load-time cross-check

Every `protectedBranches[].levels[].requiredProperties[].name` must be
declared here. A required property with no matcher can never be claimed,
so the branch could never reach its target level — today that is a
silent permanent under-claim discoverable only by reading a policy and a
shell script together; here it refuses at load. The converse is allowed:
a property may be claimed without being required, since claiming more
than the target needs is honest.

### `source.protectedBranches[].levels[].requiredProperties[].evaluator` (optional)

Names the built-in that **proves** this property from evidence
anyone holds, rather than accepting the SCS's signed claim at face
value. Absent, the property is accepted as attested — which is what
SLSA Source L3 asks for, since the requirement is that the control
be *recorded in a contemporaneous attestation*.

The vocabulary is closed and lives in `internal/level`
([level.md](level.md)): `linear-history`, `conventional-history`.
A name outside it is refused at use rather than ignored — a typo
that silently proved nothing would leave the property reading as
checked.

The asymmetry this buys is the point: a claim an evaluator
**refutes** is a finding, not a quieter level. A signed statement
contradicted by the evidence it describes is a defect in the
evidence, not a smaller amount of it.

This is deliberately validated in the judge and not here: the
vocabulary belongs to `internal/level`, and a policy package that
imported its own consumer to check a string would be a cycle.

### `source.healedContinuity`

The org's documented deviation handling: a healed (late) link may
still claim the target level iff every contributing ruleset's
`updated_at` predates the revision's `commitTime`. `true` accepts
that continuity argument; `false` caps healed links at
`underclaimLevel`. Consumers gating on strict contemporaneity
already have `repaired` in the predicate; this knob is the
verifier's own stance.

### `source.protectedBranches[].legacyLeaves` (optional)

Named, bounded exceptions: links in this branch's ledger, unreachable
from its tail, that are accepted as known history rather than refused.
Each entry names repository, revision and reason. The revision is the
full 40-hex identifier, abbreviations refused: an exception to a
cryptographic walk is itself named cryptographically. A leaf is stated
inside the entry of the branch whose ledger holds it, and says nothing
about any other branch.

An entry may not outlive what it excuses. The branch's walk of that
repository refuses it as **stale** when the ledger carries no link on
the revision, or when the ledger walk reached the link after all: left
in place, it would excuse whatever came to sit there next.

## The evidence section

What a release publishes, as committed data: which evidence classes
exist, what assets each requires, and when each obligation began.
Optional; every mode that needs it refuses by name when it is
undeclared.

```json policy-fragment
"evidence": {
  "sbomSuffix": ".spdx.json",
  "checksums": "checksums.txt",
  "umbrellaBundle": "attestations.intoto.jsonl",
  "manifestAsset": "evidence-manifest.json",
  "storeVsaFromVersion": "1.13.0",
  "publishWorkflows": ["publish", "self-publish"],
  "publish": {
    "stubPath": ".github/workflows/publish.yml",
    "stubUses": "monumental-archive/.github/",
    "selfStubPath": ".github/workflows/self-publish.yml"
  },
  "classes": {
    "rust-crate": {
      "bundles": ["attestations-crates.intoto.jsonl"],
      "legacyVsaBundles": ["attestations-vsa-crates.intoto.jsonl"]
    },
    "oci-image": { "bundles": ["attestations-image.intoto.jsonl"] },
    "pgrx-extension": {
      "bundles": ["attestations-extensions.intoto.jsonl"],
      "assetPrefixes": [
        { "prefix": "attestations-extimg-pg" },
        { "prefix": "sbom-pgrx-", "owedFrom": "1.42.0" }
      ],
      "enrichment": ["pgrx-base-images", "pgrx-base"],
      "subjects": {
        "kind": "files",
        "entry": "^(?P<major>\\d+)-(?P<arch>[a-z0-9_]+)$",
        "unit": "cell",
        "extension": ".tar.gz",
        "label": "${major}",
        "assets": [
          {
            "noun": "tarball",
            "of": "pg${major}/${arch}",
            "suffix": "-pg${major}-linux-${arch}.tar.gz"
          }
        ]
      }
    }
  }
}
```

- `classes` — each class the org publishes, with the bundle assets it
  requires. `legacyVsaBundles` are additionally required only BEFORE
  the store-VSA epoch; `assetPrefixes` are non-bundle assets required
  by prefix match on the release's asset names. An empty class is a
  validation error: it would assert nothing.

- `classes.<name>.assetPrefixes[].owedFrom` — the machinery version
  (inclusive) from which that one obligation holds, through the same
  shared epoch semantics as every top-level `*FromVersion` field
  (stele#128). Class obligations apply to every release of the class,
  and an asset the machinery only began publishing at some release
  (the per-artifact SBOM inventories, .github#529) would otherwise
  red all of history. The epoch rides on the entry because each
  obligation comes online at its own machinery release. Absent means
  always owed — the correct default for fresh adopters. Declared, it
  is measured at cutover: the first machinery version that publishes
  the asset. Prefixes within a class form a set; an empty prefix or
  an unparsable `owedFrom` refuses at load.

- `classes.<name>.assetPrefixes[].planned` — declares that one
  obligation's fulfillment channel: the document is derived from a
  build-leg inventory plan, so `assert plans` demands, BEFORE
  anything ships, that some plan names a document under this prefix
  (see [The inventory plan](#the-inventory-plan)). Declared, never
  inferred from the prefix's spelling — which obligations plans
  fulfil is an org fact, and one class can owe both a planned
  inventory and an unplanned attestation asset (the `pgrx-extension`
  shape). Absent means the obligation is judged only by the
  post-publish evidence walk.

  The declaration has a second consumer (stele#158): a planned document
  is one the release decision is borne per, so the evidence walk hands
  the verify engine the assets these obligations claim as the decision's
  denominator — one decision per planned inventory, and none for the
  per-release view. The epoch answers for history by construction: a
  release whose classes owed no planned prefix at its machinery version
  planned nothing, and keeps the whole-release decision invariant it was
  published under ([`trust.decision`](#trustdecision-optional)).

- `classes.<name>.enrichment` — dependency names a release declaring
  this class owes its build-enrichment claim ON TOP of
  `build.enrichment`'s universal `required` set (stele#122): a
  `pgrx-extension` release must claim its base images, a `go-binary`
  release owes nothing extra, and subject shape cannot decide this —
  only the declaration from the class that ran the matrix can. The
  full-depth walk hands the engine a demand keyed PER ARTIFACT, each
  artifact owing the names of the class the release's evidence manifest
  says built it, sorted so what one artifact owes has one spelling
  (stele#206). A release's classes are a set of what it SHIPPED, not a
  property of every artifact in it: holding each artifact to the whole
  set asks a binary to answer for a database extension's build. Where
  the manifest cannot attribute — a schema below the class split, or no
  manifest at all — the artifact owes its class-independent obligations
  IN FULL and nothing class-specific, and every excused name is named in
  the walk's output. Never the reverse: an unknowable class owes nothing
  extra, because a judge that guesses upward invents an obligation the
  evidence never carried. Where the manifest COULD attribute and did
  not, the walk reds `manifest:attribution` and the artifact stays held
  to the whole declared set — omission must not buy the leniency that
  only structural silence earns. Every name must already live inside
  [`build.enrichment`](#buildenrichment-optional)'s `required` ∪
  `permitted` — one vocabulary, no second truth — and the document is
  refused at load where they disagree.

- `classes.<name>.inventory` (optional) — what a release of this class
  owes as inventory (stele#396): an engine-owned `kind` and exactly
  that kind's parameters, flat on the declaration. The kinds are code,
  each a judgment the derive leg computes; the parameters are the
  adopter's. An unknown kind, a missing parameter, and a parameter the
  kind does not read are each refused at load, by name, as the
  `baseImages` mechanisms are.

  | kind | the release's inventory | parameters |
  | --- | --- | --- |
  | `binaries` | read out of the class's shipped binaries | none |
  | `none` | the class adds none of its own | none |
  | `planned` | derived from the plan the class's build leg emits | none |
  | `crates` | planned; stele writes the plan from the leg's packaged crates | `artifactSuffix` |
  | `variants` | planned; stele writes the plan for one crate built once per variant | `artifact`, `features`, `noDefaultFeatures` |

  A `binaries` or `none` class declaring planned prefixes is refused
  (it owes no plan). A `crates` or `variants` class must declare
  exactly one planned prefix: its documents are named under it.
  `artifactSuffix` names a source crate's artifact apart from a
  binary built out of it (`<crate><artifactSuffix>`). The `artifact`
  template names `{package}` and `{variant}`, both of them required;
  each `features` entry may name `{variant}`. In either, a placeholder
  outside that vocabulary is refused at load. `noDefaultFeatures` is
  declared, never defaulted. For example:

  ```json
  "inventory": {
    "kind": "variants",
    "artifact": "{package}-pg{variant}",
    "features": ["pg{variant}"],
    "noDefaultFeatures": true
  }
  ```

  Absent, the class declares no inventory role, and `derive
  inventories` or `derive inventory-plan` refuses the class by name
  when it runs.

- `classes.<name>.subjects` — what one planned build leg of this
  class leaves behind: the shape `stele derive subjects` judges
  ([subjects.md](subjects.md), stele#442). Optional; a class without
  it has no subject manifest, and `derive subjects` refuses it by
  name. Which classes exist and how their assets are named are
  packaging conventions, so they are declared here, never written in
  the engine. As with `baseImages`, the KINDS are the engine's,
  because each names a judgment it computes, and the parameters are
  yours:

  - `kind: "files"` — each leg leaves files in a directory. `entry`,
    `unit`, `extension`, `label` and `assets`, each a non-empty list
    entry of `noun`, `suffix` and optionally `of`. Every planned
    asset must be present exactly once, matched by `suffix`; every
    file carrying `extension` must be claimed by a leg. Each asset's
    `suffix` must end in `extension`, or the listing could never see
    it.
  - `kind: "registry"` — each leg pushed an image and left one file
    recording the digest, in a declared `form`, which the engine
    owns like the kind. `form: "document"` takes `entry`, `unit`,
    `extension` and `legField`: one JSON document per leg carrying
    exactly `legField`, `image`, `tag` and `digest`, all non-empty
    strings, so `legField` may not be one of the other three.
    `form: "bare-digest"` takes `entry`, `unit` and optionally
    `extension`: one file per leg holding one `sha256:<hex>` digest,
    the leg being the file's name less `extension` (absent, every
    non-hidden file is read). A bare digest names no image, so it
    has no subject lines; `derive subjects` refuses it by name. An
    unknown `form` refuses at load by name, and each form takes
    exactly its own parameters.

  `entry` is the pattern a planned leg must match, anchored at both
  ends (`^…$`) — unanchored, an entry merely containing a match would
  pass. `label`, `of` and `suffix` are templates whose placeholders
  are `${name}` or `$name` over `entry`'s NAMED groups and nothing
  else; `$$` is a literal dollar. A placeholder naming an undefined
  group, a group by position, or nothing at all is refused at load,
  because the expansion would silently drop that segment and match
  names the plan never meant. `unit` and `noun`/`of` are the
  refusals' words: `the plan names no <unit>s`, `expected exactly
  one <noun> for <of>` (`of` absent: the entry as planned); the first
  asset's `noun` names an unplanned file. An entry the pattern
  refuses is reported with the pattern itself, `planned <unit> "x"
  does not match <entry>` — never a prose restatement that could
  disagree with it. An unknown `kind` refuses at load by name, and a
  kind takes exactly its own parameters: one it needs and you omit,
  and one it does not read, each refuse.

- `classes.<name>.declares` — what requesting this class declares
  beyond itself, as `stele derive classes` applies it (stele#403).
  Optional, a list, on the class that triggers it. A release requests
  classes by name; which classes its evidence then DECLARES can
  differ, and the difference is yours to state. The kinds are the
  engine's:

  - `kind: "instead"` — when the request input named by `when` is
    given (non-empty), the class is declared as `class` in its place;
    otherwise as itself.
  - `kind: "after"` — `class` is declared immediately after this one;
    with `when`, only when that input is given.

  `class` must be declared here and must declare nothing itself:
  expansion is one pass, never a chain. `output` optionally names a
  key `derive classes` prints — the target when the expansion fired,
  empty otherwise — and one key belongs to one expansion. An input a
  request gives must be some expansion's `when`, and at least one
  class declaring it must be requested, or it would build nothing.
  Two `instead` expansions of one class that both apply refuse.

- `classes.<name>.requestable` — `false` for a class a release never
  names: only another class's expansion declares it, and requesting
  it refuses by name. Absent is requestable.

- `umbrellaBundle` — when a release requires exactly one bundle, that
  bundle may truthfully take the umbrella name instead.

- `storeVsaFromVersion` — the machinery version (inclusive) from
  which verdicts are store-resident. Absent means store-resident
  always. An unparsable pin on a release fails TOWARD the store
  obligation. The **machinery version** — defined once here, used by
  every epoch field — is the version of the shared release machinery
  a release pinned at its tag: the version comment beside the
  job-level call the declared publish stub makes into the machinery
  (`publish`, below). A repository carrying its own machinery calls
  it locally, with no pin comment, so its machinery version is its
  own tag. The
  pre-#79 names `storeVsaFromCanon`/`decisionFromCanon` are not
  understood at all: a pre-rename policy is schema 1 and the version
  gate refuses it as a version mismatch before strict decoding runs
  (stele#107; the rule is [docs/versioning.md](versioning.md)). One
  field, one name — no alias, no pointer, no shim (pre-v1,
  correctness wins every tie).

- `decisionFromVersion` — the machinery version (inclusive) from
  which a release owes a VERIFIABLE release decision; the full-depth
  leg runs pre-epoch releases through the provenance half alone
  (grandfathered history proves what it can). Same semantics as
  `storeVsaFromVersion`: absent means always, an unparsable pin
  fails strict. Measured for the first conforming org at 1.23.1 —
  the boundary release below which no decision verifies, exactly.

- `enrichmentFromVersion` — the machinery version (inclusive) from which
  a release owes a build-enrichment claim (stele#109). Same semantics as
  its two siblings — the three share one definition in code, so a fourth
  epoch cannot drift from the first three. The epoch lives here and not
  in `build.enrichment` by design: verify judges the single release it
  is pointed at and stays epoch-free; whether HISTORY owes an obligation
  is the corpus walk's question, and the corpus walk is assert's — which
  already derives the machinery version this field is compared against.
  Absent means always; declare it with `build.enrichment`, or the corpus
  walk turns red on every release that predates the mechanism.

- `manifestSchemaFromVersion` — the machinery version (inclusive)
  from which a release owes an evidence manifest at the schema this
  build writes (stele#185). Same semantics again, one more time from
  the one definition — and the only epoch that governs a *document's
  own format* rather than an obligation it carries. Below it, a
  manifest written under an older schema is read for exactly what
  that schema promised and named in the report as what it is; at it
  and above, the same document is a present-tense defect and
  refuses. **Absent means every manifest owes the current schema** —
  correct for an adopter with no history, and the reason an org that
  has already published older manifests must declare the version its
  machinery moved at. A published manifest is an immutable release
  asset attested by digest at its tag, so it cannot be re-emitted the
  way a mutable note can; the epoch is how history stays readable
  without a dual-version reader.

- `sourceVerdictFromVersion` — the machinery version (inclusive) from
  which a tagged release owes a **source verdict** for its tag
  (stele#391; the verdict is specified under [the tags
  section](#the-source-verdict-for-a-release-tag)). Same semantics as
  its siblings, from the same one definition, with one difference that
  follows from what the verdict binds: **absent means none is owed and
  none is emitted**, because the verdict binds a signed tag, and an
  adopter who declares no `tags` section signs none. Declaring this
  field without a `tags` section is refused at load — an obligation
  nothing could ever meet. Like `enrichmentFromVersion`, the epoch lives
  here and not beside the identity that signs: the single-release read
  stays epoch-free, and whether a release owes the verdict is the corpus
  walk's question. A release owes it when its machinery version is at or
  past the epoch AND the `tags` section says its repository signs that
  tag (a signing epoch, not `pending`, at or before the tag): a tag
  nobody signs cannot be bound, so a repository declared unsigned owes
  none.

- `sourceVerdictBundle` — the release asset the source verdict is
  published as, a plain name like `checksums`. Declared with
  `sourceVerdictFromVersion` or not at all; either one alone, or an
  empty name, is refused at load. A release asset rather than an
  attestation-store entry: the verdict's subject is a commit, and the
  store is addressed by sha256 subject only. The walk requires it
  like any named asset — a release owing it without it is a finding
  under the asset's name — and `--depth full` also runs it through
  the single-release read, the same depth split as the release
  decision: presence asks that it exists, full depth that it
  verifies (finding `<asset>:deep`). Attaching it is the publishing
  workflow's step, not this tool's.

- `evidenceSuffixes` — extra asset-name suffixes marking a checksum
  entry as an evidence DOCUMENT rather than an artifact (an org's
  per-release VEX documents, for one). Documents are excluded from
  the full-depth provenance subject set — a document about the
  release is not a subject of its build; a bundle cannot vouch for
  itself. The policy-known documents (bundles, the umbrella, the
  contract manifest, prefixed assets) are always excluded; this field
  covers what only the org can name.

- `publishWorkflows` — the workflows whose failure can burn a release.
  Absent means ANY failed run on the tag counts, which is too broad:
  one flaky unrelated workflow would excuse a genuinely missing
  verdict, and the burned category must never become a mute button.
  Declare them.

- `publish` — the release workflow, declared (stele#448): which file a
  release is published through, never a name this engine assumes. The
  names mean what `continuous` gives them. `stubPath` is the caller's
  publish workflow, read at the release tag; `stubUses` is the
  `owner/repo/` prefix (and any path prefix after it) of the shared
  workflow that stub must call — the machinery. `selfStubPath`,
  optional, is the caller stub of a repository whose `stubPath` file is
  itself the reusable workflow: the machinery repository's own releases,
  which call it locally. A release's signing pins are derived from this
  declaration ([Verification depth](#verification-depth)), and the
  workflow contract adapter reads the same stubs for releases that
  predate the evidence manifest. Absent, neither can run: a release's
  pins are refused by name unless the provenance signer identity is
  templated (the self-attesting case needs no stub), and the adapter
  speaks for no release.

## `population`

Which repositories bear evidence, and on which SLSA tracks. Optional,
at the ROOT rather than inside a section, because EVERY target
enumerates through it — a population declared inside one walk's
section would be a second population for the other five.

**Absent means the default predicate**: archived repositories and
forks are out, everything the listing shows is in, on every track.
That is what a uniform organisation needs and what a stranger gets
with no configuration at all.

```json policy-fragment
"population": {
  "coverage": { "visibility": ["public"] },
  "repositories": [
    { "repo": ".github" },
    { "repo": "signer", "tracks": ["source"],
      "reason": "publishes no releases; it is the signing workflow repository" },
    { "repo": "www", "tracks": [],
      "reason": "the product site; it bears no evidence" },
    { "repo": "vault", "visibility": "private" },
    { "repo": "db", "surfaces": [
        { "kind": "continuous-digest",
          "registry": "ghcr.io/acme/db",
          "tag": "latest",
          "identity": "^https://github\\.com/acme/signer/\\.github/workflows/sign\\.yml@" }
      ] }
  ]
}
```

- `coverage.visibility` — the repository visibilities this
  organisation's enumeration can see, spelled as the forge spells them
  and compared as written. **Absent means the enumeration covers
  everything**, which is what a credential over the whole organisation
  has. The values are never judged: what a visibility IS belongs to
  the platform, and a tool holding a vocabulary of them would refuse
  an adopter whose forge names them differently.
- `repo` — the bare repository name within the population's owner.
  The owner is the population's, named once at the command line.
- `visibility` — what this repository is, in the same spelling. Read
  against `coverage` and nowhere else; absent means inside whatever
  the enumeration covers. No reason is required, because it narrows
  nothing: a repository outside the coverage still owes everything it
  owed, and a run says so by reporting it **unexercised** rather than
  by leaving it out.
- `tracks` — the tracks this repository bears evidence on, spelled
  `build`, `source`, `dependency`. **Absent means every track,
  present and future** — the ordinary case, and the one that needs no
  words. An empty list means none of them. A name that is no track
  this release judges is REFUSED at load: `tracks` is stated
  positively, so a typo would otherwise narrow a population silently,
  and a repository must only ever leave a walk's sight by a statement
  that parsed.
- `reason` — why the membership is narrower than everything.
  Required whenever `tracks` is present. A narrowing nobody wrote a
  reason for is indistinguishable from a mistake, and this is the one
  field that tells a later reader which it was.
- `surfaces` — where this repository publishes. See below; read by
  `stele level` alone, and by nothing that decides membership.

### Where a repository publishes

`surfaces` is the third fact a roster row carries, and it is neither
of the other two. Membership says whether a repository is asked;
`visibility` says whether the enumeration could have shown it; a
surface says WHERE to go and look once it has been asked.

It exists because the engine had encoded the answer as a constant.
Every Dependency-track detector judged a RELEASE, so a repository
publishing rolling digests instead of releases was permanently
Unevaluated on that track no matter what its publish path enforced —
each answer correct about what it had looked at, and what it had
looked at was the release surface, hard-coded as the only surface a
publish can have. Which surfaces a repository publishes on is a fact
about that repository.

**Absent means the release surface alone**, which is what an adopter
cutting releases has and what a stranger gets with no configuration.
An EMPTY list is legal and means something different: this repository
publishes on no surface this engine can read. That is not silence —
the dependency rung comes back unevaluated naming what was sought —
which is why, unlike a `tracks` narrowing, it needs no written reason.

Plurality is the adopter's. A row may declare one surface, both, two
of one kind at two registries, or none. What this engine owns is the
set of surface KINDS, because each names a place the gather knows how
to look; how many a row declares, and with which parameters, is
policy.

| kind | parameters | what is read |
| --- | --- | --- |
| `release` | none | the newest release, the artifacts its digest manifest names, and the inventories and decisions published beside them as assets |
| `continuous-digest` | `registry`, `tag`, `identity` | what the rolling tag names now, and the inventories and decisions attested over those digests |

- `kind` — required. A kind this release cannot look at is REFUSED at
  load, by name: a key that loaded and computed nothing would read as
  a surface nobody publishes on. The vocabulary is open upward — a
  surface this release does not yet read is absent from it, never
  refused as a concept.
- `registry` — the image repository the rolling tag lives in, without
  a tag or digest. The tag is resolved AT THE REGISTRY rather than at
  a platform's package API, so a surface declaring a registry is
  readable at any registry, a stranger's included.
- `tag` — the rolling tag the publish moves.
- `identity` — a regular expression over the signing certificate's
  subject alternative name: whose attestations are this surface's
  evidence. A pattern rather than a literal because a workflow
  identity carries the ref it ran at, which moves every publish.

A parameter the declared kind does not read is refused as firmly as
one it needs, and a surface declared twice with identical parameters
is refused as one place looked at twice.

**No declaration reaches a verdict.** A surface decides where the
judge looks and can do nothing else: `internal/level` receives
evidence and never a policy, so a pattern pointed at the wrong
publisher yields "looked there, found nothing" — unevaluated, which
is a statement about the run's sight and never a level. Nor can a
declaration lift one: an attestation still has to CARRY an inventory
or a decision to establish anything, and the declaration only says
whose bundles are read.

### What the enumeration covers

The roster is reconciled against the forge's listing in both
directions, and the refusal it produces is right in general: **an
unseen repository is unchecked, not clean**, and softening it would
let a genuinely deleted repository read as fine.

What that rule cannot say on its own is that the listing it was handed
was PARTIAL BY PERMISSION — a different fact from a complete listing
that is missing something, and one every reconciliation is otherwise
one revoked scope away from reporting as the other. `coverage` is that
statement, and it moves exactly one case:

| the listing | the declaration | outcome |
| --- | --- | --- |
| shows it | does not name it | **refuses** — the onboarding signal, working |
| does not show it | names it, inside the coverage | **refuses** — deleted is still deleted |
| does not show it | names it, outside the coverage | **unexercised** |
| shows it | names it | reconciled, whatever the coverage said |

An **unexercised** member is named, counted against the declared
population, and never judged — so a walk that covered less than the
population cannot seal as though it covered all of it. It is not
clean and it is not divergence: it is a check that could not look.

The `assert` targets refuse to start over such a population rather
than measuring what they can see. Each of them seals a population
sized by what it measured — the subjects a release published, the tags
an epoch covers, the workflow files a tree holds — so a shorter
subject list would arrive with nowhere to record that it was shorter.
The repositories are named in the refusal. `stele level` reports them
instead, because a board has a cell to leave standing and a fold to
size honestly.

### Which door a target opens

A walk enumerates by the QUESTION IT ASKS, and which question each
target asks is a fact about the mechanism, not about any organisation.

A target measuring evidence asks a **track** question, and reads that
track's bearers: the evidence walk measures `build`; chains and tags
measure `source`; blast-radius (and `derive vex-subjects`, which
sweeps the same SBOMs) measures `dependency`. A repository declared
outside the track is invisible to it — not measured, not counted, not
a finding.

A target measuring something every repository has whatever it
publishes asks **no track question at all**, and reads the roster:
every entry in this section, in listing order. `assert permissions`
and `assert signer-certificates` are those targets today. The
caller/callee join reads workflow files, computes a requirement and
compares it against a grant; it makes no claim about any release and
consumes no attestation, so no track scopes it. A signer certificate
is reconciled against the run that minted it, and a signing workflow
signs for every track — a build's provenance, a source record, a VEX
document — so the question is whether the run's repository is the
population's at all.

**Listing a repository here therefore means its workflow grants are
audited, even when the same entry excludes it from every evidence
track.** A repository that publishes nothing still has callers that
die as `startup_failure` at the next pin bump, and an organisation
must be able to say *this repository bears no build evidence* without
also saying *do not audit its workflow grants* (stele#181).

### Exclusions are not exceptions

The two vocabularies mean opposite things and the schema keeps them
apart on purpose. An **exclusion** here says a repository owes no
EVIDENCE: on the tracks it names it produces no member, no finding,
no stale entry, no count and no board cell — silence, because there
is nothing to say. It narrows evidence and evidence only; a target
that consumes none reads the roster past it. An **exception**
(`chains.exceptions`, the debt file) says a repository owes something
it has not got: dated, removal-conditioned, and loud until resolved.
There is no way to spell the second in this section, which is what
keeps "outside the scope" from decaying into "behind on the work".

An exclusion is also not an excuse. It decides who is ASKED, never
what the answer is — a repository that is in the population is judged
on the evidence and nothing a policy says can lift its verdict.

### The roster is closed

Declaring this section replaces the default predicate's open listing
with a roster, and a roster is reconciled against the listing in both
directions, **by name**:

- a repository the listing shows that the roster does not account for
  refuses the run — that is the onboarding signal working, not a
  defect to swallow;
- a repository the roster names that the listing does not show
  refuses the run — either a credential that cannot see it or a
  roster nobody updated when it was archived or deleted, and an
  unseen repository is unchecked, never clean.

A count cannot say which repository went missing, and the repository
that went missing is the whole finding. The declared population's
cardinality IS the expectation — nothing declares a total beside it,
because a derived number typed a second time is a number that drifts.

A roster entry OVERRIDES the default predicate for its repository, so
an organisation that keeps auditing a repository it archived says so
by naming it, and needs no change to this tool to do it.

Pointing a walk at a track the policy declares nobody in is a
contradiction, and it is refused by name rather than answered: a
walk with nothing to judge would otherwise seal `CANNOT_JUDGE` with
no cause, which reads exactly like a credential that could not look.
A listing that merely came back EMPTY is the opposite case and stays
`CANNOT_JUDGE` with the population at zero — an outage is not a usage
error. A target that reads the roster has no such contradiction to
report: it named no track, so there is none to be empty of, and an
empty roster is the outage case alone.

Single-repository runs (`--repo owner/name`) read the roster only
where it names that repository. A closed roster scopes an
organisation's listing; it has no standing to veto a target a caller
named explicitly, which is what lets the same walk point at a
repository the roster never heard of.

## `debtFile`

Where the humans keep their written-down defects (format below). It
sits at the ROOT of the policy, not inside a section, because EVERY
target reads it: excusability is a property of judgment, not of one
walk, and a defect the tag audit finds is no less writable-down than
one the evidence walk finds. Optional — an org that declares no file
has declared no exceptions, and every finding stands.

## The store-resident halves

Two optional sections cover artifacts that have no release to hang
evidence off, so the attestation store is the only durable record — and
for both, presence is not enough: the bundle must VERIFY under a pinned
identity, which is why declaring `continuous` or any base-image scope
requires TRUST MATERIAL for the run. The material is not one flag:
`--trusted-root PATH` names the document, and absent the flag the run
resolves it through TUF — a live fetch from the Sigstore public-good
instance, anchored by the root pinned in this binary. Both are origins
on the one ladder `trust.PlanRoot` decides from the invocation alone
(`docs/trusted-root.md`, `internal/trust`); there is no third, and no
fallback between them. What is refused is a run that holds no material
at all — never a silent skip, because the whole point is that nobody
else checks these artifacts.

```json policy-fragment evidence
"continuous": {
  "stubPath": ".github/workflows/continuous.yml",
  "stubUses": "monumental-archive/.github/",
  "registry": "ghcr.io",
  "tag": "latest",
  "signerPinPattern": "monumental-archive/signer/.github/workflows/sign\\.yml@([0-9a-f]{40})"
},
"baseImages": {
  "scopes": [
    {
      "name": "pgrx-bases",
      "mechanism": "pin-file",
      "pinFile": "docker/pgrx-base-images.toml",
      "attestorRepo": ".github",
      "attestorIdentity": "https://github.com/monumental-archive/.github/.github/workflows/base-attest.yml@refs/heads/main",
      "predicateType": "https://monumental-archive.github.io/attestations/base-image-approval/v1"
    },
    {
      "name": "org-bases",
      "mechanism": "provenance-verified",
      "fromFile": "Dockerfile",
      "registryPrefix": "ghcr.io/monumental-archive/",
      "pinPattern": "^ghcr\\.io/monumental-archive/(?P<repo>[a-z0-9-]+):(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^@]*@sha256:[0-9a-f]{64}$",
      "identity": "https://github.com/monumental-archive/${repo}/.github/workflows/publish.yml@refs/tags/v${version}",
      "predicateType": "https://slsa.dev/provenance/v1"
    }
  ]
}
```

**continuous** — a repo whose `stubPath` calls `stubUses` publishes
rolling digests. The image under `tag` must carry an attestation
verifying under `trust.provenance.signerWorkflow`'s identity at a pin
that `signerPinPattern` (capture group 1) finds. The signer is not
restated here: a rolling image's provenance is build provenance, and its
signer is the one `verify` holds a release's images to. Identity and pin
travel together as one candidate: a workflow reached through a
commit-pinned `uses:` carries that commit as its certificate SAN ref AND
as the signer digest, so checking one without the other checks half the
binding.

The pin is DERIVED, never a policy literal — and derived from the
CONSUMING CHAIN, which is two hops: the stub's own `uses:` names the
shared reusable workflow at a commit, and THAT released tree names the
signer pin. Both hops are the same release, so the declared identity
and the signing surface move together; a signer bump on the shared
repository's main declares nothing until a release carrying it is
pinned by the consumer, which is exactly when artifacts start being
signed under it. Reading the consumer's own workflows instead is
wrong twice over: it is not the tree that signs, and any unrelated
workflow there naming the signer becomes the declared identity.
Multiple pins in the released tree are all declared, and the artifact
must verify under one of them.

Four things fail closed, each its own finding: a stub that publishes
but has no image under the tag, a stub declaring no commit-pinned
call (there is no released tree to derive from), a released tree that
is unreadable at its pin or declares no signer pin (the identity
cannot be derived, so the image cannot be vouched for), and an
attestation that refuses.

**baseImages** — a list of `scopes`, each a `name`, a `mechanism`,
and that mechanism's parameters, and a list of `upstream` entries
(below); a section declaring neither approves nothing and is refused.
There is more than one
way to approve a base image, and how many an org uses is the org's
fact: declare one scope, several, or several of the same kind. Names
form a set, because a finding names the scope that demanded it.

The MECHANISM KINDS are this engine's, because each names a judgment
the walk computes; the parameters and the plurality are yours. A
`mechanism` this stele has no judgment for is refused at load with the
kind named — absent, not refused: a new mechanism is engine work, so
it can never become a key that loads and computes nothing. Each kind
requires exactly its own parameters: one it needs and you omit is
refused by name, and one it does not read is refused too, for the same
reason.

Scopes never reference another section. A `provenance-verified` or
`shared-signer` scope declares its own signer fields even where
`trust.provenance` carries the same value: a scope names the signer of
SOMEBODY'S bases, which another publisher may have signed, while
`trust.provenance` names who signs this organisation's builds.

**pin-file** — every digest-pinned base reference in `pinFile` must
carry a `predicateType` attestation verifying under
`attestorIdentity`, looked up in `attestorRepo`. A pin file present
but pinning nothing is a finding, not a clean answer: the walk was
told to check something. A declared pin file absent from the checkout
is a usage refusal, like the missing trusted root — the likelier cause
is the wrong working directory, and proceeding would judge nothing
while looking green. `--base-pins <scope>=<path>` supplies one from
elsewhere; naming a scope the policy has no pin file for is refused
rather than ignored.

**provenance-verified** — for every repository in the population, the
digest-pinned bases its `fromFile` instantiates under
`registryPrefix` must carry a `predicateType` attestation verifying
under the identity their own pin implies. `pinPattern` parses the
reference and `identity` is expanded from its capture groups, so the
signer demanded is DERIVED FROM THE PIN and the two cannot drift
apart; a template naming a group the pattern never captures is
refused at load rather than expanded into an identity missing a
segment. The attestation is looked up in the OWNER's store, an
organisation's or a user's: a package's name need not be its
repository's, and which repository signed is the identity's to say,
not where the attestation was found. `registryPrefix` must therefore
end at the owner boundary (`<host>/<owner>/`), its last segment being
that owner.

Bases OUTSIDE the prefix produce nothing at all — no finding, no
count. Whose bases those are is another mechanism's question, and an
exclusion that reported would be an exception wearing the wrong
clothes. Three things fail closed, each its own finding: a pinned
reference the pattern cannot read (no identity can be derived, and an
unreadable pin is not an approved one), an identity template that
expands to nothing, and an attestation that refuses. A repository
whose `fromFile` is absent builds no image — an answer, not a gap.

**shared-signer** — the bases under `registryPrefix` that a population
repository's `fromFile` instantiates, or that a build hands
`stele verify base`, must carry a `predicateType` attestation from ONE
declared signer workflow. It is the shape of an owner whose
repositories all sign through one shared signer, which
`provenance-verified`'s per-pin identity cannot say: the signer's
commit is whatever the publishing release pinned — a base is normally
signed at an older signer commit than the tree that builds on it —
and an image's name need not be its repository's.

```json
{
  "name": "org-bases",
  "mechanism": "shared-signer",
  "fromFile": "Dockerfile",
  "registryPrefix": "ghcr.io/acme/",
  "signerWorkflow": "acme/signer/.github/workflows/sign.yml",
  "refs": [
    {"tag": "^latest$", "ref": "refs/heads/main"},
    {
      "tag": "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)(-.*)?$",
      "ref": "refs/tags/v${version}"
    }
  ],
  "runnerEnvironment": "github-hosted",
  "predicateType": "https://slsa.dev/provenance/v1"
}
```

The pin must carry a tag and a digest: the digest is what is
verified, the tag is what the source ref is derived from. `refs` is
the ordered tag-to-ref convention — the first rule whose anchored
pattern matches the tag names the ref, its template expanded from the
pattern's named groups — and a tag no rule matches is refused by name
rather than guessed at. The attestation must verify with a
certificate naming `signerWorkflow` at ANY ref (only the commit after
`@` is free; host, owner, repository and path are exact), a source
repository of the prefix's owner, the derived source ref, and the
declared `runnerEnvironment`. That last is compared exactly as the
certificate writes it: the value is the forge's own vocabulary
(GitHub's certificates say `github-hosted` for its hosted runners),
so the policy names it and this engine holds no copy of it. It is
looked up in the OWNER's attestation store, an organisation's
or a user's, never in a repository read off the image path; that is
why `registryPrefix` must end at the owner boundary. Four things fail
closed, each its own finding: a pin with no digest, a pin with no
tag, a tag no rule decodes, and an attestation that refuses.

Two scopes may not declare one `registryPrefix`, of either kind: a
prefix ends at the owner boundary, so two that overlap are equal, and
a reference both claimed would have two judgments.

**upstream** — beside the scopes, the official images a build may
instantiate and the source each one's published provenance must name.
An entry is an untagged `image`, a `tagPattern` anchored at both ends
whose named groups read the pinned tag, the `source` repository URL
the provenance's BuildKit config source must name, and a `path`
template over those groups for the directory within it:

```json
"upstream": [
  {
    "image": "docker.io/library/postgres",
    "tagPattern": "^(?P<major>[0-9]+)-(?P<suite>[a-z]+)$",
    "source": "https://github.com/docker-library/postgres.git",
    "path": "${major}/${suite}"
  }
]
```

It is a list beside the scopes and not a kind among them: a kind names a
judgment the corpus walk computes, and the walk has no reference to
enumerate here. The build instantiating the image hands it to `stele
verify base` (below), which alone reads this list. Every platform of the
pinned index must carry SLSA v0.2 provenance whose config source is
`<source>#<revision>:<path>`; a platform with none, or one naming
anything else, refuses the image, and so does an index that publishes
none at all. That provenance is unsigned, so a section of upstream
entries alone owes no trusted root. An image is declared once, an image
under a scope's `registryPrefix` is refused at load (one reference, one
judgment), and a `path` naming a group its pattern does not capture is
refused rather than expanded into a directory missing a segment.

An org that approves no base images at all says so by omitting the
whole section.

### The build-time gate: `stele verify base`

The corpus walk judges what the population's default branches pin,
after the fact. `stele verify base` judges what ONE build is about to
instantiate, before it does. The build names its references — which
images a build uses is the build's to say, so stele parses no build
file — each as a repeatable `--ref`, and each distinct reference is
judged under the one declaration that claims it:

- under a scope whose `registryPrefix` covers it, by that scope's own
  judgment — the same definition the corpus walk applies;
- of an `upstream` entry's image, by that entry;
- otherwise it is named (`not judged: <ref>`) and counted nowhere. A
  `pin-file` scope claims no reference here: its population is its
  pin file, which only the walk reads.

A build with no claimed reference — a `FROM scratch` build passes
none — exits 0 and says there is no base to judge, sealing no
verdict: PASS over no subject would be a pass nothing earned, and
CANNOT_JUDGE would contradict the exit such a build is owed. With
`--json` it writes no document at all; the report package encodes
nothing it did not seal. With at least one claimed reference the
report seals as every judging verb's does (`docs/report-schema.md`),
the population is the claimed references, and a read the run could
not make is CANNOT_JUDGE. Trust material is resolved only when a
reference falls under a scope.

`--bind <group>=<value>` holds the caller's own reading of one tag
group (a pin file's row key, say) to what the entry's pattern reads,
and `--facts-out <path>` writes the verified facts — the deduplicated
sources, the sorted platforms and the provenance type — that an
approval of the image signs, only on PASS. Both describe one official
image, so either is refused unless exactly one reference is under an
upstream entry.

## The blastRadius section

Optional; required to run `stele assert blast-radius`:

```json policy-fragment
"blastRadius": {
  "osEcosystems": ["debian", "alpine", "ubuntu", "rocky", "redhat", "rpm"],
  "canary": { "repo": "release-lab", "tag": "v0.17.0", "advisory": "RUSTSEC-2021-0127" },
  "supported": "latest-release",
  "vexAuthor": "example-org",
  "vexId": {
    "release": "https://example.org/vex/{owner}-{repo}-v{version}",
    "stream": "https://example.org/vex/{owner}-{repo}-run-{run}"
  }
}
```

- `osEcosystems` — ecosystem substrings classed as OS base layers.
  An unfixed finding there is the rebuild cadence's input — reported
  as a derived exception, never red; a finding WITH a shipped fix
  means the image lags a fix and gates like everything else.
  Ecosystem findings (the repository's own code surface) always
  gate.
- `canary` — the pinned release that must yield its known advisory,
  or the scanner cannot see and the walk refuses to judge.
- `vexAuthor` — who asserts the statements of a VEX document the org
  derives (`stele derive vex`, stele#397): OpenVEX's `author`, an
  identity only the org can name. Optional, and read by nothing but
  the derivation, which refuses without it by name; declared, an
  empty value is refused at load. `derive vex --policy` reads
  `osEcosystems` from this same section, so the classification the
  derivation gates on and the one this walk reports by are one list.
- `vexId` — the identifier of a derived VEX document, templated: the
  namespace and shape are the org's convention, never code's.
  `release` admits `{owner}`, `{repo}` and `{version}`; `stream` (a
  continuous publish, which has no version) admits `{owner}`,
  `{repo}` and `{run}`, the run that made it. Each set is closed: any
  other placeholder is refused at load, as is an empty template or an
  object declaring neither. Optional: `derive vex --id` names the
  document instead, and a derivation asked for a form the policy does
  not template refuses by name.
- `supported` — which releases the org still answers for. Optional;
  absent, every published release does and every finding gates. The
  one value is `latest-release`: only each repository's newest stable
  release receives fixes (the roll-forward policy a `SECURITY.md`
  states as "only the latest release is supported"). Any other value
  refuses at load.

### Superseded releases

Under `latest-release`, a finding on an older release is answered by
the upgrade — a **derived** exception naming the release that answers
it — but only where the upgrade is shown to be a remedy:

- The newest release is the greatest stable semantic version among
  the repository's release tags, by version order and never by
  listing order. A prerelease is not it, and a tag that is no version
  orders nowhere.
- It must have been **read whole**: every SBOM it ships fetched,
  vouched for by the store and scanned to at least one package. A
  release the walk could not see into supersedes nothing.
- It must not itself carry that advisory against that package
  **unexcused**. The comparison is `(advisory, package)` — the
  version is deliberately left out, so an old release shipping the
  advisory at another version of the package is superseded exactly
  when the newest release is not red on that advisory in that
  package: because it no longer ships it, or because the version it
  ships was judged not affected.

Where any of the three fails, the old finding gates as it would with
no window declared, and a repository whose newest release could not
answer is named in the report's `supersessionWithheld` fact. The
newest release's own findings always gate: this is an exit for
history, never for what an org currently ships.

The report states what the window came to, so no reader re-derives
it from finding subjects: `supportedReleases` names the release that
answers for each repository (`repo@tag`), and
`supportedReleasesAffected` names those of them still carrying an
advisory nothing excuses — the releases only a new release, or a
decision, can answer. Both are absent where no window is declared.

Nobody writes a supersession down, so nobody can widen one, and it
stops holding the moment the newest release carries the advisory
itself. It is a statement about which findings need a judgment, not a
VEX statement: nothing here claims an old release is unaffected.

The VEX join is the exact `(advisory, package, version)` triple —
never the advisory alone, so a release that bumps a decided package's
version matches no decision and surfaces for a fresh judgment. Each
matched decision appears in the report as a declared exception whose
origin is the reviewed statement file; a decision matching no current
finding surfaces as stale — a retirement candidate, never an
archaeology project. An empty or absent VEX directory decides
NOTHING, never everything. When a decision and a finding name the same
package is its own question, answered once in
[vex-join.md](vex-join.md) — golang names compare case-insensitively,
everything else compares as written.

## The release evidence manifest

The declared contract, going forward: a release asset (named by the
policy's `manifestAsset`) the publish machinery writes with
`stele emit manifest` and attests, so the contract is immutable at
the tag and readable by a stranger with no knowledge of the
publisher's CI. Writer and reader share one definition
(`internal/evidence`) — a manifest the writer can produce and one
this reader admits cannot drift apart:

```json
{ "schema": 5, "classes": ["oci-image", "rust-crate"], "storeVsa": true,
  "machineryVersion": "1.40.0",
  "entries": [
    { "name": "widget-x86_64.tar.gz", "sha256": "1111…", "type": "build-subject",
      "class": "rust-crate", "target": "x86_64-unknown-linux-musl" },
    { "name": "attestations-image.intoto.jsonl", "sha256": "2222…", "type": "evidence" },
    { "name": "ghcr.io/acme/widget", "sha256": "3333…", "type": "registry-subject",
      "class": "oci-image", "target": "image" }
  ] }
```

All five fields are required. The manifest declares **facts** —
classes, verdict layout, the version of the publish machinery that
produced the release, and what the release published — never
obligations: whether the release owes a decision or an enrichment
claim is always *derived* from the policy's `*FromVersion` epochs
against `machineryVersion`, through the same epoch semantics the
workflow adapter uses. An adopter with no history declares no epochs,
and every obligation simply always holds. `machineryVersion` is the
attested spelling of the fact the workflow adapter regexes out of a
pin comment; a manifest that omits it, or carries an unparsable one,
refuses — a declaration that cannot answer the epochs excuses nothing
silently.

### Typed entries

`entries` pins everything the release published and says what each
one **is**. The types carry different obligations, which is the
whole reason the distinction is worth a field:

- `build-subject` — an artifact *of* the build, published as an asset
  of the release. It must rebuild bit-for-bit.
- `evidence` — a document *about* the release: an attestation bundle,
  an inventory, a triage decision, a digest manifest. It **cannot**
  rebuild bit-for-bit, because a Sigstore signature embeds a fresh
  timestamp and certificate on every signing, and that
  non-reproducibility is a security property, not a defect.
- `registry-subject` — an artifact *of* the build, published
  somewhere other than the release's assets: a container image, a
  registry package. See [below](#what-a-registry-holds).

The vocabulary is closed: an entry that is none of them refuses the
manifest, because unknown defaulting into any population is the
failure this typing exists to prevent. So does an entry with no
digest, or the same asset twice.

### What a registry holds

A container image has no file beside the manifest, so no checksum
manifest can pin it — and a walk that read "what this release
shipped" from the assets alone never saw it. A release shipping only
an image then named no subject at all, and one shipping files *and* an
image had the image dropped from re-verification in silence. A
`registry-subject` entry is where the release says it: the `name` is
the one its provenance attests (`ghcr.io/acme/widget`, a package
tarball's name), the `sha256` is the digest attested, and `class` and
`target` are owed exactly as a build subject owes them, because the
same leg built it.

It is its own type rather than a build subject with a flag because
every walk over build subjects compares them against the release's
**assets**, and an entry with no asset landing there is the failure
the typing exists to prevent. So a registry subject is in no rebuild
population and in no checksum cross-check, and it *is* attributed: its
class is read back by name like any other artifact's.

"Twice" means something different here. An asset is its name; a
registry subject is its name **and** its digest, because one
repository published at several digests — an image per runtime major
— is several artifacts under one attested name. What one name may not
have is two answers: two classes, or an asset and a registry subject
at once.

`stele emit manifest` takes them as
`--registry-lines <class>=<file>`, repeatable once per class, each
line `<target> <digest>  <attested name>` as the class's legs emitted
it. There is no second list to join these against — that absence is
why the flag exists — so the one cross-statement check left at
emission is that a registry subject is not also an asset.

At full depth the evidence walk verifies the release's subjects as
**the checksum manifest's artifacts plus the manifest's registry
subjects**, and refuses only a release that names no subject of
either kind. Where the manifest names registry subjects, the
release's own provenance is held against the claim: a subject a class
bundle attests provenance over that neither pinning document names
reds `manifest:subjects`. The claim comes first on purpose — a list
read back out of the proofs can only say the proofs that exist are
sound, and an artifact published with no proof at all is invisible to
it.

A manifest whose schema predates registry subjects — or a release no
manifest speaks for — cannot be re-emitted, so its registry subjects
are read from the one document that does name them: the provenance in
its class bundles. The walk says so per release, records no
`manifest:subjects` check it could not have met, and narrows the
enrichment demand for those subjects instead of accusing the manifest
of omitting an entry its schema could not carry. The bundles read are
the ones a class declares under `bundles`; a bundle published only
under an `assetPrefixes` name is not among them, so history's
registry subjects attested there stay outside the deep walk, and a
current manifest is the way they enter it.

### The checksum cross-check

A release carries two documents that pin its bytes — `checksums` and
the evidence manifest's `entries` — and each is internally
consistent, so a name carrying one digest in one and another digest
in the other passes every per-document check. At full depth, where
both documents are in hand, the walk asks whether they describe the
same bytes and reds `manifest:checksums` naming every disagreeing
asset and both digests (stele#219).

Only the **intersection** of names is judged. A name in one document
and not the other is sound and owned elsewhere: the evidence manifest
cannot pin itself, the checksum manifest does pin it, and asset
presence is the presence leg's own obligation. A manifest whose
schema carries no entries — or a release no manifest speaks for — is
a narrowing, stated in the walk's output and never recorded as a
check: an obligation the release could not meet would sit in the
journal forever, and an exception written against it would read as
stale from the day it was written.

The type is stamped by `stele emit manifest`, from the vocabulary
this policy already declares — `checksums`, `manifestAsset`,
`umbrellaBundle`, `sourceVerdictBundle` (when declared; epoch-free,
since a shipped source verdict is a document whether or not that
release owed one), `sbomSuffix`, `evidenceSuffixes`, and each class's
`bundles`, `legacyVsaBundles` and `assetPrefixes`. That is the ONE
definition of the question (`internal/assert`'s `Classify`), and
emission is the one moment the knowledge exists natively. Every walk
downstream **reads** the answer: `stele verify repro` takes the
released manifest whole and judges its `build-subject` entries, and a
walk that re-derived the typing would be the second answer this field
exists to retire. The classifier's other job is a manifest that
arrives untyped — a legacy release, or a foreign one this org never
wrote — where it classifies a plain sha256sum manifest instead.

### The leg that built each artifact

Every `build-subject` entry names the evidence **class** whose build
leg produced it and the **target** that leg built; an `evidence` entry
names neither, because a document about the release belongs to no one
class, was produced by no leg, and a per-entry answer there would be a
second vocabulary. The class must be one the manifest's own `classes`
already declares — an entry claiming a class the release did not ship
is incoherent about its own document, and the check needs no policy to
make it. The target is not checked against anything: what a target IS
belongs to the publisher — a platform triple, a runtime major,
whatever its matrix varies — and a tool holding a vocabulary of them
would be asserting a fact about the world from one organisation's
build configuration.

This is the one fact `emit manifest` cannot compute: no declared
vocabulary names a release's build artifacts by the leg that produced
them. It arrives as each class's subject lines —
`--leg-lines <class>=<file>`, repeatable once per class, each line
`<target> <digest>  <name>` — which is the shape a publisher already
holds, since every matrix job emits the digests of what it produced;
`emit manifest` splits them into one leg per target. A line with no
target, a target that is not a plain name (`[A-Za-z0-9._-]`), and
lines arriving with no class are each refused. The join is checked in
both directions against the asset directory (`--assets-dir`, hashed
by `emit manifest` itself), because a caller's split is a second statement
about the same release: an artifact named by a leg but absent from the
release did not ship, one whose digest disagrees is not the same
bytes, one claimed by two legs has no answer, and a document is not an
artifact any leg built. **An artifact no leg claims refuses the
manifest**, rather than shipping unattributed — a scoped rebuild would
then judge a population that silently omitted it, which is the same
defect as an untyped entry one field over.

The run's other inputs are read the same way (stele#400). The
machinery version is the version mirror of the tree `--machinery-tree`
names (its `CITATION.cff`), not a flag. The attestation bundles are
placed into the asset directory before it is hashed: each directory
under `--bundles-dir` holds exactly one bundle and its name is the
name the bundle ships as, and a single flat file is placed as
`evidence.umbrellaBundle`. Every placed name must be one this
vocabulary types as evidence, or it is refused by name — a provenance
under an undeclared name would be typed and judged as a build subject.
A directory with no file or with two, flat files beside directories,
and a release with no bundle at all are refused; `--rehearsal` turns
the last into a reported fact.

What it buys is scope, at both grains. `stele verify repro --class
<name>` narrows its population to the artifacts that class built, so a
rebuild covering one class stops reporting every other class as absent
from it. Measured on release-lab v0.25.3: one artifact reproduced,
thirteen falsely reported missing, two supply-chain issues filed for a
release that was fine. Narrowing does not mute — an artifact *of the
class under rebuild* that the rebuild failed to produce is still a
finding — and where the released manifest carries no class answer, the
population stays the whole release rather than wearing the class's
name.

The verdict says which it is in **two** facts, never one string a
reader has to split: `classScope` is the population's own scope (the
class name, or `whole-release`), and `classScopeUnmet` appears only
when a request went unhonoured, carrying why (`no-class-answer`). Its
absence is the answer in the honoured case. Which KIND of manifest
could not answer — one below the schema that types it, or one with no
typing at all — is already the `subjectTyping` fact beside them.

A rebuild's own unit is finer than a class: it is a target, and
`--targets <a>,<b>` is where the caller declares which ones it
covered. That declaration IS the judged population — reconciled
against the manifest's typing, never derived from what the rebuild
produced, because a population drawn from output passes a rebuild that
silently produced nothing. Measured on release-lab v0.26.0: a healthy
rebuild of one target of a four-artifact class returned FAIL over the
three artifacts nobody asked it to rebuild. The reconciliation runs
both ways, and the two directions may never share a vocabulary: a
target nobody declared produces **nothing** — no finding, no count, no
cell — while a declared target this release cannot place is
`CANNOT_JUDGE`, named in a `repro/target-not-typed` finding that
carries the cause (a release published before targets were typed, or a
target it never built). Inside the declaration nothing is muted: an
artifact of a declared target that the rebuild did not produce, or
produced to other bytes, is as loud as it ever was.

A manifest cannot pin itself: a document carrying its own digest is
not a document. The entries are therefore the assets published
*beside* it, and nothing is lost — the manifest is an evidence
document, and so is the checksum manifest that pins it.

The manifest's `schema` is its own number, outside the live-document
epoch ([versioning.md](versioning.md)): manifests are published
release assets, immutable once shipped, so the number moves only
when this format's own key set changes against documents that exist.
It moved to `2` when entries gained their type, to `3` when they
gained their class, to `4` when they gained their target, and to `5`
when a release could name what it published to a registry.

A published manifest cannot be re-emitted. It is an immutable release
asset, pinned by digest in `checksums.txt` and attested under the
signer's identity at release time — the mutable-note precedent does
not transfer. So an older manifest is admitted by the **declared
epoch** above, `manifestSchemaFromVersion`, or not at all: below it
the manifest is read for exactly what its own schema promised, and at
or above it the same document refuses, because the epoch excuses
history and never the present. What an older manifest could not say,
the walk never asks it for — which assets a release published, and
which of them are artifacts, come from the checksum manifest and the
vocabulary this policy declares.

This is not a dual-version reader: every field is decoded exactly one
way, and what the number selects is which fields were **promised**,
never how any of them is read. A manifest carrying a field its schema
never had refuses as loudly as one missing a field its schema owed —
a document that lies about its own format reads worse than an old
one.

Releases without a manifest fall back to the workflow adapter — the
quarantined read of the first consumer's publish-workflow convention
at the tag (`classes:` input, machinery version from the `uses:` pin
comment), which is the only honest source for that history and
sunsets as manifests take over. A release neither source speaks for
is **legacy**: it predates the machinery, owes nothing, and is
recorded by name in the report's facts — a category derived from the
tag's own tree, deliberately not assertable by hand.

## The debt file

Human-declared exceptions, one per line, `#` comments allowed. One
file for every target — the tag audit's defects and the evidence
walk's are the same kind of thing, and the file is read through the
report layer both walks emit findings through:

```text
# subject(assertion) — see PR #NNN for the review that approved this
widget@v1.0.0(sbom)
widget@v1.0.0(attestations-crates.intoto.jsonl)
gadget@v0.2.0(vsa:abcdef012345)
gadget@v0.3.0(tag:signature)
```

The `assertion` is the finding's assertion string exactly, and each
target's vocabulary is its own:

| target | assertions |
| --- | --- |
| `evidence` | `sbom`, the checksum or bundle asset name, an `assetPrefixes` prefix, `class:<name>`, `<asset>:unreadable`, `vsa:<first 12 digest hex>`, `continuous-digest`, `base-image-approval`, and at full depth `deep`, `vsa:deep`, `manifest:attribution` and `manifest:checksums` |
| `tags` | `tag:epoch`, `tag:annotated`, `tag:tagger`, `tag:signature`, `tag:link` |
| `chains` | `chains` — a founded chain's defect is never excusable; absence is excused by the policy's `chains.exceptions`, never here |
| `blast-radius` | `<advisory>:<package>@<version>`, `<asset>:unattested`, `<asset>:empty-scan` |
| `plans` | `class`, `planned-obligation`, `plan-shape`, `plan-conflict`, `plan-drift`, `plan-orphan`, `plan-set` |
| `image-facts` | `fact-hygiene`, `index-media-type`, `index-annotations`, `config-labels` |
| `permissions` | `caller-grant`, `call-shape`, `callee-absent`, `callee-unreadable`, `callee-not-callable`, `workflow-shape` |

A malformed line is a refusal, not a skip — a reviewed file that
parses as nothing would excuse nothing silently. Neither half may be
blank: a line with no assertion is a blanket excuse that needs its own
review, and a line with no subject is the any-subject wildcard, which
is engine vocabulary (a triage decision judges a package version, not
the release carrying it) and never a file's to spell.

A line matching no finding is sorted by what the run could SEE
([report-schema.md](report-schema.md)):

- the check ran and was clean → **stale**, a retirement candidate;
- the check never ran in this run → **unexercised**, and the run says
  nothing about it. A single-repository walk answers only for that
  repository; a tag the signing epoch exempts was never asked for a
  signature at all.

Both are reported, neither fails: red means evidence is missing, not
that the paperwork lags.

A line that DID match is credited even where a derivation matched the
same coordinate — both appear in `excused`, and a line shown beside a
derivation is one the engine has made redundant: retire it. Only a
clean check makes a line stale (stele#220).

Burned releases (a verdict absent because the publish run died after
the release sealed) are NOT written here — they are derived from run
history by the walk itself, excuse only `vsa:` findings on the
affected tag, and (with `publishWorkflows` declared) only when the
failure was a PUBLISHING run. The asymmetry is the point: what a human may assert
and what only evidence may assert are different types.

## Inventory admissibility

One rule for every inventory stele reads or writes (stele#396),
whoever produced it: a document carrying no PURL, or any PURL without
a version, is refused. The PURL is what every advisory scanner matches
on, so a package without a versioned one is invisible to all of them,
and an inventory carrying none gates on nothing. A version is what
follows `@` in the PURL's last path segment, before any qualifiers or
subpath.

The rule needs no policy and has no exceptions. It applies to what a
run writes or is handed, not to walks over published history: the
inventory walks (`assert blast-radius`, `derive vex-subjects`, `level`)
read documents already published, which cannot be re-emitted, and
nothing here changes what those walks judge. It is applied where an
inventory crosses into or out of the tool: every document
`derive sbom` writes, every document it folds into a release view,
and every subject inventory `derive vex` scans. A document another
tool produced and stele does not otherwise read (an image scanner's
SPDX) is judged by `stele assert inventory [--json] <document>...`:
PASS when every document admits; FAIL naming the document and each
versionless PURL (`versioned-purl`) or the absence of any
(`inventory-purls`); CANNOT_JUDGE, with the document named
(`inventory-readable`), when one will not read or parse as SPDX JSON.

## The inventory plan

The pre-publish half of the planned obligations (.github#544). A
build leg that ships an artifact emits its inventory plan — the
artifact-to-document mapping as data, stated exactly once, where and
when it is certain: in the job that built the artifact. The publish
leg derives the per-artifact SBOM documents from the plans; nothing
restates the mapping, so nothing can drift from it. A plan document
is one JSON array of entries, strict-decoded (an unknown field is
version skew, refused):

```json
[
  {
    "class": "wasm-npm",
    "doc": "sbom-npm-lab-wasm",
    "artifact": "lab-wasm.tgz",
    "params": {
      "cargoPackage": "lab-wasm",
      "features": ["pg16"],
      "noDefaultFeatures": true
    }
  }
]
```

- `class` (required) — the evidence class whose build leg emitted
  the entry, stated where it is certain: the leg IS the class. It is
  the judgment's join key (stele#143): the entry is judged against
  this one class's declared vocabulary and satisfies this one
  class's obligations, never another's by prefix coincidence.
- `doc` (required) — the release document's name, version- and
  suffix-less: the published asset becomes
  `<doc>-<version><sbomSuffix>`, so the policy's planned prefixes
  match `doc` directly. The prefix names what the artifact IS; the
  params name what it is MADE OF — the two disagreeing silently is
  exactly the .github#544 defect.
- `artifact` (optional) — the shipped file the document describes.
- `params` (optional) — the ecosystem-specific closure description:
  which package, which features, whatever the class's deriver
  needs. One JSON object, opaque to the judgment by design — which
  ecosystems exist is each adopter's fact, not this tool's, so
  stele guards the charset of every key and string value and
  canonicalises the object for comparison, and only the downstream
  leg that derives the document reads the content.

`stele derive inventory-plan --class <class> --policy <policy>` writes a
plan for a class whose declared inventory kind is one stele produces
(stele#396), and names every document under the class's ONE planned
prefix. The producer and the judgment therefore read one declaration: a
rename on the policy side is followed, not refused, and a class the
policy does not declare, or declares with no kind stele produces, is
refused at the producer. The two kinds:

- `crates` (`--dir <packaged crates> --version <v>`): one entry per
  `<name>-<v>.crate`, `doc` `<prefix><name><artifactSuffix>`,
  `artifact` `<name><artifactSuffix>`, `params.cargoPackage` `<name>`.
  A crate not named for the version, or none at all, is refused;
- `variants` (`--crate-dir <crate> --variant <v>`): one entry for the
  cell, `artifact` the declared template rendered for the crate's
  `package.name` and the variant, `doc` `<prefix><artifact>`, `params`
  `{cargoPackage, features, noDefaultFeatures}` from the declaration.

The output is laid out as `jq` lays it out (two-space indent), so it
replaces a build leg's jq line byte for byte.

Every value is charset-guarded before it can reach a command line,
because plans originate on build legs that execute caller code.
Entries restating one identical mapping collapse by canonical
content (matrix legs); one `doc` claimed by two DIFFERENT entries —
different params, or different classes — is legs disagreeing about
what was built: refused, never last-writer-wins.

`stele assert plans --policy <policy> --classes <declared>
--machinery-version <riding> [--out <path>] <plan files...>` judges the
plans against the planned obligations pre-publish, in the publish guard.
The judgment is bidirectional, and the two directions deliberately ask
two different questions (stele#143):

- **owed** — for each requested class's planned prefixes owed at the
  riding machinery version (the same policy and the same `owedFrom`
  semantics the evidence walk reads — one obligation list, two
  moments of looking): is there a plan OF THAT CLASS naming a
  document under the prefix? An unsatisfied owed prefix is a release
  that would publish green and red on the walk.
- **vocabulary** — for each plan entry: does its own class declare
  some planned prefix claiming the document, at ANY epoch? Whether a
  document is one a class could ever owe is a naming question, not a
  time question, so `owedFrom` never enters — a pre-epoch release
  emitting a correct plan is silent by construction. A document
  outside its class's vocabulary is an orphan (a misnamed
  obligation-bearer or an undeclared obligation); a class declaring
  no planned prefixes has declared no vocabulary, so its plans are
  outside the judgment, not refused by it; a plan naming a class the
  release does not declare is drift (a leg ran for an undeclared
  class).

### Deriving a release's inventories

`stele derive inventories --policy <policy> --classes <ran> --repo
<owner/repo> --version <v> --created <instant> --out-dir <dir>
[--evidence-classes --machinery-version] [--name --tree --binaries-dir
--expect-revision --variants] [<plan files...>]` writes every inventory
a release ships and prints, as one JSON array on stdout, the documents
the release decision covers (stele#396). What each class owes is its
declared `inventory` kind; a class the policy does not declare, or
declares with no inventory, is refused by name. The sequence:

- a `binaries` class beside a planning class is refused
  (.github#784): the plan path has no plan for the binaries, and the
  release would publish an inventory omitting them;
- with `--binaries-dir` and no planning class, the binaries speak for
  the release: a plan beside them is refused (#775), an empty
  directory is refused, and the one document is read out of the
  shipped bytes (`--expect-revision` checks every stamp). The list is
  `[""]`: the release decides as one;
- with plans, the plans are judged exactly as `assert plans` judges
  them, and nothing derives from plans that did not pass. One
  document per judged entry (`<doc>-<version><sbomSuffix>`), every
  `--variants` value covered for every `variants` class the release
  ran (by the class's own artifact template), and the view
  (`<name>-<version><sbomSuffix>`) folded from the documents. The list
  names the per-artifact documents; the view bears no decision;
- with neither, a tree whose index tracks a `Cargo.lock` or `go.mod`
  is refused (#492, #537), and otherwise the forge's dependency-graph
  export is the view. The list is `[""]`.

Every document written passes the admissibility rule above, the
dependency graph included. `--name` defaults to the repository's name;
a leading dot is stripped, because release-asset globs skip dotfiles.

### The judged set is what consumers iterate

The judgment emits the entry set it judged: collapsed, validated,
params canonicalised, ordered by document, and independent of the
order the plan files were named. It rides in the report document as
`judged` ([report-schema.md](report-schema.md)), and `--out <path>`
writes those same bytes as one JSON array — the plan format again,
merged. The derivation leg that produces the documents iterates THAT
file.

This is the rule, not a convenience (stele#151): a consumer must
never re-derive the plan set from the same raw files. Before this,
the publish guard judged the collapsed set while the loop beside it
re-collapsed the plans with `jq -s 'add | unique'` — two derivations
of one set from one set of bytes, agreeing until the day their
notions of "identical entry" parted. One rendering reaches the
report and the file, so a second reading of what was planned is
unrepresentable.

The file is written on `PASS` alone: the set exists to be iterated,
and one that failed judgment must not be there to iterate. The exit
code is one guard; a workflow that reads the file regardless finds
nothing rather than a plan the guard refused. A set that cannot be
placed is an output failure (exit 3), never a silent green.

Verdicts and exit codes are the assert verb's usual three
([report-schema.md](report-schema.md)); an unreadable plan path is a
usage refusal (a broken invocation), while a plan that will not
parse is a FAIL finding (a defective build leg).

## Verification depth

The walk defaults to presence depth: assets exist, bundles parse, every
covered subject has a VSA-typed attestation in the store. `--depth full`
(issue #4) is the corpus re-verification leg on this same walk, not a
second one: every covered release is handed to the verify engine —
provenance bundles, certificates, the decision, and the store-resident
verdict — under the policy's trust identities. Pins are derived per
release from the trees a stranger reads, through the one workflow reader
and the declared `publish` stub, never a file name in code: the stub at
the tag makes exactly one job-level call under `stubUses`, at one full
commit — the machinery pin — and the workflow that call names, read in
the machinery repository at that commit, calls the policy's signer
workflow at one commit — the signer pin, derived as `stele derive
signer-digest` derives it. A comment, a step's `uses:` or a `run:`
string is never a call. No stub at the tag, no call, a call at a moving
ref, two commits, two workflows, or a machinery workflow naming no
signer pin each refuse by name. The machinery repository's own releases
run at the tag commit: their `selfStubPath` stub calls the machinery
locally, and that workflow at the tag commit carries the signer pin — a
tag resolved to its commit through `git`, by the same resolution the tag
walk reads every tag through, one fetch of each repository's tags at
depth one. The same derivation serves `stele verify` for a published
release (stele#447), which reads `publish` from the publisher's policy.
Refusals land in the walk's own taxonomy: verdict refusals carry a
`vsa:`-prefixed assertion (so burn derivation and debt lines apply
exactly as at presence depth, and the deep verdict check yields entirely
where presence already found verdicts missing); everything else reds
under `deep`, excusable only by a written debt line. Pre-store releases
are held to presence depth for their verdicts — grandfathered history
under `trust.verdict`'s enumerated legacy roots — and the bound is
logged, never silent. The trust material the run verifies against comes
from the origin ladder, `--trusted-root` or TUF, exactly as everywhere
else. Full depth refuses `--snapshot` and `--capture` by name: its pins
are git objects, which a forge snapshot neither holds nor records, so a
replay would fetch them live and a capture would claim what it never
wrote. Replay and capture at presence depth.

## The tags section

Tag signing is a **declared obligation** (stele#79/#82/#83): the whole
section is absent for orgs that do not sign tags, never a
precondition. Declared means every field, validated strictly:

```json policy-fragment
"tags": {
  "tagPattern": "^v[0-9]",
  "taggerName": "tag-mint[bot]",
  "identityPattern": "^https://github\\.com/example-org/",
  "proofFloor": {
    "floor": "observer-timestamp",
    "from": {"widget": "v1.9.0"},
    "before": "certificate-transparency"
  },
  "epochs": {"widget": "v1.2.0", "gadget": "pending"}
}
```

- `tagPattern` — which tag refs are release tags.

- `taggerName` — the minting role's tagger name; an identity from
  policy, never a literal in code.

- `identityPattern` — the regular expression the signing certificate's
  SAN must match; the issuer is the policy's top-level `issuer`.

- `proofFloor` — how much countersigned proof a tag signature owes,
  the ORG's declaration and never the tool's decision (stele#173),
  and from which tag it owes it (stele#186).
  - `proofFloor.floor` — the floor itself.
    `certificate-transparency`: the signing certificate's issuance
    countersigned by a trusted CT log — what any Fulcio-minted
    signature can prove offline, whether or not the mint kept its
    receipts. `observer-timestamp`: additionally a transparency-log
    entry and an observer timestamp over the signature itself, which
    only a mint that embeds its Rekor entry (gitsign's offline mode)
    can meet. The verdict states the depth actually reached; the
    floor states the minimum that passes.
  - `proofFloor.from` — each repository's first tag owing `floor`,
    for the case a mint gains the capability partway through a
    repository's history. The key has three readings, and each is a
    stated rule a stranger's policy can rely on rather than an
    accident of map access:
    - **absent entirely** — `floor` binds every tag of every
      repository. `before` is then refused: a floor for tags before a
      point nobody named binds nothing.
    - **present, naming this repository** — its tags owe `floor` from
      the named tag onward, and `before` beneath it.
    - **present, not naming this repository** — it has not raised its
      floor, and every one of its tags owes `before`. That is the
      correct reading for a rollout partway through a population, and
      the one that keeps a partial switch from reddening the
      repositories that have not switched yet.
  - `proofFloor.before` — what tags earlier than the `from` tag owe.

  `from` and `before` are declared together or not at all: a rise
  from a point says nothing about the tags before it, and a floor for
  tags before a point that is never named binds nothing. An org whose
  floor never rose declares `floor` alone; an org that never minted
  without receipts declares `from` at its first tag. Neither edits
  this tool.

  This is a **floor with a from**, deliberately not a second epoch map
  beside `epochs`. They answer different questions about the same
  tags: `epochs` says when a repository began signing at all, this
  says when its floor rose. Raising a floor globally instead reddens
  every tag minted before the mint could meet it — the #128/#109
  failure the epoch vocabulary exists to prevent — and those tags are
  not defective, so they are excused BY THE BOUNDARY and never by
  debt lines.

  The two floors are not ordered here. A mint that REGRESSED is a
  real thing an org must be able to declare honestly, and a tool that
  only permits rises decides a policy fact. What no org can mean is a
  boundary carrying the same floor on both sides, and that refuses.
  So do a `from` naming a repository `epochs` does not, a `from` on a
  repository declared unsigned, and a `from` earlier than that
  repository's signing epoch — a heavier obligation on tags that owe
  no signature at all.

  A run whose policy declares a boundary reports
  `tagsProvenAt:<floor>` for each floor. A boundary is only proven by
  a run that proved tags on both sides of it, and without the counts a
  `from` naming a tag nobody minted reads exactly like one that binds.
  Refused tags are absent from the counts by construction — a tag that
  did not verify proves no regime, and its finding says so.

- `epochs` — each releasing repository's first signed tag, or
  `pending` for declared-unsigned. **This is the population**
  (stele#208): the walk judges every release tag from the epoch
  onward, and a tag below it is an EXCLUSION — no check, no finding,
  no count, no line. A repository that releases tags without a line
  here seals CANNOT_JUDGE: an undeclared population member is
  unchecked, not clean.

  `pending` admits the whole listing. It says a repository signs no
  tags YET, which is a statement about ONE obligation — the tagger
  role and the chain link are owed whatever the mint has begun doing
  — and reading it as an empty population would let a declaration of
  scope quietly remove a repository from sight. A tag whose version
  does not parse is admitted, the same direction it fails in for the
  signing obligation.

The walk (`stele assert tags --org|--repo`): for every member, the
tagger is the declared role, the tag carries a gitsign signature
verified natively against the trusted root to at least the declared
floor — CMS over the tag payload, the certificate's embedded SCT
countersigned by a trusted CT log, the chain to the root's
certificate authorities observed at that countersigned instant, SAN
and issuer held to the policy, and the tagger clock consistent with
the countersigned issuance (no gitsign binary, and the forge's own
verification verdict is never consulted: it cannot judge
x509-in-the-PGP-slot). A tag carrying its mint's own Rekor receipt is
judged through the full observer stance — the same verifier every
bundle passes — regardless of floor, so a receipt that does not prove
refuses loudly. And the tag's target carries a source chain link, in
the ledger of any branch `source.protectedBranches` declares: a tag may
sit on any of them. A policy with no `source` section protects no
branch, so it has no ledger and no link can be witnessed (below).

The tags, their signatures, the ledgers and the commit history the
link is judged over are git objects, and the walk reads them with
`git` (2.44 or newer), one fetch per repository: every branch and
every tag commits-only, each branch's notes ref whole — no checkout, no source,
nothing left behind. A remote that ignores the commits-only filter is
said in the run's output and counted in the report
(`gitFilterIgnored`); a fetch that does not complete, throttled or
otherwise, seals CANNOT_JUDGE and never a finding about the subject.

### The source verdict for a release tag

A release verdict speaks for the artifacts; the source verdict is
the second verdict beside it, speaking for the tag (stele#391). Its
one producer is `stele emit source-vsa` (stele#468). The mode reads
no release, no store and no registry, so it runs before a release
exists. That is the only time a publisher that seals its releases at
publish can still attach it.

Whether a release tag owes one is a single predicate, shared by the
evidence walk and both emit modes. The epoch is read against the
release machinery's version (`--machinery-version`; the
`sourceVerdictFromVersion` bullet above defines it), never against
the tag's own version. That result is joined with the `tags`
section's answer to whether this repository signs this tag. Both
modes require `--machinery-version` when the policy declares the
epoch. `emit source-vsa` refuses, by name, a policy that declares no
tags section or no `evidence.sourceVerdictFromVersion`, and a tag
that owes no verdict: a caller asking for a verdict nobody owes is
told so. It writes the envelope (`--out`) only when every check
passes:

- the release tag, read from the clone (`--git-dir`, with the
  protected branches, their notes refs and the tag fetched), is
  annotated, made by `taggerName`, in a repository whose `epochs`
  line is a signing epoch (a repository declared `pending` signs no
  tags, so no tag of it can vouch for a verdict), signed, and its
  signature verifies under `identityPattern` and the issuer at the
  floor `proofFloor` owes that tag;
- the tag's own target carries a chain link verified in the walk of a
  branch declared in `source.protectedBranches`. A commit on two
  declared branches may carry a link in each one's ledger, attesting
  that branch's controls. The order of `source.protectedBranches`
  decides which one the verdict is minted from: the first declared
  branch whose ledger holds a verified link on the commit.

The verdict is a whole in-toto statement: one subject, the commit by
`gitCommit` digest, annotated `{"sourceRefs": ["refs/tags/<tag>"]}`; a
VSA predicate whose `verifier.id` is `trust.verdict.verifierWorkflow`,
`resourceUri` `source.resourceUri`, `verifiedLevels` copied from the
link's own summary half — never computed afresh, so the verdict adds no
claim the chain does not support — and `inputAttestations` the link's
two halves, each with the sha256 of the bundle that signed it and
addressed in the ledger as
`<source.resourceUri>@<notesRef>#<commit>/provenance` (and `/vsa`),
`notesRef` being the one of the branch the link was found on. That
address is stele's own convention — no spec names a URI for one half of
a chain note — built from the declared resource, never a host written in
code. It is signed by the verdict identity (the ambient signer, over
DSSE's PAE of the statement), proved with a stranger's inputs by the
same read a consumer runs, and written in the chain format's half
envelope: `payloadType`, the base64 statement, and the bundle. The
publishing workflow attaches that file to the release as
`evidence.sourceVerdictBundle`.

`stele emit vsa` no longer writes one. When the release owes a source
verdict it requires the envelope the release published
(`--source-verdict`), reads it with the same read `verify source-vsa`
runs, and refuses unless the commit it binds is the one the release's
own provenance names. Only the release-verdict leg knows that commit, so
that comparison lives there, and a refusal writes no release predicate.
Where none is owed, `emit vsa` is byte for byte what it was.

`stele verify source-vsa` is the read: it fetches that asset from the
release `--repo`/`--tag` names, resolves the tag to its commit in a
clone (`--git-dir`), finds the link the verdict was minted from, and
holds the verdict against them; `assert evidence --depth full` runs the
same read over the history it fetches. That link is the one, among the
declared branches' verified links on the commit, whose two halves are
exactly the verdict's `inputAttestations`. What another branch's ledger
says of the commit, now or later, changes nothing, and a verdict that
names no link any declared ledger holds is refused. The read checks: the
signature under the verdict identity at the machinery pin; exactly
one subject, the tag's commit; `sourceRefs` naming exactly that tag;
the predicate's verifier, resource and result; and every claimed
level no higher than that link shows (a track level not above
the link's on the same track, any other value one the link still
carries).

### What the tag walk covered, and how it says so

Every member is judged or is **loudly unjudgeable**; a member is
never silently absent. The one obligation that can be unjudgeable is
the chain link, and the bound there is the LEDGER's rather than the
declaration's: a source ledger witnesses from its founded genesis —
the link whose `ledgerPrev` is null, as the
[format](chain-format.md#the-ledger) says — and says nothing before it.
Each protected branch has its own ledger and its own genesis, and a tag
is witnessed when any one of them reaches it; the horizon names them in
id order, so a run's report is the same bytes every time (stele#414). A
link on a commit no branch and no tag reaches (a deleted branch,
rewritten history) is an ancestor of no tag's target, so it witnesses
nothing: it stays linked, and is named in the run's output and counted
per repository (`unreachableLinks:<repo>`) — whether that ledger is
sound is `assert chains`' question, not this walk's (stele#408). Where
no genesis reaches a tag's target, the missing link is recorded as a
finding carrying a DERIVED exception naming that horizon, so the tag
stays visible, stays counted and never reddens. A missing link INSIDE
the horizon is a defect. A note that claims to be a link and is not a
valid one ends the walk: what the ledger links cannot be said. A
repository none of whose ledgers founds a chain witnesses nothing
at all, and that absence is `assert chains`' finding (#266) — made
once, there, rather than reddening a whole listing here.

The distinction is load-bearing, and stele#208 is what it cost when
it was missing. The same genesis bounded the POPULATION until then: a
derived bound doing a declaration's job, and one that moves. When the
org's ledgers were re-emitted in note-format v3 on 2026-08-18, each
derived genesis moved forward by weeks and the judged set fell to 21
of 158 release tags while the run still printed `assert: PASS` and
nothing else. A derived bound may narrow an OBLIGATION; only a
declaration may narrow a population.

So the run reconciles the counts, per repository and in total, in its
own output and as facts beside the verdict:

```text
assert: tags: widget: 82 tag(s) listed, 41 excluded before epoch v1.23.1, 41 in population: 12 judged, 29 unjudgeable
assert: tags: widget@v1.29.0: tag:link unjudgeable — the ledger's founded genesis ecb42d6… does not reach target 8f3a1c…
```

| fact | |
| --- | --- |
| `tagsListed:<repo>` | release tags the forge listed |
| `tagsExcluded:<repo>` | tags below the declared epoch |
| `tagsJudged:<repo>` | members every obligation reached a verdict on |
| `tagsUnjudgeable:<repo>` | members the ledger could not answer for |

`listed = excluded + judged + unjudgeable` closes for every
repository whose epoch is declared, and the report's population is
`judged + unjudgeable` — what the declaration holds, never what the
walk managed to judge. A green naming its own scope is the whole
point: `PASS` over 21 of 158 tags is otherwise indistinguishable from
`PASS` over all of them.

## The chains section

The chain-coverage audit (stele#94): for every repository in the
population, either a founded source chain verifies end to end over every
protected branch, or the repository is a declared exception. Declaring
the section declares the obligation; the only content here is the
exception list, because which branches owe a chain and where each one's
ledger lives are already in the `source` section — one declaration,
never restated:

```json policy-fragment
"chains": {
  "exceptions": [
    {"repo": "widget-lab", "reason": "lab-first activation, tracked in example-org/widget-lab#1"}
  ]
}
```

- `exceptions` — the declared opt-outs: repository names within the
  population's owner, each with a written reason. The list may be
  empty. An entry whose repository has since founded its chain is
  reported as a **stale exception** by the report engine — the
  remove-the-line-when-activated contract, made structural.

The walk (`stele assert chains --org|--repo`, with trust material —
`--trusted-root` or the TUF origin): the population is the org listing
or the one named repository — enumerated, never the enrolled set. Each
protected branch is judged by its own ledger. One whose notes ref holds
no chain link is **unactivated**: a finding unless a declared exception
names the repository, because an unactivated repository is silent by
construction (#266). A founded chain is walked and cryptographically
verified through the verify engine (`verify chain`, over the history the
walk fetches itself with `git` — each protected branch commits-only and
its notes ref whole: no checkout, no source, nothing left behind); a
founded chain that fails to verify, or a ledger holding a malformed
link, is a finding that **no exception can excuse** —
declared exceptions carry the `unactivated` assertion alone, so an
opt-out excuses absence, structurally never a defect. A zero population
seals CANNOT_JUDGE.

## The permissions section

The caller/callee permissions join (stele#148). The platform makes
`permissions:` caller-owned — a reusable workflow inherits its
caller's grant and can only narrow it — so a callee that gains a
capability is a breaking change to every caller, enforced at run time
as a startup failure with no jobs and no log. The requirement is
nevertheless statically computable: the union of the callee's job
grants is exactly what a caller must hold. Declaring the section
declares the obligation.

Everything here is a convention, and every convention is declared:

```json policy-fragment
"permissions": {
  "reusable": {"repo": "example-org/.github", "dir": ".github/workflows"},
  "callerDirs": [".github/workflows", "workflow-templates"]
}
```

- `reusable` — the shared-workflow tree this org publishes: `repo` is
  the `owner/name` a caller spells in `uses:`, and `dir` is that
  repository's own directory holding the workflows, which is also
  where the run reads them under `--tree`. Both halves are needed and
  neither implies the other: the reference is how callers NAME the
  tree, the directory is where a run can READ it. The whole object is
  optional — an adopter whose reusable workflows all live beside their
  callers declares none, and the join then covers local (`./…`) calls
  alone.
- `callerDirs` — the checkout-relative directories whose workflow
  files are read as callers, at least one. More than one because a
  tree may hold callers it does not run: an org's workflow templates
  are stubs destined for other repositories, and a stub's grant is
  exactly as breakable as a live caller's. A declared directory the
  checkout does not carry is an answer, not a defect — an org declares
  the directories its trees MAY use. Directories are checkout-relative
  and may not climb out of it; a policy that could is refused at load.

The join (`stele assert permissions --policy`, with `--tree` for the
reusable checkout and either `--callers` for a checkout or
`--org`/`--repo` for a population walked through the forge):

- a job's `uses:` is read through the platform's own grammar. A
  **local** reference resolves in the CALLER's own file set — a
  repository calling its own reusable workflow is judged against that
  workflow, never against the shared tree. A **remote** reference
  matching `reusable.repo` resolves in the declared tree. Anything
  else is another repository's workflow, which this run holds no tree
  for: outside the declared scope, counted in the
  `callsOutsideDeclaredTrees` fact rather than silently invisible.
- the requirement is the union of every job's effective grant — its
  own `permissions:` block, or the workflow-level default when it
  declares none. `uses:` jobs count too: a nested callee's ask chains
  up through the workflow to its caller.
- a **blanket** ask (`read-all`, `write-all`) is answered by a blanket
  grant alone. Proving an enumerated caller sufficient would need the
  platform's full scope vocabulary, and a vocabulary hardcoded in the
  tool goes stale the next time the platform adds a scope — silently,
  in the direction that under-reports. The join says so instead of
  guessing.
- every degraded shape is a finding, never a skip: a workflow file
  that will not parse (`workflow-shape`), a call the grammar cannot
  read (`call-shape`), a callee absent from the tree
  (`callee-absent`), present but unparsable (`callee-unreadable`), or
  present and declaring no `workflow_call` trigger
  (`callee-not-callable`). An unchecked grant reporting green is the
  failure class the join exists to remove.
- a run that examined no workflow file at all seals CANNOT_JUDGE: a
  wrong path, an empty checkout and a narrowed credential all look
  identical from inside, and none of them may exit like a pass. A
  declared reusable tree the run holds no file from is refused for the
  same reason.

## The signerCertificates section

The signer-certificate watch (stele#387). A signing workflow's
identity is the subject a certificate authority puts in every
certificate it issues to that workflow, and a certificate
transparency log records every one of them. A certificate minted
by a push nobody reviewed looks, in the log, exactly like one minted
by a release: so every certificate the log holds for a declared
signer is reconciled against a signing the declared population
performed, and one that does not reconcile is a finding. Declaring
the section declares the obligation.

```json policy-fragment
"signerCertificates": {
  "log": "https://ctfe.sigstore.dev/2022",
  "signers": [
    {
      "workflow": "example-org/signer/.github/workflows/sign.yml",
      "callers": ["example-org/.github"]
    },
    {
      "workflow": "example-org/signer/.github/workflows/sign-source.yml",
      "callers": ["example-org/.github", "example-org/tools"]
    }
  ]
}
```

- `log` — the certificate transparency log's base URL, spelled
  exactly as the trusted root spells it ([trusted-root.md](trusted-root.md)):
  the root is what holds the log's key, so a URL it does not name is
  refused, never read unverified. https only, and nothing past the
  path — entries are not proven one by one against the tree head, so
  the transport is what keeps one from being dropped in flight.
- `signers` — the signing workflows watched, at least one. Each
  `workflow` is `owner/repo/path` as a caller names it in `uses:`,
  without the ref; the subject a certificate must carry to be this
  signer's is the forge's web origin, the workflow, then `@`. A list
  because how many signing workflows an organisation runs is policy,
  and each has its own callers: every certificate is matched to
  exactly one entry by its subject, and judged against that entry's
  `callers` alone. A workflow named twice is refused.
- `signers[].callers` — the `owner/name` repositories whose workflows
  may call that signer, at least one: a signer nobody may call
  reconciles no certificate.

The identity is the subject AND the issuer: a certificate for the
subject from an issuer other than the policy's top-level `issuer` is not
the declared identity. The population is the root `population`, opened
at the roster door (see
[Which door a target opens](#which-door-a-target-opens)).

### The reconciliation

Only the run id and the Build Signer Digest D are taken from the
certificate; everything else is read from the forge. A certificate
reconciles only when all seven hold, each a finding by its own name
when it does not:

| condition | holds when |
| --- | --- |
| `run` | the run in the certificate exists, in a repository of the population |
| `foreign` | every reusable workflow the run called belongs to a `callers` repository or is the signer workflow |
| `signer-in-run` | the run called the signer workflow at exactly D |
| `caller-branch` | every candidate caller file is at a commit on its repository's default branch |
| `chain` | at least one candidate, read at that commit, has a `uses:` of the signer workflow pinned to D |
| `direct` | outside `callers`, the run's top-level workflow does not call the signer itself |
| `signer-branch` | D is on the signer repository's default branch |

The candidates are the `callers` workflows the run called and — when
the run is in a `callers` repository — its own top-level workflow at
the run's head commit. "On the default branch" is decided from the
repository's default branch as the forge names it and the fetched
history of every branch at full depth: a commit that history does not
hold is on no branch — a branch pushed, a certificate minted, the
branch deleted — and fails `signer-branch` or `caller-branch` like any
commit off the branch. Workflow files are read through the one
workflow reader, by the platform's grammar: a candidate that is
absent or does not parse pins nothing, and a top-level workflow that
is absent or does not parse cannot be shown not to call the signer,
so it fails `direct`. A certificate whose claims cannot be read at
all is still a match and fails `signer-in-run` naming why.

A run the forge answers 404 for is a finding on `run`: deleted cannot
be told from never existed. Any other read that cannot be completed
is not a finding. Each finding's subject is `CT index <n>`, its
assertion the condition, and its detail the reason, the log, and the
claims the certificate carried.

### The reader and its checkpoint

`stele assert signer-certificates --policy <file> --checkpoint <file>
--org|--repo [--start-at <tree size>] [--budget <duration>]`, with
the trusted-root flags every verifying verb takes.

- The log's signed tree head is verified against the trusted root's
  key for the log, and proven consistent with the head the checkpoint
  recorded (get-sth-consistency) before any entry is read. A head
  that does not extend the checkpoint's — a smaller tree, the same
  size with another root, a proof that does not verify — is refused
  by name and the checkpoint is left as it was.

- Entries are read a page at a time, advancing by the number each
  answer actually carried, and the last index read is `tree_size - 1`.
  A log caps its answers and the cap is not the request
  (`ctfe.sigstore.dev` served at most a thousand, aligned to multiples
  of a thousand, on 2026-11-17). An answer with no entries before the
  end is an error, never a loop.

- The range is judged in chunks of at most 10,000 entries. A chunk is
  done when every entry in it has been scanned and every match in it
  reconciled; then the checkpoint is rewritten whole and atomically,
  and only then are its findings recorded. Memory is bounded by one
  chunk, never by the range.

- The checkpoint is stele's own document, carrying its own version
  ([versioning.md](versioning.md)):

  ```json
  {"schema": 1, "log": "https://ctfe.sigstore.dev/2022",
   "treeHead": {"treeSize": 447703932, "timestamp": 1794921660000,
     "rootHash": "<base64>", "signature": "<base64>"},
   "next": 445241315}
  ```

  `treeHead` is the last head this reader verified, `next` the first
  index not yet judged — everything below it was. Where the file is
  kept between runs, and who is told about a finding, are the
  caller's.

- **No checkpoint and no `--start-at` is a refusal by name.**
  `--start-at` founds a new checkpoint at that tree size and is
  refused when the checkpoint file exists: starting is a decision a
  person makes, never one a missing file makes.

- A 429 is the log's pace and never a judgment — classified by the
  one definition of a throttle every reader in stele shares, its
  evidence printed with the refusal. A 5xx is the log failing, retried
  on the same ladder and counted apart. Either way a wait the log
  names (`Retry-After`) is honoured, else the reader backs off from
  five seconds, doubling to a minute. `--budget` (default 20m) bounds
  the run; when the next wait would reach it, the run stops at its
  last done chunk.

### Outcomes

The existing report and exit codes. The population is the range: the
entries between the checkpoint the run started from and the head it
verified, which the log declared in a signed statement.

- **0 PASS** — judged to the head it read, every match reconciled.
- **1 FAIL** — at least one certificate does not reconcile. The
  checkpoint still advances: a finding is a judgment.
- **4 CANNOT_JUDGE** — a range is outstanding: the budget ended, the
  log or the forge throttled, a read did not complete. The report's
  facts name the outstanding range, why the run stopped, and the tree
  head the checkpoint now records; everything before the checkpoint's
  `next` was judged. A backlog is a normal state — it costs runs,
  never memory, and is reported outstanding, never as a failure of
  what was read. A run that stops partway still carries the findings
  of every chunk it finished, under CANNOT_JUDGE: a caller acting on
  findings reads the report's findings, whatever its verdict, because
  the next run starts past them.

## The published section

The published-bytes proof (stele#392): every file subject a release
declares is pulled back from the store that serves it and its bytes
compared to the digest the build recorded, and every image subject's
advertised tag is asked of its registry and compared to the attested
index. The manifest the proof passes is what the signer attests next,
so the attested subject is what shipped. Declaring the section is
what `stele assert published` needs; absent, the target refuses at
use by name, because which registry serves which file is this
document's to say.

```json policy-fragment
"published": {
  "registries": [
    {
      "extension": ".crate",
      "coordinate": "file",
      "url": "https://static.crates.io/crates/{name}/{name}-{version}.crate"
    },
    {
      "extension": ".tgz",
      "coordinate": "declared",
      "url": "https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz"
    }
  ]
}
```

- `registries` — the stores that serve files, each claiming subjects
  by `extension`. One subject, one registry: an extension that ends
  another (`.gz` beside `.tar.gz`) is refused at load. The list may
  be empty — an organisation whose files are all release assets
  declares none.
- `url` — an https URL template. Its vocabulary is closed and refused
  at load: `{file}` (the subject's file name), `{name}` and
  `{version}` (the package coordinate) and `{basename}` (`{name}`
  after its last `/`, an npm scope's unscoped name). Placeholders
  live in the path alone — one in the host, a query or a fragment
  refuses, because a subject must never choose where it is fetched
  from — and each value is escaped segment by segment, a segment that
  is empty, `.` or `..` refused.
- `coordinate` — where `{name}` and `{version}` come from, required
  when the template uses them. `file` reads them out of the subject's
  name, `<name>-<version><extension>`, the version being the first
  split whose remainder is a semantic version (so `foo-bar-1.0.0-rc.1`
  is `foo-bar` at `1.0.0-rc.1`). `declared` takes the package the
  caller declares for that extension (`--package
  <extension>=<name>@<version>`, split at the last `@`), because some
  packers mangle the name into the file: a scoped npm package packs as
  `scope-name-<version>.tgz`.

A file no registry claims is a release asset when the caller declares
the release (`--release-tag`), fetched from the forge's public
download address, and refused when it does not: there is no path on
which a subject is skipped. Images need no entry: content addressing
already proves an image's bytes, and the tag binding is the one claim
it does not make. The reference is held to the OCI grammar with every
part spelled out, never to a registry this document would have to
name.

The waiting rule is the engine's, not this section's: a 404 is "not
served yet" — a store answers one for a while after it accepted a
publish — and is waited on, `min(attempt × 10s, 60s)` a nap, for ten
minutes in all; anything else (a 5xx, a throttle, a refused
connection) gets three tries, ten and twenty seconds apart unless the
host named its own wait, and is then named. A throttle is classified
where every host's is (`internal/gh`), and its named wait honoured.

The target (`stele assert published --policy --repo [--subjects
--images --release-tag --package --mode --rehearsal --out]`):

- **refusals of the input** (exit 2) come before any store is asked:
  a record that is not `<64 hex>  <name>`, an image list that is not
  `[{image, tag, digest}]`, a subject no registry claims with no
  release declared, a declared-coordinate subject with no package, an
  empty proof, and a rehearsal asked for a verdict
  (`--mode verdict --rehearsal`).
- **FAIL** (exit 1) — a store served other bytes than were built
  (`published-bytes`), or a tag names another index, or nothing
  (`tag-binding`). The walk goes on past divergence.
- **CANNOT_JUDGE** (exit 4) — a store would not answer within the
  rule: the file's 404 outlived the budget, or three tries failed, or
  the registry could not be asked about a tag (`published-read`,
  naming why). The walk stops there — every further ask would wait out
  the same rule — and carries what it judged before.
- on PASS, `--out` receives the proven manifest: the report's judged
  set, sha256sum lines re-derived from what was served, image lines
  carrying the untagged reference the signer attests. Nothing is
  written on any other verdict.
- `--rehearsal` (bytes mode only) proves nothing and says so per
  subject: nothing was published, so the manifest passes through
  unproved and no report is sealed.

## What is deliberately absent

- **Signer commit digests** — derived from the consuming tree's
  pins at invocation, never written (above).
- **Enrichment predicate CONTENTS** (which lock file, which base-image
  majors, how each digest is computed) — `emit`'s write-side concern.
  `build.enrichment` declares only the EXPECTATIONS a reader holds the
  claim to: which names are owed and which are allowed. The distinction
  is the derivation boundary — a verifier that knew how to compute the
  contents would be the writer inverted (stele#86). `stele emit
  enrichment` computes the claim: every name it emits is held to this
  closed set, and where each name's bytes come from (a file of the
  policy tree or of the released source, or rows of a TOML table file
  for the keys the build consumed) is the caller's typed input, never a
  key here. The registry byte-proof templates are [the `published`
  section](#the-published-section)'s.
- **Per-name digest discipline in `build.enrichment`** — whether a
  given claimed dependency owes a digest. A digestless entry is legal
  in the shape (identified by `uri` alone), which is how an image
  named by a separately-digested mapping file travels. Making that a
  policy field was considered and left out: it is one bit per name in
  service of a distinction no org has yet needed to draw, and the
  shape already refuses an entry with neither name nor address.
- **`slsaVersion`** — pinned `"1.2"` in code: it names the spec the
  implementation conforms to, and a policy cannot change what the
  code implements.

## Disagreements surfaced so far (method step 3)

1. **Positional source-revision read.** The bash reads the attested
   source revision from `resolvedDependencies[0].digest.gitCommit`.
   The provenance spec does not make `resolvedDependencies` ordered;
   the spec-derived implementation must select by content (the entry
   whose uri names the source repository), not by index. If real
   provenance ever carries a different first entry, the bash
   misreads — candidate live defect, to be confirmed in shadow mode.
2. **externalParameters expectations from run identity.** The bash
   asserts the provenance's workflow repository/ref/path equal its
   *own run's* — sound only because verifier and release share a
   run. A stranger's verifier cannot inherit that; deriving the
   expectation from the release coordinates (repo under
   verification, `refs/tags/{tag}`) is the spec-shaped equivalent
   and must agree with the bash on every real release. Any
   divergence is a finding, not a smoothing.
3. **Two source policies, briefly.** The first consumer's
   `source-policies/default.json` and this schema's
   `source.protectedBranches` said the same thing. This file was the
   successor; the shadow diff asserted they agreed, and the cutover
   deleted the other.

Items 4 to 7 come from the claims port (stele#40) and are recorded
under the same law: the bash is a reference, never an oracle, and
every divergence is written down rather than smoothed.

4. **Evidence was a hand-written projection.** `claims.sh` records
   matched tag rulesets as `{id, rules, conditions}` and belt-carried
   claims as `{via: "ci / ci", canon: <ref>}`. Both are written
   beside the matcher and can therefore omit a field that decided the
   claim — `bypass_actors` is absent from the immutability
   projection, and it is half of what that control *is*. The witness
   derivation carries exactly the examined paths, so the omission is
   unrepresentable.

   Measured, not predicted: run side by side against one recording of
   the live rules API for `monumental-archive/.github` (2026-08-18),
   both legs derive the same eight properties and the same continuity
   horizon, and the bash's `ORG_SOURCE_TAG_IMMUTABLE` evidence answers
   `has("bypass_actors") == false` where the witness answers `true`.
   Every published chain link carrying that property therefore records
   evidence that omits the field the claim rests on. Nothing consumes
   `controls[].evidence` programmatically — the emit and verify legs
   read `property` and require evidence to be non-empty — so this is a
   defect in what the ledger tells a reader, not in what it decided.

5. **Belt-carried controls were detected by grep.**
   `grep -q '^\[tasks."lint:dco"\]'` reads one legal spelling of a
   TOML table. Any other — different quoting, a dotted or inline
   table — under-claims. Fail-safe, still a defect, and the org
   already holds the opposing rule elsewhere (`resolve-oci-facts.sh`
   reads Cargo.toml with a parser, "the only reader that gets every
   form right").

6. **The blindness guard cited an org fact.** The bash refuses an
   empty tag read because *the org's* tag rulesets are known to
   exist. True, and unusable by anyone else. Declaring a property
   against a scope is the same statement in universal form, so the
   guard now derives from the policy and holds for every adopter.

7. **Continuity offsets were arithmetic in jq.** `updated_at`
   arrives with arbitrary UTC offsets and jq's date built-ins are
   UTC-only, so the bash applies the offset by hand from captured
   substrings. RFC 3339 parsing is a library call; the defect class
   goes with it.
