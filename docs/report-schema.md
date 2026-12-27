# The report document: the shared verdict shape

The JSON document every judging verb emits — `verify`, `assert` and
`level` alike — and that `assert` also consumes.
One shape for producer and consumer is the single-binary
argument (.github#392 §7) applied to output: the verb that asserts
"this verifies" reads the same document the verifier wrote.

The model lives in `internal/report`; the sealed constructor is the
spec's enforcement. This file records the wire shape and the four
laws it encodes, so a schema change is a reviewed edit here first.

## The four laws (types, not discipline)

1. **Population**: a run that judged zero subjects cannot report
   `PASS` — it reports `CANNOT_JUDGE`. A population always names how
   the subject set was obtained (`evidence`, `listing`, `declared`),
   because "what a narrowed credential happened to show" and "the
   declared population" are different claims. A `declared` population
   that mismatches its expectation in either direction is
   `CANNOT_JUDGE`: an unseen subject is unchecked, not clean; a
   surplus one means the declaration is stale.

   For the org-corpus verbs the subject set is repositories, and it is
   resolved once — by name, in both directions — before any walk begins
   ([the `population` section](policy-schema.md#population)). A
   divergence there is not a finding inside a walk but a refusal to
   start one, sealed `CANNOT_JUDGE` with the repositories named: a run
   that does not know its own population cannot judge one.

2. **Canary**: a run that declares a known-positive and does not
   reproduce it cannot see, and reports `CANNOT_JUDGE` regardless of
   everything else it found.

3. **Exceptions**: `declared` exceptions come only from a committed
   file a human edited under review; `derived` exceptions come only
   from engine logic and name their evidence. An exception matching no
   finding is reported, never silently carried — as a claim addressed
   to whoever could act on it, which is why only `declared` exceptions
   reach the stale and unexercised buckets. A finding several
   exceptions answer credits every one of them (stele#220).

4. **Coverage**: a walk records every check it PERFORMED, not only the
   checks that failed — through `Journal`, the one door a finding
   reaches a report by. That is what makes law 3's report honest: an
   unmatched exception whose check ran clean is `staleExceptions`, a
   retirement candidate; one whose check this run never performed is
   `unexercisedExceptions`, and the run says nothing about it. Calling
   the second stale would be a retirement claim made without evidence
   — law 1's defect, one level down (stele#147). A walk that discovers
   rather than enumerating (the SBOM scan) records a subject as SWEPT,
   which answers for every assertion on it.

Neither exception bucket changes the verdict: `FAIL` means evidence is
missing, never that the paperwork lags.

`FAIL` and `CANNOT_JUDGE` are distinct verdicts because "I found
divergence" and "I could not look" must never be conflated by a
caller. Process exit codes are the CLI's business, not the
document's.

## Wire shape

One JSON object, one trailing newline. Optional fields are absent,
never null.

```json
{
  "target": "verify vsa",
  "subject": "acme/widget@v1.2.3",
  "verdict": "PASS | FAIL | CANNOT_JUDGE",
  "population": {
    "size": 3,
    "expected": 4,
    "source": "evidence | listing | declared",
    "detail": "release subjects"
  },
  "canary": { "key": "RUSTSEC-2021-0127", "seen": true },
  "facts": [ { "name": "verifiedLevels", "value": "SLSA_BUILD_LEVEL_3" } ],
  "findings": [
    {
      "subject": "app.tar.gz",
      "assertion": "vsa",
      "expected": "…",
      "actual": "…",
      "detail": "…"
    }
  ],
  "excused": [ { "finding": { "…": "…" }, "exception": { "…": "…" } } ],
  "staleExceptions": [
    { "kind": "declared", "subject": "…", "assertion": "…", "origin": "debt.txt:3" }
  ],
  "unexercisedExceptions": [
    { "kind": "declared", "subject": "…", "assertion": "…", "origin": "debt.txt:9" }
  ],
  "judged": [ { "…": "…" } ]
}
```

The document carries no version number: its version is the version of the
stele that wrote it ([docs/versioning.md](versioning.md)).

- `target` — the judging mode that produced the document.

- `subject` — what was judged, as the mode names it.

- `population.expected` — present only for `declared` populations.

- `canary` — present only when a canary was declared.

- `facts` — information beside the verdict (a computed level, a
  source revision, a link count), never part of the judgment.

- `findings` — the unexcused divergences. Under `CANNOT_JUDGE`,
  findings gathered before sight was lost are still carried: partial
  sight is reported, never laundered into either verdict.

- `excused` — every excused finding beside the exception that excused
  it; an excuse is visible, never a deletion. A finding several
  exceptions answer appears once **per exception**: excusing is not a
  race, and the entries are the observation, not a ruling about which
  excuse "really" applied. A declared line paired here beside a
  derivation over the same coordinate is the signal that the machinery
  has outgrown the line — read it and retire the line (stele#220).

- `staleExceptions` — declared excuses whose check this run performed
  and found clean: retire them. `declared` only; nobody can retire
  engine logic, so a derived exception is never listed here.

- `unexercisedExceptions` — declared excuses this run did not look for.
  Not a retirement candidate and not an error: a single-repository run
  answers only for that repository, and a release before its start was
  never asked anything. `declared` only, for the same reason: both buckets
  address the human holding the committed file.

- `judged` — the collapsed, validated input set the run judged, in the
  mode's own shape, present only where a mode declares one. Where
  `population` says how many subjects a run covered and how the set
  was obtained, this says what the set WAS. Information beside the
  verdict, like `facts`: it can move no judgment.

  It exists so a consumer that iterates a judgment's inputs iterates
  what PASSED judgment rather than its own second reading of the same
  raw bytes (stele#151: a publish guard judged the collapsed inventory
  plan set while the derivation loop beside it re-collapsed the same
  files with `jq -s 'add | unique'` — two derivations of one set,
  agreeing by luck). The engine renders the set once; the document
  carries that rendering, and a `--out` file carries the same bytes
  back out, so the two cannot disagree.

## What `verify --json` puts in it

| mode | population | facts |
| --- | --- | --- |
| `release` | release subjects (manifest size) | `sourceRevision`, `coverage`, `subjects` |
| `vsa` | release subjects (manifest size) | `verifiedLevels`, `coverage`, `subjects`, `sourceRevision` |
| `chain` | the one branch ref under walk | `links`, `identityChangedAt` (only when the chain changed its source-signing identity) |

## What `verify repro` puts in it

The reproducibility comparison (stele#96) seals one report: subject
`owner/repo@tag`, population sized by the released manifest's BUILD
SUBJECTS (an empty subject population is `CANNOT_JUDGE` by law 1,
never a pass — a repro claim over nothing is not a proof), and one
finding per artifact that failed to reproduce, typed in the
assertion — `repro/diverged` (both digests carried in
`expected`/`actual`), `repro/absent-from-rebuild`, and
`repro/extra-in-rebuild` (the artifact SET diverged, a different
defect from a byte difference). An artifact the release published
outside the scope under test is neither: it produces nothing, because
"not under test" and "never shipped" are different facts (stele#223).
`rebuiltArtifacts` rides as a fact, beside `subjectTyping`: `manifest`
where the released manifest typed its own entries, `policy` where an
untyped one was classified through the org's declared evidence
vocabulary (stele#156). The release's evidence documents are never in
the population — a Sigstore bundle cannot rebuild bit-for-bit, and
that is a security property.

A run that declares its rebuild targets (`--targets`) seals a
**declared** population instead: `size` is how many declared targets
the release could place, `expected` is how many were declared, and the
shortfall between them is `CANNOT_JUDGE` through law 1 rather than
through a rule of its own. Each unplaceable target is named in a
`repro/target-not-typed` finding — a count cannot say which target
went unjudged — and `targetScope` carries the declaration while
`judgedArtifacts` carries what it resolved to, since the size now
counts targets and a reader must not have to infer the artifacts. A
target nobody declared reaches none of these: no finding, no count, no
cell.

A run with `--targets` given and blank is refused rather than read as
no declaration: omitting the flag claims the rebuild covered every
target, and an empty value would make that claim by accident.

### The pre-release form

`--classes` selects the pre-release form (stele#401): the FIRST build
against the rebuild, before anything is published. Each requested class
arrives as `--first <class>=<path>` and `--rebuild <class>=<path>`, and
what each is comes from the class's declared `subjects` in the policy
`--policy` names: a sha256sum manifest for a `files` class, and for a
`registry` class the directory of digest files its legs wrote, read in
its declared `form` (`document` or `bare-digest`). A class the policy
does not declare, or declares with no `subjects`, is refused by name.
The same comparison engine judges it: the first build is the population,
and each artifact is one typed finding in the same `repro/…` vocabulary,
where `repro/extra-in-rebuild` reads as "absent from the first build". A
registry subject is named `<class>/<leg>`, so a finding says which
architecture or major it is about.

The population is the first build's subjects across the compared
classes, and the facts are `form` = `pre-release`, `classesCompared`,
`judgedArtifacts`, and `rehearsalNotCompared` when `--rehearsal`
declared that the run pushed no image and its registry classes were
not compared. A requested class one build produced nothing for, and a
run that compared nothing, are refused by name (exit 1) before any
comparison runs: an empty proof is not a proof.

The rebuild itself is orchestration and stays with the caller; SLSA
v1.2 names verified reproducibility only as a future-directions
candidate, so this verdict is information — it claims no level and
feeds none.

## What `stele level --json` puts in it

One report per track (`docs/level.md`). The population is the
subjects or branches **with a determinable ladder**, so a track that
lost sight before any level held is short-covered and seals `CANNOT_JUDGE`
through the coverage law rather than through a second rule.

An `--org` run that could not enumerate its population at all — a
listing that tore, or a declaration and a listing that do not
reconcile — seals with the cause as a `population` finding rather
than only on the log. "Nobody could look" and "nobody is here" are
opposite facts, and a board that merged them would be reading a
number nobody measured.

Every track's report carries `level`, `specStatus`, `ladder`,
`sealedAt`, one fact named for each requirement, and
`requirementCoverage`; the source track's subject names the branch
measured, `owner/repo@refs/heads/<branch>`. A report over `--org` names
its members in place of the requirements, and its `weakest`.

- `level` — the computed scalar, in the spec's `SlsaResult`
  vocabulary.
- `atLeast` — the minimum the run was held to, present only where
  `--at-least` gave one. A level below it, on evidence, is a finding:
  assertion `at-least`, `expected` what was asked and `actual` the level
  reached.
- `atLeastUnseen` — the rung that kept that minimum from being answered
  and why, present only where nothing at or below it is refuted and the
  report seals `CANNOT_JUDGE`.
- `weakest` — the member that set a population's level.
- `boundary` — present where sight ends above the level reached: the
  level is then a floor.
- `ladder` — each level and its determination, e.g.
  `1:HELD 2:HELD 3:UNDETERMINED 4:UNCLAIMED`. A level with no account
  of how it was reached is a number, not a judgment.
- `specStatus` — `approved` for build and source, `draft` for
  dependency. The dependency track is not part of SLSA v1.2 and every
  output that carries its level says so.
- `sealedAt` — when the judgment was made, RFC 3339. The document
  states an instant; what counts as *stale* is the consumer's
  declaration, and a tool that judged its own output's age would be
  asserting an org convention.

`--shield <path>` writes a shields.io endpoint document beside the
report, from the same seal. There is deliberately no decoder from a
report document back into a report, so a render that parsed one could
be handed a forged verdict; both documents leave one seal instead.

Every mode also carries `trustedRoot` and `trustedRootSha256` — the
origin of the trust material this run held and the sha256 of the
document it resolved to (`docs/trusted-root.md`). They travel on
refusals too: a verification document that does not name its trust
material has not said what it proved, and a verb that resolves a root
over the network on an absent flag must say so out loud. `assert`'s
reports carry the same two whenever the walk had a cryptographic
half.

`coverage` is how far the subjects reach, set by the policy alone:
`exact` where it declares an `evidence` section, so a statement names
what the release claims and nothing else; `listed` where it does not, so
every subject is proven by its digest and what else a statement names is
not judged. `subjects` is whose list they are: `manifest`, the release's
own evidence; `listing`, every artifact the forge lists; `declared`, the
ones `build.artifacts` names; `given`, the caller's `--subjects`.

`vsa`'s `sourceRevision` is present only where the policy declares
`build.enrichment`: the commit the release was built from is a claim
the enrichment carries and a bare verdict does not.

A refusal seals as `FAIL` over the declared population with the
engine's message as the finding; a refusal before any population
existed (an empty subject manifest) seals as `CANNOT_JUDGE` by law 1.
With `--json` the progress lines move to stderr so stdout carries
exactly one document, or for `stele level` with no track named one for
each track, a line each; the exit code contract is unchanged.

## What `assert plans` puts in it

The pre-publish inventory-plan judgment
([policy-schema.md](policy-schema.md#the-inventory-plan)) seals
`judged`: the collapsed, validated plan entries, canonicalised and
ordered by document. `--out <path>` writes exactly those bytes beside
the report, on `PASS` alone — the set exists to be iterated, and one
that failed judgment must not be there to iterate.

## Deliberately absent

A decoder. A consumer that trusts a `verdict` field it did not
compute would let a tampered document outrank the evidence; when
`assert` consumes reports it re-seals from parts, so a forged `PASS`
is unrepresentable there too.
