# The VEX join: comparing package identities

A triage decision excuses an advisory finding when the two name the
same thing. This document is the one written statement of when they
do — the rule every implementation of the join must reach the same
answer under, whether it reads an OpenVEX document in Go here or
somewhere else in another language.

What the join MEANS for a report — the exact `(advisory, package,
version)` triple, the empty set deciding nothing, a matched decision
appearing as a declared exception and an unmatched one as stale — is in
[policy-schema.md](policy-schema.md#the-blastradius-section). This
document is narrower, and answers two questions:

1. Given a finding and a decision, when are their package identities
   equal?
2. Given a decision that matches, does it EXCUSE the finding?

They are separate questions and a join has to answer both. Answering
only the first excuses a finding on the strength of a statement that
may be admitting it.

## The rule

The key is the triple `(advisory, package, version)`. Two of its three
parts compare verbatim, byte for byte:

- **advisory** — an identifier in the issuing database's own
  vocabulary (`CVE-2026-0001`, `GO-2026-0001`, `RUSTSEC-2021-0127`).
  Nothing normalises it.
- **version** — compared as a string, never parsed. No purl type
  declares versions case-insensitive, and an ecosystem's version
  vocabulary may be case-significant: Go's `v1.0.0-RC1` and
  `v1.0.0-rc1` are different prereleases of one module.

**The package name compares in its ecosystem's canonical form.** That
form is a per-type fact, stated by the purl spec's definition of the
type, and it is the whole of the rule:

| purl type | name comparison | canonical form |
| --- | --- | --- |
| `golang` | case-insensitive | lowercased |
| every other type | case-sensitive | as written |

The default is case-SENSITIVE. A purl name is compared as it was
written unless that type's spec definition says otherwise, so a type
whose definition nobody has read against this table folds nothing.
That is the safe direction, and the asymmetry is the reason: a fold
that fails to happen leaves a finding undecided, which is loud and
lands in front of a human; a fold that happens wrongly excuses a
vulnerability in some OTHER package, silently. A type joins the first
column when its purl type definition declares its names
case-insensitive — never because a graph happened to need it.

## Which component a statement decides

Before the triple can be compared, the decision side has to know
WHICH component a statement decides. OpenVEX lets a statement name a
product and, inside it, the subcomponents it is about. The rule is
one sentence:

**A statement decides the triple `(advisory, package, version)` of
its SUBCOMPONENT when its product carries subcomponents, and of its
PRODUCT when it carries none.** A product carrying several
subcomponents decides each of them.

The two shapes this covers are the two places decisions are written:

- A **published** document — the one a release or a stream carries
  beside its inventories — names the shipped artifact as the product
  and the decided dependency as its subcomponent. That is OpenVEX's
  shape for a statement about a release, and the product is what an
  outside consumer matches on. Under the rule the product decides
  nothing: it says which artifact the statement is about, and is free
  text as far as this join is concerned.
- A hand-written **source** decision is about the dependency alone,
  so the dependency is the product and there are no subcomponents.

Nothing in the rule depends on how a publisher names its products,
and a document written by another tool in the same OpenVEX shape
reads exactly as one stele wrote. A component with no `@id` names
nothing and decides nothing.

The two kinds of document are then read with two differences, and
only two:

| | source decision | published document |
| --- | --- | --- |
| one triple decided more than once | a contradiction: refused, "retire one" | one decided triple: a document states it once per product it ships |
| deciding component is not a versioned package URL | refused, naming the statement index | returned to the caller by origin and statement index; the read carries on |

A source decision was written by a human to decide something, so a
statement that decides nothing is that document's defect. A published
document may speak about things this join does not scan, so a
statement it cannot read is named and reported, never silently
dropped and never allowed to stop the read. In both, a statement
missing its vulnerability, its status or its moment is an error.

The level join (`stele level`, dependency track) is at the grain of
the release: a finding is triaged when the release's published
decisions decide its triple, whichever product the statement names.

## The two vocabularies

The two sides of the join do not describe an ecosystem the same way,
and each side must fold on what it has:

- A **decision** names a purl `type` — it is reading a package URL,
  which carries the type in its own syntax (`pkg:golang/…`). No caller
  supplies it; the document states it.
- A **finding** names the scanner's ecosystem, in OSV's vocabulary
  (`Go`, `crates.io`, `npm`, `Debian:12`). OSV qualifies distro
  ecosystems with a release, which names no different ecosystem: the
  label is read up to the first `:`.

So `Go` (OSV) and `golang` (purl) name one ecosystem, and both fold.
Ecosystem labels are matched case-insensitively; package names are
not, except by the rule above.

## Why the join folds and the producer does not

The purl golang type declares its namespace and name lowercased. An
SBOM emitter that mints `pkg:golang/github.com/masterminds/semver/v3`
for the module `github.com/Masterminds/semver/v3` is therefore
producing the canonical form, correctly — and a consumer that then
matches it byte-for-byte against the module path a scanner reports is
the defective half. The spec is the bar, so the join is what moved
(stele#201).

The practical consequence is the point: a decision authored the
natural way — product purl copied out of the published SBOM, which is
where the affected inventory is read — joins the finding for the same
module. Before the fold it silently excused nothing for any module
whose path carries an uppercase letter.

A report's finding ID therefore carries the canonical name, so an ID
read out of a report is a name a decision can be written against; the
finding's own detail line carries the module path as the scanner
reported it, which is the spelling a reader will find in a manifest.
Both facts are present and neither is invented.

## Which decisions excuse

A decision that matches a finding has still only answered "somebody
looked at this". Whether it CLEARS the finding is one further
question, asked of its status: **does the status deny that the
advisory applies to the product?** Only a denial excuses.

| status | excuses | why |
| --- | --- | --- |
| `not_affected` | yes | OpenVEX's denial |
| `false_positive` | yes | the same denial in another dialect's spelling |
| `affected` | no | an admission — it states the finding is real |
| `under_investigation` | no | a judgment not yet made |
| `fixed` | no | see below |
| anything else | no | an unrecognised judgment is not one to act on |

`fixed` is the row worth stating explicitly, because it reads like an
exit and is not one. It claims the product was remediated, which is
not a denial that the advisory applies — and the join only meets a
decision where a scan CURRENTLY reports that exact triple, so a
`fixed` statement matching a live finding is a remediation claim the
scanner in hand has just disproved. Excusing on it would let a stale
claim silence the evidence that refutes it.

`false_positive` is not OpenVEX v0.2.0 vocabulary; it is what some
other VEX dialects call the same denial, and reading it as one is a
deliberate choice so a decision written in that spelling does not
silently decide nothing.

**A decision that matches and does not excuse is reported, never
silent.** It belongs on the finding it failed to excuse — a red
finding whose reader cannot tell that somebody already looked at it
and wrote something down is how one advisory gets triaged twice.

## Implementing this join a second time

Anything reading these decisions alongside another scanner must reach
the same answers, or an org acquires two dialects and a decision
excuses a finding in one place and not the other. To agree:

1. Decide the subcomponent when the product carries any, the product
   when it carries none (above).
2. Compare `advisory` and `version` verbatim.
3. Lowercase the package name on BOTH sides when the ecosystem is
   golang (purl type `golang`, OSV ecosystem `Go`), by the table
   above. Folding one side only is the original defect wearing a
   patch: the sides still disagree, just about different inputs.
4. Fold nothing else, and treat an unrecognised ecosystem as
   case-sensitive.
5. Excuse only on a denying status, by the table above, and report a
   matching decision that does not excuse.
6. Treat two SOURCE decisions that fold to one identity as what they
   are — two judgments on one finding, which is a contradiction to
   surface, not a race for file order to settle. A published document
   repeating one decision per shipped product is not that.
7. Scan one ecosystem, judge one ecosystem: a decision whose purl type
   your scanner cannot report on is not stale and not covered, it is
   out of scope, and it should produce nothing at all.

In this repository the rules are implemented once, in
`internal/vexjoin` (`decidingComponents` for which component a
statement decides, `Parse` and `ParsePublished` for the two readings,
`canonicalName` and `foldsNames` for identity, `Decision.Excuses` for
the status question), and every key on either
side is built through `KeyFromPurl` or `KeyFromFinding` so no caller
can spell the identity rule a second way.

Both `stele assert advisories` and `stele assert blast-radius` join on
that identity, and both ask `Decision.Excuses` the status question —
blast-radius since stele#222, which is why the status set is written
down in exactly one place and read from there by both.

## The scanners `assert advisories` reads

`stele assert advisories --scanner <name>` reads one scanner's
stream; absent, the name is `govulncheck`. Each reader says what a
finding IS and whether it gates, and nothing more: the decisions in
scope, the excuse rule above and the report are one code path for
every scanner (stele#515).

| `--scanner` | stream | purl type | a finding is | it gates when |
| --- | --- | --- | --- | --- |
| `govulncheck` | `govulncheck -json` | `golang` | one advisory against one module version, at the deepest level reached | a vulnerable symbol is called; weaker levels are excused as derived |
| `cargo-deny` | `cargo deny --format json check advisories` (stderr) | `cargo` | each `graphs` entry of an `error` diagnostic: `advisory.id` against that entry's `Krate.name` and `Krate.version` | always: cargo-deny has no reachability levels |

Decisions are scoped by the scanner's purl type (rule 7 above): a
`cargo` decision is out of a govulncheck run's world, and a `golang`
one out of a cargo-deny run's. A `cargo` name is compared as written.

For cargo-deny, a diagnostic of any severity other than `error`
gates nothing; the count of each severity is a fact of the report.
An `error` diagnostic with no `advisory` — a yanked crate — is
asserted by its `code` and the crate's purl, and no decision can
excuse it, because a decision is keyed by the advisory it decides.
cargo-deny exits 1 for a finding and for a failure alike, so the
stream is the only witness that the check finished: one with no
`summary` carrying `advisories`, one whose `advisories.errors`
differs from the number of `error` diagnostics read, or a line that
is not JSON is `CANNOT_JUDGE`. The stream states no advisory
database, so the report carries no `db` fact for it.

**Every producer of an assertion that must meet a decision's exception
builds that assertion from `Key.String()`** — the report layer matches
exceptions to findings by string, so the invariant holds by sharing
the one definition of the identity, never by two sites spelling it
alike. A hand-spelled assertion is the stele#201 defect class in a new
seam; a mismatch there can only fail to excuse, loudly, and no
near-match heuristic belongs in the report layer to soften it.
