# When a version identifier moves

A stele-owned document is one of two kinds, and only one of them carries
a version number:

- a document **read or written by the stele in hand** carries none;
- a document **stored and read later by another stele** carries a number
  of its own.

## Live documents carry no number

> **The version of these four documents is the version of the stele that
> reads or writes them. They carry no number.**

| document | where |
| --- | --- |
| policy | `internal/policyfile`, [policy-schema.md](policy-schema.md) |
| report | `internal/report`, [report-schema.md](report-schema.md) |
| release plan | `internal/release`, [release-plan.md](release-plan.md) |
| population | `internal/population`, [population.md](population.md) |

The policy is read from the consuming tree as it stands now, by the
stele that tree pins. A report, a release plan and a population are
written fresh by the run that prints them, for a caller that pins the
stele it runs. There is no other stele's document to tell apart, so a
number would restate the pin and nothing else.

What holds a policy to the stele that reads it is the strict decoder and
the loader's validation. An unknown key is refused, a missing one is
refused, and the refusal names the key:

```console
$ stele verify policy --policy slsa/policy.json
policy: jsonx: decode: unknown object member name "newSection"
```

So a change to the policy's shape is one of these:

| change | what a committed policy meets | commit type |
| --- | --- | --- |
| a key added as optional | it loads | not breaking |
| a key removed, renamed, retyped or made required | the loader refuses and names the key | breaking, typed `!` |
| a key whose meaning changes | the key is **renamed in the same change**, so a policy written for the old meaning is refused and never misread | breaking, typed `!` |

A key removed, renamed or retyped on one of the three outputs is
breaking in the same way, for the caller that reads it. A key added to
one is not.

A policy uses a new key only once the stele it pins has that key: the pin
moves first, or in the same change.

## Asking whether a committed document still loads

A consumer pins a stele and commits a policy document beside it. When
the pin moves across a breaking change, that document may stop loading,
at the moment some unrelated verb runs. The question "does what I
committed still load against what I pin?" has its own entry point:

```console
stele verify policy --policy slsa/policy.json
```

A document that loads says nothing and exits 0 — silence is the
whole answer. Any other exit prints the engine's own refusal,
verbatim.

The command is offline and side-effect-free: it reads one file, runs the
loader every policy-reading verb uses, and exits. It reaches no network,
no repository and no evidence store, so it belongs in a lint task rather
than an audit.

**A guard must be this command, not a re-derivation.** There is one
policy document and one loader (`internal/policyfile`), and the check IS
that loader, never a second reader that agrees with it today. The pinned
binary is the authority; a pin is a pointer to it.

## Identifiers written into history keep their own numbers

A document that is stored and read later by another stele states which
shape it was written in, because the reader cannot know otherwise. One
rule says when such a number moves, applied to every one of them and
never judged locally per document (stele#107; the same reasoning as
"share the definition, never share the derivation"):

> **A version identifier moves when a reader of the old shape would
> misread the new one. Because stele's readers are strict — unknown
> fields are refused, by the jsonx contract — every key-set change is
> a misread. The number names the key set.**

The identifier is a **refusal boundary, not a compatibility hint**.
Pre-v1 there are no shims and no dual readers: a reader that implements
one version refuses every other, and it refuses **as a version mismatch,
by the gate**, never incidentally as an unknown-field error from the
strict decoder. The gate therefore runs structurally first:
`jsonx.DecodeVersioned` peeks the declared version tolerantly before the
strict decode.

Three documents carry such a number, each its own, so that a change to
one never renumbers another:

| identifier | why it is stored, and what moving it costs |
| --- | --- |
| chain note `version` (`internal/chain`, [chain-format.md](chain-format.md)) | Notes live in a walked ledger. Moving the number means re-emitting every link. |
| evidence-manifest `schema` (`internal/evidence`) | Manifests are published assets on releases that already shipped. They are immutable, so moving the number leaves every one of them at the shape it was written in. It moved to 2 when entries gained their type (stele#156), to 3 when they gained the class that built them (stele#185), to 4 when they gained the target that produced them (stele#223), and to 5 when a release could name what it published to a registry (stele#329). |
| signer-certificates checkpoint `schema` (`internal/ctlog`, [policy-schema.md](policy-schema.md#the-signercertificates-section)) | A checkpoint persists between runs wherever its caller keeps it, and is the judged prefix of a log. Moving the number orphans every watch's checkpoint, and the only way back is a person re-founding it by `--start-at` — a gap in the watch. It is 1 (stele#387). |

All three therefore move only when their OWN shape moves, under the
same rule. History is honest about what it holds; it is never renumbered
to match a document it has nothing to do with.

Where the two differ is what can be done about the documents already
written. A chain note is mutable and unattested, so a number moving
means re-emitting the ledger. **A published manifest cannot be
re-emitted at all**: it is an immutable release asset, pinned by digest
in the release's checksum manifest and attested under the signer's
identity at release time. So the number selects nothing: the reader
implements the one schema it writes and refuses any other by its number.
A release in another shape is before its repository's declared start,
the policy's
[`releasesFrom`](policy-schema.md#releasesfrom), and a change of shape
moves each start to the first release published in the new one
(stele#677).

## Predicate type URIs

An org-owned predicate type URI (`…/attestations/<name>/v<N>`) is a
schema identifier for the predicate's field set — the one identifier
a *stranger* keys off inside a signed statement. The same rule
applies: a key-set change to the predicate moves the URI's version
segment.

Two consequences, both structural:

- **The URI is policy data, never a literal in stele code**
  (`source.provenancePredicateType`, `trust.decision.predicateType`,
  and kin). Moving it is a policy edit — zero code changes — and
  stele declares exactly one predicate type per obligation, so under
  a bumped URI an old-version claim is simply not found and the leg
  refuses with "no claim covers this subject". The URI bump and the
  re-emission that makes live evidence match are one action, not two.
- **Signed history is never healed to match.** Statements already
  signed under the old URI remain the accurate name of the shape they
  actually carry. Only the live side moves.

The **source-provenance predicate is a mirror**: its URI version
segment tracks the chain note version, because the predicate IS the
note's statement payload and the two have only ever changed
together. One number, defined once, read in two places — so an
adopter whose notes are at version 3 names that predicate `/v3` in
its own namespace. This is a mirror, not a naming mandate: the
namespace and spelling are the adopter's, only the number is fixed.

## Where a tree mirrors its release version

A release's version comes from the git history, and a tree's manifests
mirror it. `derive bump` names the kind of tree it found (`kind=`), and
the kind says which fields are mirrors:

| kind | the root's mirrors |
| --- | --- |
| `cargo-workspace` | `workspace.package.version`, and the `version` of each `[workspace.dependencies]` entry that has a `path` |
| `cargo-package` | `package.version` |
| `cargo-virtual-workspace` | none: a `[workspace]` table with neither version above, whose members each state their own |
| `none` | none: there is no `Cargo.toml`, and tags are the only version source |

A root `CITATION.cff` adds its `version` under every kind.

A virtual workspace has no root version, so every mode that needs one
refuses it: a rewrite, `--check` and `--expect` without
`--manifest-dir`, `derive release-plan`, and the `--machinery-tree` of
`emit manifest`. One member is judged by its own version:

```console
$ stele derive bump --git-dir . --check --expect 0.9.0 --manifest-dir crates/a
kind=cargo-virtual-workspace
judging crates/a/Cargo.toml package.version = "0.9.0"
check=ok
every judged mirror carries 0.9.0
```

`--manifest-dir` judges and never writes. Writing a member's version is
not built.

## Explicitly out of scope

`in-toto.io/Statement/v1`, `slsa.dev/provenance/v1`,
`slsa.dev/verification_summary/v1` and every other spec-owned URI are
versioned by their owners. They are never bumped here, whatever their
field sets do.

## When an obligation begins

A declared obligation needs an answer to "from when" for the same
reason a stored format needs a number: releases exist from before it.
There is one answer for all of them. A repository declares its first
judged release ([`releasesFrom`](policy-schema.md#releasesfrom)), and
every release from there owes everything the policy declares. An
organisation that adds an obligation moves the starts to the first
releases that carry it.

It also conditions predicate-URI bumps: a bumped URI makes pre-bump
attestations unfindable (one predicate type per obligation, no dual
reader), so a bump moves the starts to the first releases signed under
the new URI.
