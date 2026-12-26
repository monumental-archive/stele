# The chain link: note format, version 3

SLSA v1.2 leaves source provenance "undefined and up to the SCSs to
determine" — and then requires, normatively at L2+, that the SCS
document the format and intent of every source provenance attestation
it produces, and how each can be used to reason about the properties
in the summary attestation. **This document is that format
documentation.** It specifies the bytes: the git note that carries one
chain link, the two statements inside it, the signing rule, and the
ledger semantics. It is implemented by `internal/chain` (the types and
refusals), `internal/emit` (the producer), and `internal/verify` (the
walk); the example documents below are validated against the
implementation by `internal/chain/doc_test.go`, so this file cannot
describe a note the engine refuses.

The universality boundary, stated once: this file specifies the
**format**. Which predicate type URI names the provenance, which
identity signs, which notes ref holds each protected branch's links, and
which `resourceUri` template the VSA carries are policy values
(`docs/policy-schema.md`); which refs an organization attests, who
founded its chains and when, and its heal history are that
organization's narrative, recorded in its own documentation.
Examples below use `acme` placeholders; no organization name is
normative here.

## The note

One chain link is one git note on the attested revision, in the notes
ref the policy declares for the branch the link attests
(`source.protectedBranches[].notesRef`). Each protected branch has its
own notes ref: a notes ref holds one note per commit, and a commit on
two branches owes each of them a link. The note is a JSON document:

```json note
{
  "version": 3,
  "provenance": {
    "payloadType": "application/vnd.in-toto+json",
    "statement": "e30=",
    "bundle": {"dsseEnvelope": {}}
  },
  "vsa": {
    "payloadType": "application/vnd.in-toto+json",
    "statement": "e30=",
    "bundle": {"dsseEnvelope": {}}
  }
}
```

| Field | Rule |
| --- | --- |
| `version` | Must be present and must be `3`. There is no other readable version: earlier formats were retired whole with their ledgers, which were re-emitted at each format bump (the .github#434 healing precedent). A reader that finds another version refuses; it never falls back. When this number moves is governed by [docs/versioning.md](versioning.md). |
| `provenance`, `vsa` | Both must be present. A link is provenance AND summary, never one alone. |
| `*.payloadType` | Must be `application/vnd.in-toto+json` — the in-toto statement media type, and the DSSE payload type the signature authenticates (below). |
| `*.statement` | The statement's exact JSON bytes, base64 (standard, padded) — base64 so the signed bytes survive any JSON re-encoding of the note. Must be present, non-empty, and decodable. |
| `*.bundle` | The Sigstore bundle proving the signature. Must be present. It travels as raw JSON: its verification belongs to the trust layer and its exact shape to Sigstore. |

Anything else — an unknown top-level field, a missing half, an
undecodable statement — is refused, not tolerated
(`chain.Note.Validate`, table-tested in `chain_test.go`).

A notes ref may carry notes that are not links (the text a repository
is seeded with before its chain is founded). What tells them apart is
`version`: bytes that are not a JSON object carrying it are
scaffolding, never a link and never an error, and an object that
carries it claims to be a link, so one the table above refuses is a
refusal wherever it is read (`chain.Read`, the one reader).

## The signing rule

Each half's bundle signs

```text
PAE(payloadType, statement)
```

— DSSE's pre-authentication encoding over the payload type and the
decoded statement bytes, **never the bare statement bytes**. This is
the point of version 3: the signature authenticates what kind of
document it covers, so a signed statement cannot be replayed as a
different document type. Concretely,

```text
PAE(type, body) = "DSSEv1 " + len(type) + " " + type
                         + " " + len(body) + " " + body
```

with lengths as decimal byte counts (the DSSE spec's definition;
`internal/dsse` pins the spec's own worked example as a known-answer
test).

## The statements

Each statement is an in-toto Statement/v1 whose subject is the
**revision**:

| Field | Rule |
| --- | --- |
| `subject[].digest.gitCommit` | The attested revision — the source track's subject form. At least one subject must carry it, and it must name the revision the note annotates; content is judged, never array position. |
| `subject[].uri` | The revision's page for humans (`<server>/<owner>/<repo>/commit/<sha>`). |
| `subject[].annotations.sourceRefs` | The protected ref this attestation is about, as a list of exactly one: `["refs/heads/main"]`. It must be the branch whose ledger holds the link. |
| `predicateType` | For the provenance half: the policy's `provenancePredicateType` — an org value, not specified here. For the VSA half: `https://slsa.dev/verification_summary/v1`. |

The VSA predicate is the spec's verification summary, derived from
the **verified** provenance only: the provenance is signed first,
self-verified with a stranger's inputs, and the level and properties
are read back out of the verified statement — never recomputed from
live state, which by then is a different moment. `verifiedLevels[0]`
is the computed source level; `verifiedLevels[1..]` are the
provenance's `controls[].property` values verbatim. The level
computation is shared code between the emitter and the verifier
(`internal/emit`, `internal/verify`) — by construction, not by
agreement.

## The provenance predicate

```json predicate
{
  "repository": "https://github.com/acme/widget",
  "ref": "refs/heads/main",
  "parents": ["e1ad2dde9fd24fc521b4b37453dac052e655212b"],
  "actor": {"login": "octocat", "id": 583231},
  "commitTime": "2026-08-15T12:00:00+01:00",
  "rulesReadAt": "2026-08-15T12:00:05+01:00",
  "controls": [
    {"property": "ACME_SOURCE_GATED", "evidence": {"rule": "required_status_checks"}}
  ],
  "ledgerPrev": {
    "revision": "e1ad2dde9fd24fc521b4b37453dac052e655212b",
    "noteSha256": "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"
  },
  "revisionParent": "e1ad2dde9fd24fc521b4b37453dac052e655212b",
  "machineryRef": "e1ad2dde9fd24fc521b4b37453dac052e655212b",
  "repaired": {"at": "2026-08-16T09:00:00+01:00"}
}
```

| Field | Meaning |
| --- | --- |
| `repository` | The attested repository, `<server>/<owner>/<repo>`. |
| `ref` | The protected ref the link attests, fully qualified. The walk refuses a link that names any ref but the branch it is walking. |
| `parents` | ALL parent SHAs of the revision (array; more than one for merges; empty array for a root commit — never absent). |
| `actor.login`, `actor.id` | Who triggered the emitting run. For a healed link this is the actor of the *healing* run, not of the original push: the push actor is unrecoverable once its run is lost, and a guessed value would be worse than an honest one. Consumers wanting push-actor identity gate on `repaired`. |
| `commitTime` | The revision's committer timestamp (ISO 8601) — a git fact, contemporaneous even when the signature is not. |
| `rulesReadAt` | When the enforcement state was read from the rules API — the moment the `controls` describe. |
| `controls[]` | `{property, evidence}` pairs: each live source-control property with the rule content that proves it, matched by content, never by ruleset name. A property whose rule is not live is simply absent, which is how a lapse under-claims. The property vocabulary is the organization's, carried by its policy and narrative docs. |
| `ledgerPrev` | The ledger pointer — see "The ledger", below. The key is **present on every link** and null exactly at genesis; it deliberately never omits. |
| `revisionParent` | The revision's git first-parent SHA, or `null` for a root commit — ancestry, semantic only, deliberately separate from `ledgerPrev`. |
| `machineryRef` | The commit of the machinery (action code and policy tree) that produced this link — always a full SHA. |
| `repaired` | Present **exactly on healed links**: `{at}`, the moment the late link was emitted. Its presence is the deviation marker consumers gate on; absent otherwise. |

A format stele owns is read strictly: in the note, its envelopes, the
source-provenance predicate and the ledger pointer, an unknown field is
refused, and a key in another letter case is an unknown field. A format
a specification owns is read as the specification says: in the in-toto
statement and the verification summary, an unknown field is ignored and
changes no verdict. In both, an object that states a key twice is never
read (`internal/jsonx`), and absent is distinguished from null and from
zero — the decode types use pointer fields precisely so that distinction
survives.

## The ledger

A ledger is one branch's: every link in the notes ref that branch
declares. Nothing in it refers to another branch's ledger, and nothing
is inherited from one.

`ledgerPrev` names the previous **emitted** note — emission order,
not git ancestry (ancestry travels in `revisionParent` and
`parents`). In the common per-push cadence the two agree; after a
heal they legitimately do not, and that divergence is the record of
the lapse, not a defect.

- `ledgerPrev.revision` — the revision whose note this link was
  signed on top of; the full 40-hex identifier, never abbreviated.
- `ledgerPrev.noteSha256` — 64 lowercase hex: the SHA-256 of that
  note's **raw blob bytes exactly as stored** in the notes ref.

**Stored bytes, not written bytes.** Git normalizes note content on
write (stripspace: a trailing newline is appended). The bytes a
predecessor hash covers are the bytes a later reader will fetch, so
the emitter computes `noteSha256` from the note **read back out of
the object store**, never from bytes it wrote — and the emit leg and
the verify walk render the digest through one shared function
(`chain.SHA256Hex`). Two copies of "the" digest is how the previous
implementation's legs drifted apart (.github#434: one hashed the
stored blob, the other a newline-stripped string, and no test
compared them); here the disagreement is unrepresentable.

A `noteSha256` mismatch proves the predecessor's note changed after
this link was emitted: either the note was rewritten (the notes ref
is world-readable history; a rewrite is visible) or the chain is
being presented out of order.

**Genesis.** Each branch's chain is founded exactly once, in its own
ledger: `ledgerPrev` is present-and-null on the genesis link and on no
other (`chain.Note.Genesis`). Genesis is an
explicit founding act, refused forever after on that history — a gap
is debt, healed by late links extending the tail, never a
re-founding. An *absent* `ledgerPrev` key is not genesis; it is a
malformed link and is refused. Presence and nullness are judged
separately, because testing bare null ends a walk at the first
truncated link and calls the truncation clean (the #349 S3 lesson;
`chain.Predicate.Ledger` returns genesis as its own value, never a
nil pointer a caller could mistake for one more step).

**Healing.** Every emission walks from the pushed revision toward
genesis and emits a link for every revision that lacks one, oldest
first, so coverage is complete. A healed link extends the ledger
tail like any other link — the v2 ledger split made heals
tail-extensions instead of forks — and carries `repaired` plus the
honest `actor`.

## The emission contract

The producer's obligations, each of which a consumer may rely on:

- **Preflight before anything irreversible**: the storage identity,
  the signing tool, and a dry-run push are proven before the first
  signature is minted.
- **The tail is verified before it is extended**: the pre-existing
  link this run signs on top of must verify with exactly a
  stranger's inputs (the published identity, the exact statement
  bytes, a subject naming its revision) and attest the branch the run
  emits for. Extending past a link that
  fails the published contract is never a fallback.
- **Every bundle is self-verified before it is stored**, with the
  same stranger's inputs a consumer would use.
- **Read-back**: after writing, the stored note is read back and
  must still decode as this link, because the stored bytes are what
  the next link's `ledgerPrev` will hash.
- **One compare-and-swap attempt**: the whole
  discover→sign→append sequence targets one observed remote state; a
  rejected push refetches and **rebuilds** — the hash that lands was
  computed against the state that won, never patched up after.

### Two forms: one piece, or signing apart from the push

`stele emit chain` runs the whole contract above in one job. The
same contract also runs as two halves in two jobs, so the job that
holds the signing identity never holds the grant that writes the
repository:

- **`stele emit chain --no-append --out <dir>`** is everything up to
  and including the self-verification and the read-back, against a
  scratch copy of the ledger. It reads the notes ref (the tail is
  verified before it is extended, as above), writes nothing to it
  and pushes nothing, so it needs no write grant, and its preflight
  proves no push. It writes each link to `<dir>` as
  `NNNN-<revision>.json`, oldest first: the file's bytes are the
  note exactly as git stored it — the format this document
  specifies, with no wrapper. The name gives the append order and
  nothing else; the revision a link annotates is the one its signed
  statement attests, and the two must agree.
- **`stele emit chain-append --links <dir>`** holds no signing
  identity and trusts nothing because of where the files came from.
  For each link, oldest first and with the ones before it counted
  in, it requires: the revision is on the protected branch and
  carries no link yet; and the predecessor the link names is the
  ledger's current tip for that revision's chain, by revision and by
  the hash of its stored note (a genesis link requires no link on
  its history at all). Then the chain as it would stand with every
  link appended must pass the verify walk below, run once and exactly
  as `stele verify chain` runs it, and that walk must have verified
  each link itself: one off the newest link's first-parent line, or
  older than the genesis link that walk ends at, is refused. Nothing
  is written before that. Each link is then written,
  and git must store the file's bytes unchanged. Last, it pushes by
  the same compare-and-swap. A rejected
  push is a **refusal, not a rebuild**: the half that could re-sign
  is another job, so the ledger moved under the run and the run is
  re-run from the signing job.

Both commands are told who writes the ledger:
`--committer "Name <email>"` is required, with `--clone` and with
`--git-dir`, and is the author and the committer of every notes
commit. The ledger is permanent, so no name is taken from the clone's
config, the environment or the machine. `emit chain` asks git whether
it will write as that name before it signs anything, because git
refuses some.

`stele emit chain` is the two halves run in order, by construction:
one implementation, and on identical repositories the two forms
publish the same ledger. Commit for commit it has the same trees, so
every note is the same byte for byte, under the same author, committer
and message. The commit ids differ, because each notes commit carries
the time it was written.

## Verifying a chain

`stele verify` is the reference consumer. It walks one protected branch
over that branch's ledger, and refuses a link that attests any other
branch, however valid its signatures: the controls it records are not
this branch's. It proves two independent properties, and names their
defects separately:

- **Coverage** walks the branch first-parent from tip to the genesis
  link; any revision between links without a link of its own is a
  refusal.
- **Linkage** walks the ledger via its own pointers, proving each
  step's `noteSha256` against the target's stored note bytes, and
  requires every link in the branch's notes ref to be reachable — an
  unreachable one is a silent fork, refused unless the policy
  enumerates it in that branch's `legacyLeaves`.

Both halves of every link must verify under one pinned identity:
`source.identity`, or `source.legacyIdentity` for the links before
the chain changed signer, in the order the policy schema's rule
permits ([policy-schema.md](policy-schema.md#sourcelegacyidentity-optional)).
To verify one link by hand, with nothing this tool knows that a
stranger does not:

```sh
ref='<the notesRef the policy declares for the branch>'
git fetch origin "+$ref:$ref"
note=$(git notes --ref "$ref" show <rev>)
jq -r '.provenance.statement' <<<"$note" | base64 -d > st.json
jq -c  '.provenance.bundle'   <<<"$note" > pb.json
# The signature covers PAE(payloadType, statement), not st.json:
t='application/vnd.in-toto+json'
{ printf 'DSSEv1 %d %s %d ' "${#t}" "$t" "$(wc -c < st.json)"
  cat st.json; } > pae.bin
cosign verify-blob --bundle pb.json \
  --certificate-identity "<the identity that signed this link>" \
  --certificate-oidc-issuer "<the policy's issuer>" \
  pae.bin
```

— and the same with `.vsa.…` for the summary half. Verifying the
bare `st.json` fails by design: an implementation that signs the
statement without its payload type is emitting a pre-v3 format this
engine refuses.

## Refusals

The format's full refusal list, each entry table-tested:

- `version` absent, or any value other than `3`
- a missing `provenance` or `vsa` half
- a `payloadType` other than `application/vnd.in-toto+json`
- an absent, empty, or undecodable `statement`
- an absent `bundle`
- an absent `ledgerPrev` key (absent is never genesis)
- a `ledgerPrev` that is neither null nor a `{revision, noteSha256}`
  object, an abbreviated `revision`, a malformed `noteSha256`, or an
  unknown field in the pointer
- a statement whose subject does not name the annotated revision
  with a `gitCommit` digest
- a `ref`, or a `sourceRefs`, that is not exactly the branch whose
  ledger holds the link
- an unknown field in the note, an envelope or the source-provenance
  predicate
- a repeated key in a statement, its predicate included
