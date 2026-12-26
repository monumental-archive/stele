# The level verb: what the evidence supports

```text
stele level --repo acme/widget
stele level source --repo acme/widget
stele level build --org acme
stele level dependency --repo acme/widget
```

One flag, and it names the subject. With no track named, `--repo`
judges build, source and dependency in that order and exits as the
worst of the three: 1 if one failed, else 4 if one could not be judged,
else 0. No policy file, no trusted root,
no evidence-layout declaration. stele needs `git` and fetches the
history it reads itself — it makes no checkout, downloads no source and
leaves nothing behind — so there is still nothing to set up. Point it
at a repository and it answers, and a stranger pointing at the same
repository gets the same answer.

That is the whole design goal, and everything below follows from it:
**a level is not a number an organization writes down and this tool
repeats back.** It is a set of requirements the specification states,
each one either established from evidence or not.

## The spine: requirements, not declarations

`internal/level/requirements.go` carries every requirement SLSA states,
at the level SLSA places it, in the specification's own words. That
file is the tool's spine, and it is closed:

- no policy adds a requirement, removes one, or moves one to a
  different level
- no policy redefines what a level means
- an organization that wants Source Level 4 does not declare Level 4;
  it enforces two-party review, and the tool finds it

A level holds when every requirement at it and below is established.
The scalar is the highest level whose rungs all hold — the spec's own
cumulative rule, where each level implies those below it.

`Assess` takes a track and evidence. There is no target parameter, no
declared floor, no property list: **there is nowhere to write the
answer down**, which is what makes the measurement worth reading.

### The identifiers are the ecosystem's

The source track's requirement IDs are the control names the SLSA
source proof-of-concept defines — the SCS implementation the
specification itself points at — not names this tool invented:

```text
SLSA_SOURCE_ORG_SCS              SLSA_SOURCE_SCS_REPO_ID
SLSA_SOURCE_ORG_ACCESS_CONTROL   SLSA_SOURCE_SCS_REVISION_ID
SLSA_SOURCE_ORG_SAFE_EXPUNGE     SLSA_SOURCE_SCS_DIFF_DISPLAY
SLSA_SOURCE_ORG_CONTINUITY       SLSA_SOURCE_SCS_VSA
                                 SLSA_SOURCE_SCS_HISTORY
                                 SLSA_SOURCE_SCS_CONTINUITY
                                 SLSA_SOURCE_SCS_IDENTITY
                                 SLSA_SOURCE_SCS_PROVENANCE
                                 SLSA_SOURCE_SCS_PROTECTED_REFS
                                 SLSA_SOURCE_SCS_TWO_PARTY_REVIEW
```

A consumer with its own dialect can only read chains it issued
itself, and that is the opposite of universal. The build and
dependency tracks have no such ecosystem vocabulary yet, so they keep
this tool's identifiers until one exists.

Control names are matched on their meaningful tail, because the
specification requires an SCS to prefix organization-specified
properties and leaves the prefix to the SCS: one control plane writes
`SLSA_SOURCE_ORG_ACCESS_CONTROL` where another writes
`ORG_SOURCE_ACCESS_CONTROL` for the same control.

## Detection, and the three determinations

Each requirement has a detector that computes it from evidence anyone
can fetch — the forge, the attestation store, the released artifacts,
the certificates. A detector returns one of three things:

| | meaning |
| --- | --- |
| `HELD` | the evidence establishes this requirement |
| `REFUTED` | the evidence contradicts it |
| `UNDETERMINED` | the evidence needed was not reachable in this run |

A held requirement is additionally marked **attested** when it rests
on a contemporaneous RECORD rather than on something this tool
recomputed. For the control requirements a contemporaneous record is
the *only* evidence that can exist — which controls were configured
when a revision landed is unrecoverable afterwards, since a rules API
answers about now — and that is exactly why the specification asks the
SCS to record them at the time.

But a chain link is emitted and signed by the repository's **own**
workflow, and a record a subject issues about itself is a claim.
Holding a level on it alone would let any repository mint its own —
self-attestation wearing a signature, the exact defect this verb
exists to refuse. So an attested outcome has exactly one constructor
(`RecordHeld`), and it demands two halves:

- the **record**: the control named in the tip link, contemporaneous
  with the revision;
- the **corroboration**: the forge's own live rules for the branch —
  the platform speaking about its own enforcement, which no tenant can
  forge — showing the control enforced now.

The tip *is* now, so for the revision under judgment the two halves
cover each other's blind spot: the record supplies contemporaneity,
the live answer supplies independence. A record with no readable live
half, or one the live rules do not back, is `UNDETERMINED` — never
held, and not refuted either, because rules legitimately change
between a revision landing and this run looking. A future detector
cannot reintroduce self-attestation without deleting the constructor.

A requirement with **no detector in this build** is `UNDETERMINED`, and
the report names it. That is a statement about the tool's coverage, not
about the world — the alternative is a level that holds because nobody
looked. `requirementCoverage` in every report says how many of a
track's requirements this build can establish.

Refuted outranks undetermined when folding a level: evidence that
contradicts a requirement settles it, while evidence merely missing
does not.

**A level is an at-least claim.** Blindness above an established rung
does not unseat the answer: level 2 with level 3 unreadable IS level 2,
and the report carries a `boundary` fact saying the level is a floor.
Only a ladder that lost sight before any rung held determines nothing —
there the report seals `CANNOT_JUDGE`, because a level-zero answer must
mean "measured, and no level holds", never "nobody could look".

A refuted requirement above the level is **not a finding** — with no
question asked, nothing has diverged. It is the boundary explanation,
recorded in the facts with the specification's own words. A level is a
finding only against a minimum the caller asked for.

### Holding a run to a minimum

`--at-least 3` holds every track a run judges to level 3, and
`--at-least build=3` holds one. The flag repeats, and a track given two
is held to the higher. For a track with a minimum:

| what the evidence says | verdict | what the report adds |
| --- | --- | --- |
| the level reached is the minimum or higher | `PASS` | nothing |
| a rung at or below the minimum is refuted | `FAIL` | one `at-least` finding: the level asked, and the level reached |
| none is refuted, and one is undetermined | `CANNOT_JUDGE` | an `atLeastUnseen` fact: the rung, and why it was not seen |

Every such report also carries an `atLeast` fact saying what was asked.
Blind is never "below", and reaching more than was asked is no
divergence, because a level is an at-least claim. Over a population a
member that could not be judged still seals `CANNOT_JUDGE`, with the
finding another member gave rise to in the report.

The minimum is applied to a measurement that is already over, so it can
add a finding or a could-not-judge and can never move the `level` fact.
Nothing is stored: a minimum lasts for the one run that was given it. A
minimum above the track's top level, below 1, or for a track the run
does not judge is refused, and so is one beside `--out-dir` or
`--published`: a published cell is a measurement, and carries no
question. The draft track takes a minimum like any other, and its
finding says the track is a draft.

## What the certificate proves

The build track leans on the signing certificate, and it is worth being
explicit about why that is evidence rather than a claim.

A Fulcio certificate carries the OIDC claims the build platform's own
issuer minted for that run. `runner_environment` is the platform
stating which kind of machine it ran the build on. `build_signer_uri`
and `build_signer_digest` name the exact reusable workflow that held
the signing capability, at a commit. These are statements the platform
makes about its own execution and signs; a tenant cannot forge them
without forging the certificate chain, which is what the trust root
exists to stop.

So requirements that read like assessment questions turn out to be
detectable:

- **`build/isolated`** — a hosted runner is provisioned per job and
  destroyed after it. The platform's own claim that the run was hosted
  is the isolation evidence.
- **`build/unforgeable`** — the certificate names the workflow that
  held the signing key. Fetch that workflow at that commit and check it
  executes no caller-controlled step. That is the capability boundary,
  proven from two fetches.

The runner-environment vocabulary is a **table of platform knowledge**
(the same shape as the buildType parameter schemas): known hosted
values hold, known tenant values refute, and a value from a platform
the table has not met is `UNDETERMINED` — refuting it as "the tenant's
machine" would punish every platform this tool's author had not seen.

One honest limitation, stated rather than papered over: the boundary
check reads what the signing workflow's text *expands* (`run:` bodies
and `uses:` resolutions). A workflow that checks out the caller's
repository and executes a script from that tree runs tenant code in a
way no text-level read of the workflow alone can prove or refute; the
check is precise about interpolation and silent about that shape.

`SLSA_SOURCE_ORG_SAFE_EXPUNGE` has the same shape from the other
direction: git has no expunge operation, so content leaves a branch
only by force push. Where the chain proves the branch moved only to
descendants, expunging did not happen and had no path to happen. The
SLSA source proof-of-concept establishes it the same way.

What the platform assessment establishes is trust in the *platform*.
What the certificate establishes is that this artifact was built by it,
in the configuration the assessment covers. Those are different
questions and only the second is this verb's.

## Which branch is measured

The source track measures the branch the repository's own `HEAD` names,
which git states in the fetch the history comes from; no name is
assumed. The report's subject says which it was:
`acme/widget@refs/heads/trunk`. `--ref` measures another. A repository
named with `--repo` whose `HEAD` names no branch, as an empty one's does
not, is refused, asking for `--ref`. Under `--org` it is one member whose
history could not be read: the run says so and goes on, and its source
cell is unmeasured.

## The source chain proves more than it contains

Each chain link records its predecessor and the digest of that
predecessor's stored bytes, and the walk refuses a chain that skips a
revision or fails to reach its genesis.

So a chain that walks clean from tip to genesis is a cryptographic
record that the branch only ever moved to descendants of where it was
— which is `source/history`, the no-force-push requirement, established
from artifacts rather than from a settings read. A branch reset to a
revision that did not descend from its predecessor would orphan the
discarded links and the walk would refuse.

The measurement walk (`verify.MeasureChain`) asserts **no identity**.
It proves each link cryptographically, reads who signed from the
certificate, and reports it. The gating walk (`verify.Chain`) demands a
declared identity, which is right for a release gate and wrong for a
measurement: being handed the answer is how a measurement becomes a
restatement of the claim.

### Two-party review has two legs

Where the tip records the review control and the forge's live rules
corroborate it (a required-approvals rule ≥ 1: the author plus a
distinct approver is two persons), the record settles level four. Where
it does not, the judge reads the forge's **own review history** — a
platform-served record, not a repository's claim about itself — and
counts, per revision, the author plus each distinct approving reviewer.
Every revision agreed by two or more holds; one agreed by fewer
refutes; a revision the forge holds no change record for leaves the
level undetermined. The history walk is bounded (two API reads per
revision), and hitting the bound is logged and leaves the level
undetermined — never silently passed.

## The draft dependency track

SLSA v1.2 approves the Build and Source tracks. The Dependency track
exists only as a draft page.

Judging it anyway is deliberate. Organizations claim dependency levels
today, and a claim nobody computes is a claim nobody has tested — a
moving specification underneath makes that more likely to be wrong, not
less. Every output carrying a dependency level marks it: the report
carries `specStatus: draft` and the shield renders `L2 (draft)`.

The draft's own framing is what makes its levels detectable: it asks
that an inventory EXIST and that findings be TRIAGED, not that a
release be free of vulnerabilities.

Both are judged from a scan that was read whole. A report the scanner
printed and this tool cannot read, or one inventory of several that
could not be scanned, on whichever surface, leaves "scanned" and
"triaged" `UNDETERMINED`, naming the inventory: findings nobody counted
are not findings nobody has.

Its level 4 — a secure ingestion policy — is judged by the one
consequence a policy cannot avoid leaving: the interval between a
version appearing upstream and this producer shipping it. The
judgment is deliberately asymmetric. A **zero floor refutes** — some
version was consumed the moment it appeared, so no control stood
between publication and use. But a **positive floor establishes
nothing**: a producer who merely releases slowly leaves exactly the
same interval as one running a real quarantine, and the two are
indistinguishable from published artifacts. So a positive floor is
`UNDETERMINED` with the floor stated — the reader gets the
measurement, never a verdict the measurement cannot carry.

Publication times resolve by package URL type, since that is how the
ecosystem already names which registry owns a package. Go modules
resolve through the checksummed proxy a Go build already fetches
through; a type with no resolver answers "unknown", which becomes an
unevaluated requirement rather than a pass.

Every rung of this track is fed from the publish's own artifacts and
nothing else: the inventory names the packages, the scan finds the
advisories, the published triage decisions settle them, the
inventory's download locations say where the build fetched from, and
the registry says when each version appeared. No configuration is
read anywhere in that chain.

### What a release published

Both the build and dependency legs ask one question of a release —
what did it publish — and get one answer: every asset the forge lists
that is no document about the release, together with the registry
subjects its own evidence manifest names (`type: registry-subject`).

Every asset is asked what it is, however many there are. Its first 512
bytes say whether it could be a document at all, and only one that
could is downloaded whole. It is a document when it says so itself:

| document | what makes it one |
| --- | --- |
| a digest manifest | every line is a `sha256sum` record |
| an inventory | a top-level `spdxVersion` or `bomFormat` |
| an evidence manifest | top-level `schema`, `classes` and `entries` |
| a Sigstore bundle | top-level `verificationMaterial` with `dsseEnvelope` or `messageSignature`, in the file or in its first line |
| an attestation envelope | top-level `payloadType`, `payload` and `signatures`, likewise |
| a signed statement | top-level `payloadType`, `statement` and `bundle`: the envelope a source verdict is published in |
| a triage decision | an `@context` in the OpenVEX namespace |

Its name, its suffix and the content type its uploader gave it decide
nothing. Everything else is an artifact, a detached signature that is
not JSON included: nothing in its bytes says what it is. An artifact is
known by the digest the forge states for it, or by the digest of its
bytes where the forge states none.
A checksum file is evidence about the release and does not decide what
its artifacts are, so a release that publishes none is measured like
any other.

A registry subject is measured like a file: its digest's attestations
are fetched and the build provenance among them is measured, and on the
dependency leg it is an artifact the inventory question is asked about.

An asset that could not be read may be an artifact, an inventory or a
triage decision, and nothing else that was read answers for all three. So
a release with one is not judged on the rest: on both legs the surface is
unreached, and its account names the asset and the error.

The release's claim is read, never reconstructed. A release with no
evidence manifest contributes no registry subject and the walk says so
by name. One whose evidence manifest this build does not read, such as
one in another schema, leaves what it published outside its assets
unknown: the build leg is then unreached, with that refusal as its
account. Neither is answered out of whatever provenance bundles exist,
which could only say that the proofs that exist are sound. The walk logs
the count of each kind: `N artifact(s) measured (F file, R registry)`.

### Where a publish is

A release is not the only shape a publish has, and for two releases
this tool behaved as though it were. Every detector above judged a
release, so a repository publishing rolling digests instead — no tag,
no version surface — was permanently `UNEVALUATED` on this track no
matter what its publish path enforced. Each answer was correct about
what it had looked at; what it had looked at was hard-coded.

So a repository's publish surfaces are [declared, and
plural](policy-schema.md#where-a-repository-publishes): a set that may
hold the release surface, a continuous-digest surface, both, or neither.
Absent, the release surface stands alone, which is what an adopter
cutting releases has and what a stranger gets with no configuration.

Every declared surface is gathered, and there is **no fallback from
one to another**. A repository declaring both is judged on both, and a
release gather that found nothing is never quietly answered by a
continuous one: absence read as compliance costs more than a missing
rung.

The declaration says WHERE to look and nothing else — the same line
`--org` draws. `internal/level` receives evidence and never a policy,
so a surface pointed at the wrong place yields "looked there, found
nothing", which is unevaluated: a statement about this run's sight,
never a level.

The build track gathers the same surfaces the same way, and asks the
same coverage question first: a surface this run could not see leaves
every build requirement `UNDETERMINED` with that surface named, even
when another surface answered with provenance that would otherwise
establish the rung. On a continuous surface the build gather reads the
attestation store for the publish's digests, keeps only bundles that
verify under the surface's declared identity, and finds build
provenance among them by predicate type. The artifact is the index
when the index carries provenance, since an index digest commits to
its children. Otherwise each platform manifest is its own artifact,
so a publisher attesting per platform is judged on what it attested
and a publish with no provenance anywhere is refuted per artifact. A
tag naming one manifest is its own artifact. A tag holding nothing, a
registry that could not be asked and a store that could not be read
are unreached, never refuted.

**A continuous surface's absences are inconclusive, and the two legs
differ there deliberately.** A release's asset list enumerates
everything that publish emitted, so an inventory missing from it is an
inventory the producer did not publish — that refutes. Reading a
digest's attestations enumerates nothing of the kind: the store is
keyed by subject digest, so evidence a publish emitted about *other*
bytes is invisible from the image however completely it exists. A
continuous surface therefore contributes no artifact unless it found
an inventory, and reports unevaluated with each absence named
separately — no inventory attested over the digest, no decision, and
how many of the artifact digests carry nothing at all. Separately,
because a producer clears them one at a time and the account should
narrow as they do.

### Continuity recovers

A lapse does not diminish a repository forever. The specification
restarts a control's continuity *from a new revision* rather than
voiding it, so a chain that lapsed and has since run clean is
continuous **since the restart** — and that is what the report says,
naming the revision continuity restarted from.

Only a repaired tip refutes, because there the lapse is the current
revision: the controls have not yet run unbroken for a single
revision. The next clean push re-establishes the level, and the report
carries the date from which the claim holds.

## Populations

`--org` measures every repository the forge lists for an organisation
and folds the results: **a rung holds only where it holds for every
member**. An organisation is not at a level because most of it is, and
the report names the weakest member, because a number nobody can trace
to a repository is a number nobody can act on.

By default the population is the forge's listing — what the forge says
exists, archived repositories and forks aside. `--policy` narrows it to
what an organisation declared about itself ([the policy's `population`
section](policy-schema.md#population)), per repository AND per track: a
repository that will never publish a release is measured on `source` and
is simply not on the board for `build` and `dependency`.

That is a statement about who is ASKED, and it can never touch what
the answer is. A cell outside the population was never measured — no
number, no grey, no finding — which is a different claim from a cell
that should have been measurable and could not be read this time, and
that second one stays loud. Which members are *permitted to fall
short* is a third question again, asked by a verb that compares
evidence to a declaration, and still not asked here: a repository in
the population is judged on the platform's own facts, and nothing
written down can lift its rung or hide a shortfall it established.

With a track named, `--policy` is meaningful only with `--org`. Over
the one repository `--repo` names, a declared population could do
nothing but veto the question that was asked, so the combination is
refused rather than reinterpreted. The board form below is the
opposite case and accepts both: naming no track, it asks the
declaration *which rows does this repository have*, which the
declaration answers positively.

That is also where a single repository's own declaration reaches its
own judgment. A repository publishing a stream rather than releases
declares its surfaces in its roster row, and the board form over
`--repo` reads them — which is the same run a repository already makes
to publish its own cells with a credential over itself.

### What the enumeration could see

A declared population is reconciled against the listing in both
directions, and an unseen member refuses: **an unseen repository is
unchecked, not clean**, and softening that would let a deleted
repository read as fine.

That rule cannot tell "the listing is complete and something is missing
from it" from "the listing was never going to show this", which leaves
every reconciliation one revoked scope away from refusing for a reason
that is not true. So an organisation may declare what its enumeration
covers ([`population.coverage`](policy-schema.md#population)), and a
declared member outside that coverage is reported **unexercised**: named
on the run's output, counted against the declared population so the
report seals `CANNOT_JUDGE` rather than a clean verdict, and never
measured.

The declaration moves exactly one thing and can never make anything
read as clean:

| the listing | the declaration | outcome |
| --- | --- | --- |
| shows it | does not name it | **refuses** — nobody has said anything about this repository |
| does not show it | names it, inside the coverage | **refuses** — deleted is still deleted |
| does not show it | names it, outside the coverage | **unexercised** — loud, uncounted, unjudged |
| shows it | names it | reconciled, and measured |

An organisation adopting stele on two repositories of forty, holding
private members, or handing a run a deliberately scoped credential is
a normal adopter rather than a degraded one. Absent a `coverage`
declaration, every member is inside the coverage — which is the
behaviour that shipped before this existed.

## The board

`stele level --out-dir <dir>`, with no track named, measures every
cell a population holds and publishes each as its own pair of
documents:

```text
<dir>/<repo>/<track>.report.json
<dir>/<repo>/<track>.shield.json
```

That layout is the whole format. WHICH repositories and tracks appear
is the population's to say and never this tool's, so an organisation
whose repositories are not uniformly evidence-bearing gets a board
with the shape it declared rather than one with grey holes in it.

The board form folds nothing. `--org` with a track answers *what does
this organisation support*, which is a fold to its weakest member;
`--out-dir` answers *what does each cell support*, which is a
different question and keeps every answer separate.

### Two scopes

| scope | population | who can run it |
| --- | --- | --- |
| `--org <org>` | the forge's listing, as the declaration narrows it | a credential that can list the organisation |
| `--repo <owner>/<name>` | that repository's declared rows, and nothing else | a credential over that repository |

The per-repository scope **enumerates nothing and reconciles
nothing**. It reads the declaration only where it names the repository
the caller named — so one committed policy serves every repository's
own run, and a repository publishing its own badge never needs a
credential that can read its organisation. A repository the
declaration places on no track publishes no cell and exits clean: an
exclusion produces nothing, and there is no exit code for a fact.

The two scopes measure identically. Neither learns anything about a
level the other does not, and the org form is unchanged by the
existence of the other.

### What may replace what

One rule, and it belongs to the judge rather than to whatever
schedules it. **A cell says what the last run that measured it proved,
and nothing else. A run that proved less because it could not see goes
red.** Every cell a run measures is written, and what differs is what
the run says about it:

| prior state | this run | what the run says |
| --- | --- | --- |
| absent, or grey | could not judge | `unmeasured`, and **nothing pages** |
| a level | the same level or a higher one | `published` |
| a level | a lower one, because a rung was refuted or is unclaimed | `published` |
| a level | a lower one or grey, because it could not see; over a measured L0, grey | `lowered`, and the run exits 4 |
| unreadable | could not judge | `lowered`, and the run exits 4 |
| anything but a level | a level | `published` |

A repository that publishes nothing has no build level. That is a fact
about it, not a fault — an alarm there would fire every week forever
over repositories behaving exactly as intended, and a board that is
permanently amber is a board nobody reads. A cell that carried a level
and no longer can is the opposite: evidence went missing, a credential
narrowed, or a forge read degraded, and that is the one state worth
waking somebody for.

A measured L0 is a level here: it says a run looked and none held, where
grey says nobody could look. What turns a run red is sight lost, not a
number lost.

What tells the two kinds of lower level apart is how far the evidence
allows. A run that refutes level three over a cell at level three allows
level two; where it proved two, the level fell on evidence, and where it
proved one, it could not see the rung between.

The earlier level does not stay on the board while somebody looks. A
level is what was verified when it was verified, and one that a run could
not verify is not that run's to state: the report names the rung it could
not see, and the next run that sees it publishes the level again.

A cell whose published shield this release cannot read may have held a
level. Its contents are unknown, so a run with no level of its own to put
there goes red over it.

### What leaves the board

A cell the population no longer holds is removed, and each removal is
named on the run's own output. A board is this engine's output whole —
nothing else writes it — so a cell left behind after the population
stopped holding it is not history worth keeping; it is a published
level for a repository and track nobody measured.

**A cell this run could not look at is not such a cell.** A repository
outside the declared coverage, and every repository other than the one
a `--repo` run judged, keeps everything it has: the population still
holds it, and a run that could not see a repository has no standing to
delete what a run that could see it wrote. Its cells are still what the
last run that did look found, and a deleted cell is one no reader can
find.

Only the cell layout is touched. A file the board did not write is not
the board's to delete, and neither is a track this release does not
judge: a board may have been written by a stele that judges more than
this one does, and pruning what it cannot name would narrow somebody
else's board to this release's vocabulary.

## Output

The report carries the computed level, the ladder, and — for every
requirement — what was found and why, quoting the specification's words
where a requirement was not established. A level that does not hold
says which requirement failed.

A run without `--json` prints the same: the level and the ladder on one
line, then a line for each requirement above that level that did not
hold, with its determination, the reason, and the specification's
sentence. A track at its top prints the one line. With `--json` and no
track named, stdout is one report a line, a track each, and those
reasons are in their facts.

`--shield <path>` writes a shields.io endpoint document from the same
seal as the report, so no copy of the level exists that could drift
from the other.

The badge is information, not a judgment: **one badge per track,
showing the established level, in green** — it moves up and down as the
evidence does, and a measured L0 is an answer like any other. The
message marks draft tracks (`L2 (draft)`). Grey exists for exactly one
case: the measurement could not establish any level (`unmeasured`),
because a badge that cannot see must not pick a number.

## What this verb does not do

- **It reads no policy.** Not for identities, not for targets, not for
  the evidence layout. Everything it needs, it finds.
- **It makes no settings read.** A configuration is a claim about
  intent; the evidence for a control is its consequence.
- **It mints nothing.** No signature, no attestation, no note.
