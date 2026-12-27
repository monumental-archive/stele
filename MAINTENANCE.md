# Maintenance and compatibility surface

Versions of this repository follow semver over the surface consumers
actually depend on. A change is **breaking** when a caller of the
previous version breaks by taking the new one with no change of its own
— where "a caller" means a workflow step, a script, or a person running
the binary, never a Go import.

That definition is worth nothing without a referent, and this document
is it. It is held to the binary: the commands are declared once, as a
tree the dispatch, the refusals and `stele help` are all read from, and
`internal/cli/surface_internal_test.go` walks that tree and fails the
build if any command is missing from the tables below, or if any table
row names a command the binary does not dispatch. The document drifted
for two releases before that test existed (stele#146), promising a
`verify level` mode retired at #125 while omitting the entire `assert`
verb.

## The command surface

Verb, mode and flag names, and which flags are required. Removing or
renaming any of these is breaking; a new optional flag or a new mode is
a minor. The per-command flags are printed by `stele help`, which is
the same statement as this one and tested against it.

| Command | Owns |
| --- | --- |
| `stele help` | the synopsis: every verb, mode, flag and exit code |
| `stele version` | the build's module version, read back from the binary |
| `stele verify` | published evidence, judged as a stranger would, fail-closed |
| `stele verify release` | every attestation of one release against the pinned signer identity, the verifying-artifacts comparisons, the refs the policy says releases are built at, the commit the tag points at, coverage of what the release holds (its own evidence, the forge's listing or `--subjects`), the release decision where the policy declares one |
| `stele verify vsa` | the published verdict, as the spec's consumer procedure |
| `stele verify source-vsa` | a release tag's source verdict, from the release asset the policy names, against the tag's commit and the chain link it was minted from, as the ledgers stand now |
| `stele verify chain` | the source chain: coverage tip→genesis, and the ledger |
| `stele verify repro` | the reproducibility rebuild's typed verdict, one finding per artifact that failed to reproduce; `--classes` is its pre-release form, the first build against the rebuild |
| `stele verify base` | every base a build is about to instantiate, judged under the one declaration in the policy that claims it — a first-party scope's provenance, or an upstream entry's declared source — and a reference nothing claims named as not judged |
| `stele verify policy` | one committed policy document run through this engine's own loader, offline: exit 0 if it loads, else the loader's refusal verbatim |
| `stele derive` | facts turned into claims |
| `stele derive version` | the release a history's conventional commits call for, within one tag namespace; `--compat-record` names tracked files of promises, and a line lost from one since the last release asks for a major; `--unpublished` names tags that never published, and a base among them always releases; `--release-as` declares one instead, judged against the derived base and the names the namespace has taken |
| `stele derive notes` | that release's changelog section, printed or spliced into a file |
| `stele derive bump` | that release's version written into the tree's version mirrors; `--check` asserts them instead. The kinds of tree it knows are `cargo-workspace`, `cargo-package`, `cargo-virtual-workspace` (no root version, so only `--check --manifest-dir` judges it) and `none` |
| `stele derive release-plan` | the release decisions as one document a forge executor runs: version, notes, commit contents, branch, tag; `--prepare` writes the tree it names |
| `stele derive commit` | how the engine reads one commit message, from `--message-file` and with no repository: type, scope, whether it declares a break, the bump it votes for before the 0.x rule, and a `cut=` line for each footer that may have cut a changelog entry short |
| `stele derive sbom` | an artifact's inventory (SPDX 2.3), or the release view folded from per-artifact documents |
| `stele derive facts` | the OCI image metadata one release asserts on its images |
| `stele derive vex` | this release's coverage document, findings joined to recorded decisions; the base-layer ecosystems and the author read from the policy, the inventories given as pairs or found in a directory |
| `stele derive claims` | the control claims for one branch, matched by rule content against the forge's live enforcement state |
| `stele derive vex-subjects` | the signing plan for one or more VEX decisions: per decision, the releases it reaches and the subjects a claim about it is signed over, or why it is refused; `--unsigned-only` omits what the attestation store already holds |
| `stele derive signer-digest` | the one commit a workflow tree pins its trusted signer at, from the `uses:` lines the platform runs |
| `stele derive inventories` | a release's every inventory in one call — per-artifact documents from the judged plans and the view folded from them, the shipped binaries' own, or the forge's dependency graph — and the decision's inventory list |
| `stele derive inventory-plan` | a build leg's inventory plan, by the inventory kind its class declares in the policy: one entry per packaged crate, or one per variant cell, named under the class's planned prefix |
| `stele derive population` | the population every assert target enumerates, printed per member with its resolved tracks and the reconciliation by name; with `--repo --tracks`, one repository's membership and track agreement |
| `stele derive classes` | the evidence classes a release request declares, each validated against the policy's declared `evidence.classes` and expanded as its `declares` say |
| `stele derive subjects` | the digests a build's provenance names, against the legs its matrix planned: flat and grouped by leg, or a registry class's image digests |
| `stele assert` | evidence against a declaration |
| `stele assert image-facts` | a published image's annotations and labels equal the resolved facts map |
| `stele assert inventory` | each handed inventory document carries PURLs, every one versioned — the one admissibility rule `derive sbom` and `derive vex` also apply |
| `stele assert evidence` | every release's declared evidence contract met, every covered subject carrying a store-resident verdict; under a policy with no `evidence` section, every artifact the forge lists with published provenance |
| `stele assert blast-radius` | every advisory finding over every published SBOM, joined against the committed VEX decisions |
| `stele assert tags` | every release tag: mint role, signature unless the repository is declared unsigned, a source-chain link on the target |
| `stele assert chains` | a founded, verifying source chain over every protected branch of every repository in the population, or a declared exception |
| `stele assert plans` | pre-publish inventory plans against the same planned obligations the post-publish walk reads, and the judged plan set emitted for the derivation leg |
| `stele assert permissions` | every caller's `permissions:` grant against what the reusable tree it calls requires |
| `stele assert advisories` | one module's govulncheck scan against the committed VEX decisions: only a reachable advisory gates, and only a denying decision excuses it |
| `stele assert signer-certificates` | every certificate a transparency log holds for a declared signing workflow, read in chunks from a checkpoint and reconciled against a signing the population performed |
| `stele assert published` | a release's declared subjects against the stores that serve them: file bytes against the built digests, image tags against the attested indexes |
| `stele level` | what a repository's live evidence supports, per track, taking no declaration for a verdict, and why each level above it did not hold; `--repo` with no track judges every track in turn and exits as the worst; the branch measured is the one the repository's `HEAD` names unless `--ref` says another; `--at-least <n>` or `<track>=<n>` fails a run below that level, and never changes the level; `--org --out-dir <dir>` with no track publishes the whole board, each cell what this run measured, and goes red where one says less because the run could not see; `--published <dir>` measures over the board as published and names every cell that drifts from it, one the run could not see aside |
| `stele level build` | provenance, its authenticity, and the platform's own certificate claims |
| `stele level source` | the source chain measured with no expected identity |
| `stele level dependency` | the DRAFT dependency track, marked draft in every output |
| `stele emit` | the JSON that gets signed |
| `stele emit chain` | source-chain links for the pushed revision and any holes earlier lapses left; `--no-append` signs and writes them to a directory without touching the ledger |
| `stele emit chain-append` | the push half: links `emit chain --no-append` wrote, each verified as `verify chain` would and proven to extend the ledger's current tip, appended and pushed with no signing identity |
| `stele emit vsa` | the build-track VSA predicate, from a full release verification; when the policy owes a source verdict, the published one must bind the release's own commit |
| `stele emit source-vsa` | the release tag's signed source verdict, from the tag and its target's chain link alone — no release read, so it runs before one exists; the policy pinned as a commit, or as `--policy-ref`/`--policy-repo`/`--policy-tree` resolved as `emit vsa` resolves it |
| `stele emit decision` | the release decision a commit point signs — its predicate and the sha256 subject lines it covers, refused unless every required proof succeeded |
| `stele emit manifest` | the release evidence manifest: the declared contract a stranger reads at the tag |
| `stele emit enrichment` | the build-enrichment predicate: the names the policy's `build.enrichment` owes, each computed from the source the caller declares |

## Exit codes

A caller distinguishing these depends on them staying put, so changing
a code's meaning is breaking. New codes for new conditions are a minor.
The two that matter most are `1` and `4`: "I found divergence" and "I
could not look" are different answers, and a caller that conflates them
reports a blind run as a clean one.

| Code | Means |
| --- | --- |
| `0` | success — the judgment passed, or the derivation stands |
| `1` | refused — a judgment that found divergence (FAIL), or a derivation that will not stand |
| `2` | usage error — the invocation was wrong |
| `3` | output-stream failure — the work was done and could not be reported, which is never a success |
| `4` | CANNOT_JUDGE — the run could not see enough to judge, or was interrupted before it could |

## Machine-readable stdout

Lines a caller is expected to parse rather than read. Changing such a
line's shape is breaking; adding a new one is a minor. Lines meant for
humans go to stderr precisely so they are not part of this promise.

- `key=value` lines from the derive modes — `release=`, `version=`,
  `tag=`, `bump=`, `declared=`, `kind=`, `files=`, `check=` — which the
  canon's release scripts read with `awk -F=`.
- `previous=` and, where `--compat-record` is given, `records=` from
  `derive version`, each one line of JSON: the release the range was
  measured from (`exists`, and where it does, `version` and `tag`), and
  what each compatibility record lost since it.
- `derive commit`'s lines, in this order: `conventional=true`, `type=`,
  `scope=`, `breaking=` and `bump=`, or `conventional=false` and
  `reason=`, for a caller that asks about a message not yet committed.
  After `bump=` comes one `cut=<token>` for each footer that stands
  below a footer the notes print (`BREAKING CHANGE`, `BREAKING-CHANGE`,
  or `Release-Note` in any case) with no blank line between, in message
  order: the entry ends where the next footer starts, and a wrapped line
  of prose that starts with a word and a colon is one. A message prints
  none when a blank line ends every footer the notes print.
- The decision's inventory list from `derive inventories`: one JSON
  array on stdout, the names of the per-artifact documents the release
  decision covers, or `[""]` for a release that decides as one.
- The subject lines from `derive subjects` — `sha256sum`'s
  `<hex>  <name>`, the same prefixed with the leg's label, and a
  registry class's `<label> <hex>  <image>` — which the canon's
  signing and attach steps read ([docs/subjects.md](docs/subjects.md)).
- `emit: source revision <sha>`, which the canon's `verify-release.yml`
  reads to state the source revision: the commit the release tag points
  at, which every provenance names.
- The report document under `--json`, which is a schema of its own
  (below) rather than a line.

## The verify action

`actions/verify` is used from other repositories' workflows, so its
input and output names, and which inputs are required, are promised as
flags are. It exits with the status of the `stele verify` it runs, and
its words are stele's.

| Name | Is |
| --- | --- |
| `repository`, `tag`, `mode`, `policy-path` | required inputs |
| `policy-repository` with `policy-ref`, `subjects`, `token` | optional inputs |
| `status` | the output: stele's exit status, one of the codes above |

## The schemas this tool consumes

Field names, their meanings, and which are required. These files are
the universality boundary — everything org-shaped lives in them and
nothing org-shaped lives in the code — so a repository's committed
policy must keep working across a minor bump. Requiring a new field is
breaking; accepting a new optional one is a minor. The policy
document carries no version number: a key this build does not have is
refused by its name ([docs/versioning.md](docs/versioning.md)).

| Schema | Spec |
| --- | --- |
| the policy document | [docs/policy-schema.md](docs/policy-schema.md) |
| the inventory plan | [docs/policy-schema.md](docs/policy-schema.md#the-inventory-plan) |
| the build-enrichment predicate | read, never written: the canon's verification control plane signs it |

## The formats this tool emits

The layouts this tool writes and reads back. A verifier that stops
accepting evidence a previous version emitted is breaking, and it
breaks history rather than a build — so this is the surface where a
breaking change costs the most.

| Format | Spec |
| --- | --- |
| the source-chain note (v3) | [docs/chain-format.md](docs/chain-format.md) |
| the VSA predicate | `slsa.dev/verification_summary/v1`, the published spec; its URI is accounted for in [docs/versioning.md](docs/versioning.md) |
| the release evidence manifest | [docs/policy-schema.md](docs/policy-schema.md#the-release-evidence-manifest) |
| the report document (`--json`) | [docs/report-schema.md](docs/report-schema.md) |
| the judged plan set (`assert plans --out`) | [docs/policy-schema.md](docs/policy-schema.md#the-inventory-plan) |
| the inventory plan (`derive inventory-plan`) | [docs/policy-schema.md](docs/policy-schema.md#the-inventory-plan) |
| the release plan (`derive release-plan`) | [docs/release-plan.md](docs/release-plan.md) |
| the subject lines (`derive subjects`) | [docs/subjects.md](docs/subjects.md) |
| the shields.io endpoint document (`level --shield`) | [docs/level.md](docs/level.md) |

## Not part of the surface

- **Everything under `internal/`.** It is unimportable by construction;
  that is the point. There is no Go API promise here.
- **Human-facing wording**: diagnostics and log lines on stderr, and
  the prose of the synopsis. Its command, mode and exit-code
  vocabulary is promised above; the sentences describing them are not.
  A caller that greps stderr has taken a dependency this document does
  not grant.
- **Build metadata**: the module version string's exact form, which is
  Go's to decide and is read back from the binary rather than authored.
- **Test fixtures and internal file layout.**

## Release mechanics

Releases run through the org canon: the version and changelog are
derived by this tool from conventional commits, the tag is minted by
the org App on merge of a Release PR, and the binaries are built,
proved reproducible, signed and attested by the canon's `go-binary`
class. Nothing here is released by hand, and no credential lives in
this repository.

Pre-v1, correctness wins every tie: nothing external depends on this
tool yet, so formats and vocabulary change to the correct-by-
construction shape without compatibility shims. 1.0.0 is not a version
number this project drifts into — it is a deliberate statement that
the surface above is stable, set once, by hand, when that is true, and
`derive version --release-as 1.0.0` is how it will be said.
