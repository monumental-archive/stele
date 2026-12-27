# Adopting stele: a single repository, no org, no canon

Everything in `docs/` up to here specifies formats. This page answers a
different question: what does a stranger's repository — different shape,
different controls, no organization behind it — actually need in order
to use this tool? The universality law says the answer must never be
"edit the code"; this page is that answer written down, and its policy
examples and its commands are executed by the test suite
(`internal/policyfile/doc_test.go`,
`internal/cli/document_internal_test.go`), so a policy the validator
refuses, or a command stele does, is a red build, not drift.

## Day one: zero configuration

```sh
stele level --repo you/yours
```

No policy, no trusted root, no evidence-layout declaration, and nothing
to set up: stele needs `git` (2.44 or newer) and fetches the history it
reads itself — it makes no checkout, downloads no source and leaves
nothing behind. `stele level` measures the SLSA levels a repository's
live, publicly fetchable evidence actually supports, on the build,
source and draft dependency tracks, and on the branch your repository
calls its own. Under each level it prints every requirement above it
that did not hold, why, and what the specification asks. If you have
never heard of this tool before today, this is the whole first step,
and its output is the worklist for everything below.

It takes no declaration, and it gates nothing until you ask it to. To
fail a run that measures less than you mean to keep, name the least you
accept, for every track or for one:

```sh
stele level --repo you/yours --at-least build=2 --at-least source=1
```

A minimum lasts for that one run, and the level reported is the same
with it and without.

## The delivery layer is replaceable

In its home org, stele arrives through a "canon" repository that
supplies three things. Each is trivially substituted; none is a
dependency:

- **The binary.** `go install
  github.com/monumental-archive/stele/cmd/stele@<tag>`, a release
  tarball (each release is attested — the runbook for verifying it
  before first use is the same walk `verify release` performs), or a
  container.
- **The policy.** A committed JSON document at a pinned,
  publicly readable URI. Commit your own; point `--policy-uri` at
  your own blob. The VSA records `policy.uri` + `policy.digest`, so a
  stranger re-reads the exact rules at the exact commit — nothing
  requires that commit to live in a separate repository, and
  [policy-schema](policy-schema.md) already anticipates the
  self-hosted case.
- **The workflow YAML.** One `run:` step per verb, values passed via
  `env:`. Orchestration is deliberately out of scope
  ([chain-format](chain-format.md) and the repo charter both say so);
  any CI that can run a binary under an OIDC identity can run this
  one.

## The policy

One file, one `--policy` flag. `policyfile.Load` validates by **declared
obligation**: every section but the floor is absent until you build the
mechanism it describes; a verb refuses **at use** when the section it
needs is undeclared, never at load for a section you don't. The three
documents below are loaded verbatim by the test suite.

### The floor

The minimal valid document is an issuer and the one intrinsic
obligation — who signs provenance:

```json policy-floor
{
  "issuer": "https://token.actions.githubusercontent.com",
  "trust": {
    "provenance": {
      "signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"
    }
  }
}
```

The `{owner}`/`{repo}` placeholders make the identity a **role** —
"each repository signs for itself" — so this exact document works for
any repository without editing.

### If you verify

`verify release` reads `build`; `verify vsa` reads `trust.verdict`
beside it; `verify chain` reads `source`, and so does a repository that
emits its own chain (`stele emit chain`). Declare the ones whose
mechanism you have. All of them, for a repository that signs its own
releases, verdicts and source chain:

```json policy-verifier
{
  "issuer": "https://token.actions.githubusercontent.com",
  "trust": {
    "provenance": {
      "signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"
    },
    "verdict": {
      "verifierWorkflow": "{owner}/{repo}/.github/workflows/verify-release.yml"
    }
  },
  "build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {
        "externalParameterKeys": ["workflow"]
      }
    },
    "refs": ["refs/tags/{tag}"],
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_2",
    "runnerEnvironments": ["github-hosted"]
  },
  "source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://slsa.dev/source-provenance/draft",
    "propertyPrefix": "MY_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    "protectedBranches": [
      {
        "name": "main",
        "notesRef": "refs/notes/commits",
        "targetLevel": "SLSA_SOURCE_LEVEL_2",
        "levels": [
          {
            "level": "SLSA_SOURCE_LEVEL_2",
            "requiredProperties": [
              {"name": "MY_SOURCE_GATED", "since": "2026-01-01T00:00:00Z"}
            ]
          }
        ]
      }
    ],
    "healedContinuity": false,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_1"
  }
}
```

A section is declared whole: every field the validator demands is one a
verb genuinely reads, and none is derivable — guessed defaults would be
a second source of truth about your own claims. What `source`'s are
doing, briefly: `identity` is who may sign links (a role, templated);
`protectedBranches[].notesRef` is the git notes ref that branch's links
are kept in, one per branch (a second branch is a second entry with a
ref of its own, and founds its own chain there); an optional
`protectedBranches[].legacyLeaves` lists that branch's links the ledger
does not reach, for a history that already forked;
`protectedBranches[].levels` is **your** claim about what your controls
establish — the judge deliberately does not fix requirements to rungs in
code; `underclaimLevel` is the level the emitter writes while a claim is
not yet provable; `healedContinuity: false` says your history carries no
healed spans (the home org's says `true`, because its does — bad history
is recorded, not designed around). Field semantics:
[policy-schema](policy-schema.md).

### If you audit

The audits hold a population to what the same document says it owes.
`assert evidence` reads `evidence` where you declare it, `assert chains`
reads `chains` and walks what `source` protects, and every one of them
enumerates through `population`:

```json policy-auditor
{
  "issuer": "https://token.actions.githubusercontent.com",
  "trust": {
    "provenance": {
      "signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"
    }
  },
  "source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://slsa.dev/source-provenance/draft",
    "propertyPrefix": "MY_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    "protectedBranches": [
      {
        "name": "main",
        "notesRef": "refs/notes/commits",
        "targetLevel": "SLSA_SOURCE_LEVEL_2",
        "levels": [
          {
            "level": "SLSA_SOURCE_LEVEL_2",
            "requiredProperties": [
              {"name": "MY_SOURCE_GATED", "since": "2026-01-01T00:00:00Z"}
            ]
          }
        ]
      }
    ],
    "healedContinuity": false,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_1"
  },
  "population": {
    "repositories": [
      {"repo": "widget"},
      {"repo": "site", "tracks": ["source"], "reason": "publishes no releases"}
    ]
  },
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {
      "binary": {"bundles": ["attestations-binaries.intoto.jsonl"]}
    }
  },
  "chains": {
    "exceptions": [
      {"repo": "site", "reason": "no chain founded yet"}
    ]
  }
}
```

### If you audit one repository

"Does every release I published still verify" needs no manifest and no
`evidence` section. The policy that verifies one release audits all of
them, and `releasesFrom` names the first release you hold to it:

```json policy-release-auditor
{
  "issuer": "https://token.actions.githubusercontent.com",
  "trust": {
    "provenance": {
      "signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"
    }
  },
  "build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {
        "externalParameterKeys": ["workflow"]
      }
    },
    "refs": ["refs/tags/{tag}"],
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_2",
    "runnerEnvironments": ["github-hosted"]
  },
  "releasesFrom": {"widget": "v1.0.0"}
}
```

```sh
stele assert evidence --repo acme/widget --policy policy.json
stele assert evidence --repo acme/widget --policy policy.json --depth full
```

The first asks that provenance is published for every artifact the forge
lists, in the attestation store or among the release's own files, and
verifies nothing. The second verifies each release as
`stele verify release` does. An artifact with no provenance is a finding
(exit 1); a file or an attestation the run could not read is exit 4,
never a pass. A release that lists no artifact owes nothing. Where a
release also holds files your build does not make, `build.artifacts`
says which ones it does.

### Checking a release in a workflow

To verify a release you depend on, yours or anyone's, one step does it.
The action builds stele from the commit you pin it at, runs one
`stele verify`, and fails the job when stele does:

```yaml
permissions:
  contents: read
  attestations: read
steps:
  - uses: monumental-archive/stele/actions/verify@<commit>
    with:
      repository: them/theirs
      tag: v1.2.3
      mode: release
      policy-repository: you/yours
      policy-ref: <commit>
      policy-path: policy.json
```

Those two permissions are all it needs. `mode` is `release` or `vsa`.
`policy-ref` is a full commit; leave it and `policy-repository` out to
read the policy from a workspace you have already checked out.

### Keeping the policy loadable across a pin bump

Your policy is committed beside a pinned stele, and a breaking release
of stele moves what that binary accepts ([versioning](versioning.md)).
Use a new policy key only once the stele you pin has it. Ask the
engine directly, in a lint rather than at the moment some unrelated
verb runs:

```sh
stele verify policy --policy path/to/policy.json
```

Offline, reaching nothing: a document that loads says nothing and exits
0, and any other exit prints the engine's own refusal. Run it at the pin
you actually ship, and a bump that would have broken your belt breaks
one lint line instead, naming the key.

## The couplings that are real

Stated honestly rather than discovered:

- **`emit chain` execs `cosign sign-blob` under an ambient keyless
  identity.** Deliberate — the binary has no identity of its own; the
  capability boundary lives above this tool. Free in CI with OIDC;
  outside CI it is an interactive browser flow, and your
  `source.identity` must then admit a human identity.

- **`emit chain` and `emit chain-append` require
  `--committer "Name <email>"`.** It names who writes the ledger's
  commits, whether stele clones the repository (`--clone`) or you hand
  it yours (`--git-dir`). Nothing is read from a git config: the ledger
  is permanent and world-readable, so its author is stated.

- **`derive claims` reads GitHub's branch-protection rules API**, and
  `emit chain` requires `--claims`. On another forge you can
  hand-write the claims payload — the format is stele's, not
  GitHub's — but no deriver exists for you yet; that is an absent
  mechanism, not a refused one.

- **`assert` needs a forge with releases** (GitHub or GHES via
  `--server-url`). It is the org-corpus verb: it walks a population
  and holds it to what the policy declares. A single-repo adopter runs
  it with `--repo`, and [auditing one
  repository](#if-you-audit-one-repository) takes no more policy than
  verifying one release.

  **You do not have to be uniform.** By default the population is every
  repository the listing shows, archived repositories and forks aside —
  no configuration. When your repositories are not all the same shape,
  the policy's `population` section says so per repository and per
  track, and a repository declared outside a track produces nothing
  there: no finding, no count, no cell. It is a statement about what you
  OWN, never an excuse for what you owe — see
  [policy-schema.md](policy-schema.md#population). The same section
  scopes a single repository that chases one track and not the others.

  The exception is **`assert permissions`**, which needs neither a forge
  nor a release: pointed at a checkout it reads workflow files off disk
  and holds every caller to what the workflow it calls asks for. A
  repository whose reusable workflows sit beside their callers declares
  no shared tree at all and gets the join over its own calls — see the
  `permissions` section in
  [policy-schema.md](policy-schema.md#the-permissions-section).

  It is also the exception to the paragraph above. It asks no track
  question — a repository that publishes nothing still has workflows
  — so pointed at an org it reads your roster WHOLE: listing a
  repository in `population` means its grants are audited, even where
  the same entry declares it outside every evidence track.

## What you can skip

- **All of `assert`**, until you have a corpus worth auditing.
- **`releasesFrom`**, if you have no releases from before you adopted
  this. Absent, every release is judged (every one `tags.tagPattern`
  selects, once you declare `tags`), which is exactly right for a
  repository with no history. One that has history declares one tag: the
  first release that carries everything the policy asks.
- **`trust.verdict` and `trust.decision`**, until something of yours
  emits VSAs or release decisions for something else of yours to
  check.

## What this org's docs are not

The remaining documents in `docs/` specify mechanisms — formats,
schemas, walks. Where one mentions the home organization it is as a
worked example, never a precondition; if you find a place where the
only way to express your claim is to edit this tool, that is a bug
in the layout, and the repository's first rule says so in writing.
