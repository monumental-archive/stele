# Adopting stele

Start with one repository. An organisation is the same thing with a
population. The test suite loads every policy on this page and runs every
command in it (`internal/policyfile/doc_test.go`,
`internal/cli/document_internal_test.go`).

## One repository

### Measure it

```sh
stele level --repo you/yours
```

It takes no policy. It judges the build, source and draft dependency
tracks, on the branch the repository calls its own, and prints under each
level every requirement above it that did not hold, why, and what the
specification asks: that is the list of what to do next. It needs `git`
2.44 or newer and fetches the history it reads itself, with no checkout.
[level.md](level.md) says how each level is judged.

It gates nothing until you ask it to. To fail a run that measures less
than you mean to keep, name the least you accept, for every track or for
one:

```sh
stele level --repo you/yours --at-least build=2 --at-least source=1
```

A minimum lasts for that one run, and the level reported is the same with
it and without.

### Verify its releases

A policy says whose signature you accept. The smallest one that loads is
an issuer and the workflow that signs your provenance:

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

`{owner}` and `{repo}` are filled with the repository under
verification, so the same document serves every repository that signs for
itself.

To verify a release, add `build`. This is the whole policy of a
repository whose release workflow attests what it builds with the
forge's own action; change `release.yml` to the name of yours:

```json policy-single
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
    "artifacts": ["{repo}-{tag}-*"],
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_2",
    "runnerEnvironments": ["github-hosted"]
  }
}
```

`refs` is where your releases are built: a push of the release tag, here.
`artifacts` is the files your build claims, by name, and leaving it out
claims every file the release publishes. [`build.refs`](policy-schema.md#buildrefs)
gives the form for a project that builds on a branch.

Commit it, and verify a release:

```sh
stele verify release --policy policy.json --repo you/yours --tag v1.0.0
```

Exit 0 is a pass, and 2 is a command or a policy that cannot be used.
Exit 1 is a release that failed or one that could not be read, and the
last line says which. `--json` prints the verdict as one
[report](report-schema.md): `FAIL` for the first, `CANNOT_JUDGE` for the
second.

The last line of a pass gives the commit the release was built from, how
many files were verified, and whose list of files that was. The report
says the same in two facts:

| The policy declares | The line ends | `coverage` | `subjects` |
| --- | --- | --- | --- |
| `build.artifacts` | `the artifacts build.artifacts names;` and how many others were not judged | `listed` | `declared` |
| neither | `every artifact the forge lists` | `listed` | `listing` |
| `evidence` | `the release's manifest exactly` | `exact` | `manifest` |

`listed` holds each file to provenance by its digest, and does not judge
what else a statement names. `exact` also refuses a statement that names a
file the release does not claim.

### Checking a release in a workflow

To verify a release you depend on, yours or anyone's, one step does it.
The action builds stele from the commit you pin it at, runs one
`stele verify`, and fails the job when stele does:

```yaml verify-action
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

## What you can add

Each of these is a section of the same policy. A section you do not
declare is not owed, and a command that needs one you have not declared
refuses by its name. A section you do declare is declared whole.

| To add | Declare | Run | Your workflow gives it |
| --- | --- | --- | --- |
| a source chain | `source`, with `source.claims` | `stele derive claims`, `stele emit chain`, `stele verify chain` | an OIDC identity that is `source.identity`; `contents: write`; `cosign` on the path |
| signed verdicts | `build`, `trust.verdict` | `stele emit vsa`, `stele verify vsa` | a signing step under `trust.verdict.verifierWorkflow`, for the predicate `emit vsa` writes |
| an audit of every release | nothing more, or `releasesFrom` | `stele assert evidence` | nothing: it reads what you published |
| a release that states its own contents | `evidence` | `stele emit manifest`, `stele verify release` | the directory of what it publishes, the bundles that attest it, and a tree that states its version |

This policy declares the first two, for a repository that signs its own
releases, verdicts and chain. `source.claims` is left out of it: it
matches the rules your forge enforces, and
[its section](policy-schema.md#sourceclaims) gives one to start from.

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

[policy-schema.md](policy-schema.md) specifies every field.

### A source chain

One signed link per commit on a protected branch, kept in git notes
([chain-format.md](chain-format.md)). On each push to the branch, derive
what the forge enforces and emit the link:

```sh
stele derive claims --policy policy.json --repo you/yours \
  --branch main --out claims.json
stele emit chain --policy policy.json --repo you/yours \
  --clone https://github.com/you/yours --rev "$GITHUB_SHA" \
  --claims claims.json --actor "$GITHUB_ACTOR" --actor-id "$GITHUB_ACTOR_ID" \
  --committer "Your Name <you@example.com>" --machinery-digest "$GITHUB_SHA" \
  --policy-uri "https://github.com/you/yours/blob/$GITHUB_SHA/policy.json"
```

The first link is emitted with `--genesis`. Anyone can walk the result,
in a clone that has the notes ref:

```sh
stele verify chain --policy policy.json --repo you/yours --git-dir .
```

### Signed verdicts

`emit vsa` verifies a published release in full and writes the predicate
of its verdict. Your workflow signs that predicate:

```sh
stele emit vsa --policy policy.json --repo you/yours --tag v1.0.0 \
  --git-dir . --subjects subjects.txt \
  --signer-digest "$GITHUB_SHA" --machinery-digest "$GITHUB_SHA" \
  --policy-uri "https://github.com/you/yours/blob/$GITHUB_SHA/policy.json" \
  --out vsa.json
```

A consumer reads the published verdict:

```sh
stele verify vsa --policy policy.json --repo you/yours --tag v1.0.0
```

### An audit of every release

Whether every release you published still verifies takes no more policy
than verifying one did. If you have releases from before you adopted it,
add the first one you hold to it, by the repository's name:

```json policy-start
"releasesFrom": {"yours": "v1.0.0"}
```

```sh
stele assert evidence --policy policy.json --repo you/yours
stele assert evidence --policy policy.json --repo you/yours --depth full
```

The first asks that provenance is published for every file your build
claims, in the attestation store or among the release's own files, and
verifies nothing. The second verifies each release as
`stele verify release` does. A file with no provenance is a finding (exit
1); one the run could not read is exit 4, never a pass. A release that
lists no artifact owes nothing.

### A release that states its own contents

A manifest names everything the release published and says what each
thing is ([the release evidence
manifest](policy-schema.md#the-release-evidence-manifest)). Write it
beside the assets before you publish them:

```sh
stele emit manifest --policy policy.json --classes binary --store-vsa true \
  --machinery-tree . --assets-dir dist --bundles-dir bundles \
  --leg-lines binary=legs.txt --out dist/evidence-manifest.json
```

`verify release` then reads the release's subjects from it. The manifest
says what the release holds, so a policy that declares `evidence` leaves
`build.artifacts` out: the two together do not load. The next policy
declares an `evidence` section.

## An organisation

The audits judge many repositories by the one policy. Which ones is the
population: with none declared, every repository the listing shows,
archived repositories and forks aside. A `population` section names them
instead, and a repository declared outside a track is not asked about it
([population](policy-schema.md#population)).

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

Print the population, then audit it:

```sh
stele derive population --policy policy.json --org you
stele assert evidence --policy policy.json --org you
stele assert chains --policy policy.json --org you
```

Every audit reads `population` and `debtFile`. Beside them:

| Audit | Reads |
| --- | --- |
| `assert evidence` | `evidence`, or `build.artifacts` where you declare none; `releasesFrom` |
| `assert chains` | `chains`, `source` |
| `assert tags` | `tags`, `source`, `releasesFrom` |
| `assert blast-radius` | `blastRadius`, `evidence`, `releasesFrom` |
| `assert permissions` | `permissions` |
| `assert signer-certificates` | `signerCertificates` |

A repository with releases from before you adopted this declares the
first one to judge in [`releasesFrom`](policy-schema.md#releasesfrom).

## Getting the binary

`go install github.com/monumental-archive/stele/cmd/stele@<tag>`, or the
tarball for your platform from a release.

## Keeping the policy loadable across a pin bump

Your policy is committed beside a pinned stele, and a breaking release
of stele moves what that binary accepts ([versioning](versioning.md)).
Use a new policy key only once the stele you pin has it. Ask the engine
directly, in a lint:

```sh
stele verify policy --policy policy.json
```

It reaches nothing. A document that loads says nothing and exits 0, and
any other exit prints the engine's own refusal, naming the key.

## The couplings that are real

- **`emit chain` signs by running `cosign sign-blob`** under the identity
  of the workflow it runs in, and refuses to run from any workflow but
  the one `source.identity` names. The binary has no identity of its own.
- **`emit chain` and `emit chain-append` require
  `--committer "Name <email>"`.** It names who writes the ledger's
  commits. Nothing is read from a git config: the ledger is permanent,
  so its author is stated.
- **`derive claims` reads GitHub's branch rules**, and `emit chain`
  requires what it writes.
- **`assert permissions` needs no forge.** Without `--org` or `--repo` it
  reads the workflow files of the checkout it is pointed at, and holds
  each caller to what the workflow it calls asks for
  ([permissions](policy-schema.md#the-permissions-section)). Over an
  organisation it asks no track question, so every repository the
  population names is read, whatever its `tracks` say.
