# Source of these captures

Two releases of projects outside this organisation, read 2026-12-26 for
monumental-archive/stele#765: what each forge listing says the release
carries, and the SLSA provenance statement stored over its files. They
are facts about another party's build and hold no authored work, so they
stay under this repository's own annotation.

- `cli-v2.108.0-provenance.json`: the statement of the provenance
  attestation GitHub stores for cli/cli `v2.108.0`, run 49898843460,
  attempt 3. Read with `gh attestation download` for
  `gh_2.108.0_windows_arm64.zip`; two earlier attempts of the same run
  are stored beside it, over the same revision and ref.
- `mise-v2026.12.16-provenance.json`: the same for jdx/mise
  `v2026.12.16`, run 51368954256, the one provenance statement the store
  holds over any of the release's files.
- `cli-v2.108.0-assets.json`, `mise-v2026.12.16-assets.json`:
  `GET /repos/{owner}/{repo}/releases/tags/{tag}`, kept to `tag_name`,
  `html_url` and each asset's `name`, `size`, `digest` and `url`.

Each statement is the decoded DSSE payload, re-indented by `jq .` and
otherwise as signed. A test's scripted verifier returns it: no signature
is held here. What the certificates of the two said, which the tests
script beside them:

| | cli/cli | jdx/mise |
| --- | --- | --- |
| identity | `…/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk` | `…/jdx/mise/.github/workflows/release.yml@refs/tags/v2026.12.16` |
| build config | the identity | the identity |
| build signer digest | `2f28d66f…5b81` | `03cab07e…8008` |
| runner | `github-hosted` | `github-hosted` |

Measured beside them, on the same day. The tag of each release is at the
commit its provenance names. cli/cli's statement names 21 of the 22
listed files; the other is the checksum file. jdx/mise's names 40 of 60;
the other 20 carry the forge's own release attestation and no provenance.
