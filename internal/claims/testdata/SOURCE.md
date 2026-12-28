# Source of these captures

`forge/` holds the answers of GitHub's rules API for
`monumental-archive/stele`, branch `main`, as `stele derive claims`
read and recorded them on 2026-12-28 (stele#824):

```bash
stele derive claims --policy slsa/policy.json \
  --repo monumental-archive/stele --branch main \
  --canon-root <canon> --canon-digest <commit> --capture <dir>
```

`<canon>` is `monumental-archive/.github` at commit
`32a01f7d680d948047c9161227cebb6e481c5511`, and the policy is its own.
Each file is the capture's own, under the capture's own name, written
through `jq .` and laid out by biome, which change no value.

- `rulesets.json`: the repository's rulesets, inherited ones included.
- `branches/main.json`: the effective rules of `main`.
- `rulesets/<id>.json`: one ruleset in full.

The fuzz targets in `internal/claims/fuzz_internal_test.go` start from
them.
