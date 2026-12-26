# Source of these captures

- `ct-300001-seed.json`: the get-entries answer of Sigstore's first
  certificate log (`https://ctfe.sigstore.dev/test`) for index 300001,
  read 2026-12-26 and laid out by `jq`, its values untouched. The
  entry is a final certificate, issued to a public GitHub Actions
  workflow. The two entries under
  `internal/assert/testdata/signer-certificates/` are precertificates,
  the other type `ParseLeaf` reads.
- `checkpoint-pass-seed.json`, `checkpoint-budget-seed.json`: two
  checkpoints stele v0.24.0 wrote on 2026-11-17 while judging
  `https://ctfe.sigstore.dev/2022`: one of a run that judged to the
  head, one of a run its budget ended first. Copied byte for byte from
  `monumental-archive/.github`, directory
  `tests/testdata/rekor_monitor/`, at commit
  `6eaf95b72f42c5ce276866712a00d7546f0de1cc` (`main`, read
  2026-12-26). Its `SOURCE.md` records the commands, and that the
  canon's formatter laid out their whitespace.
