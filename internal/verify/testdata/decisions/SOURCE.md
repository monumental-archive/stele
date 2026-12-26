# Source of this capture

Two release decisions release-lab signed, read 2026-12-26 from the
attestation store of the `monumental-archive` owner. Each file is the
statement inside the bundle, which is what `ReadDecision` is handed.
Nothing in them is hand-written; `jq` laid them out:

```bash
gh api "/orgs/monumental-archive/attestations/sha256:<hex>?per_page=100" \
  | jq '.attestations[].bundle.dsseEnvelope.payload | @base64d | fromjson
      | select(.predicateType | test("release-decision"))'
```

- `release.json`: subject `54e583bc…d7ae3`, the image inventory of
  release v0.29.3. It names its tag.
- `stream.json`: subject `e13770cc…ad336`, the amd64 image the
  `continuous` run 52007608782 published. A stream has no version, so it
  names no tag.

The predicate type and the conclusion the target passes beside them are
the ones the organisation's policy declared on the day of the capture.
They seed `FuzzReadDecision` in `internal/verify/fuzz_test.go`.
