# Source of this capture

`release.json` is the source verdict release-lab v0.29.3 published, its
`source-verdict.json` asset, read 2026-12-26: the envelope `SourceVSA` is
handed, signature included. Nothing in it is hand-written; `jq` laid it
out:

```bash
gh release download v0.29.3 -R monumental-archive/release-lab \
  -p source-verdict.json -O - | jq .
```

The tag's commit is `13e5668cc18a5dae03447c2d7ff6cab15795eaf5`, and the
machinery that signed it was at
`a787f6777350b464c76dc461540128bce69ca618`.

It seeds `FuzzOpenSourceVerdict` and `FuzzSourceVSA` in
`internal/verify/fuzz_internal_test.go`.
