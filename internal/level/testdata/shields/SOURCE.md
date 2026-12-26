# Source of this capture

Two cells of this repository's own published board, the `levels` branch
of `monumental-archive/stele` at commit
`b8fc25391d6636a7de3d9aa051451d6f917007bf`, read 2026-12-26. Nothing in
them is hand-written; `jq` laid them out:

```bash
gh api "repos/monumental-archive/stele/contents/stele/<cell>?ref=b8fc25391d6636a7de3d9aa051451d6f917007bf" \
  -H 'Accept: application/vnd.github.raw' | jq .
```

- `build.shield.json`: a level on a released track.
- `dependency.shield.json`: a level on a draft track, which its message
  says.

They seed `FuzzDecodeShield` in `internal/level/fuzz_test.go`.
