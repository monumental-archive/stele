# Source of this capture

`release-lab-seed.jsonl` is what cargo 1.100.1 printed, one line, taken
2026-12-26 (stele#510) in a clone of `monumental-archive/release-lab`
at v0.12.1, commit `94dea4621e56d3dbb043137ac59fe4b7dfe7acab`:

```bash
cargo metadata --format-version 1 --locked \
  --filter-platform x86_64-unknown-linux-gnu
```

Two paths of the machine it ran on are replaced, and nothing else: the
clone's by `/release-lab`, and `CARGO_HOME` by `/cargo`. Neither this
repository nor the belt pins a cargo.
