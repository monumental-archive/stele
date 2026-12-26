# Source of this capture

`iiif-server-advisories.jsonl` is the stream cargo-deny 0.20.2 wrote to
standard error, taken 2026-11-21 (stele#515) in a clone of
`monumental-archive/iiif-server` at commit
`a0d8fef9117b4aa4d5f869ad4f543523438c659f`:

```bash
cargo deny --format json check advisories
```

Each diagnostic carries the text of its RustSec advisory,
RUSTSEC-2026-0542 and RUSTSEC-2026-0543. That text is the advisory
database's, under CC0-1.0, so `REUSE.toml` declares this file apart
from the rest of the repository.
