# Source of these captures

- `tag-v0.32.0.payload` and `tag-v0.32.0.pem`: this repository's
  release tag `v0.32.0`, tag object
  `236c2a86880e981b119d141458fad480ba67d470`, read 2026-12-26 with
  `git cat-file tag v0.32.0` and cut where the signature begins, as git
  cuts it. The signature is gitsign's, made offline: it carries its own
  transparency-log entry.
- `trusted-root-seed.json`: the Sigstore trusted root `gh` serves.
- `bundle-seed.jsonl`: one bundle from the organisation's live
  attestation store.

Nothing here is hand-written. The fuzz targets of this package start
from these files.
