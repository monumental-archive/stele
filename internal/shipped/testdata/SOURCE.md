# Source of these captures

`envelope-line-seed.jsonl` is the asset
`slsa-verifier-linux-amd64.intoto.jsonl` of slsa-framework/slsa-verifier
`v2.7.1`, downloaded 2026-12-26: the provenance the older SLSA generator
publishes beside a binary, one bare DSSE envelope on one line. The
release's own bytes are 17472, with the sha256 `b567f5ed…2df1f4`. A
newline is added after them here, which the line format admits.

It is a signed statement about another party's build, and stays under
this repository's own annotation.

`signed-statement-seed.jsonl` is the asset `source-verdict.json` of
monumental-archive/stele `v0.32.0`, byte for byte as downloaded
2026-12-26: one line, sha256 `662009bf…683e4b`.
