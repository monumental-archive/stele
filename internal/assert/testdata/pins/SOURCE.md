# Source of these captures

Three files that pin what they use by digest or commit, each byte for
byte as its repository held it, read 2026-12-26. Only the names here
gained `.txt`, so that no linter reads them as this repository's own:

- `publish.yml.txt`: `.github/workflows/publish.yml` of this repository
  at `1edb12ca55f28e0fd242b016758dfb70c1f2afb9`, the publish stub.
- `pgrx-base-images.toml.txt`: `docker/pgrx-base-images.toml` of
  `monumental-archive/.github` at
  `f118c71539cd5a209b586c9c1f54a25992c56368` (0BSD), a pin file.
- `fulcio.Dockerfile.txt`: `Dockerfile` of `sigstore/fulcio` at
  `e594bbfaf3a271bff3dbad17f5b877c7f5bf1bb0` (Apache-2.0), a build file
  whose bases carry a digest.

The fuzz targets in `internal/assert/fuzz_internal_test.go` start from
them, and `internal/emit/fuzz_test.go`'s from the pin file.
