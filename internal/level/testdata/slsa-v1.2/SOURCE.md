# Source of these pages

Four pages of the SLSA specification, copied from
`slsa-framework/slsa` at its tag `v1.2`, commit
`19e4e2f005f871270c4f555fc47afecfb37f3efe`, read 2026-12-26:

- `build-requirements.md.fixture`, `source-requirements.md.fixture` and
  `verifying-artifacts.md.fixture`: the pages of those names under
  `docs/spec/v1.2/`.
- `dependency-track.md.fixture`: `docs/spec/draft/dependency-track.md`,
  a draft that SLSA v1.2 approves no part of.

They are the specification's prose, under its own licence, the Community
Specification License 1.0 (`LICENSE.md` at that commit), which
`REUSE.toml` declares for this directory. The test in
`internal/level/requirements_test.go` holds each requirement's text to
them, so a page is never edited: a later version of the specification is
recorded beside this one.
