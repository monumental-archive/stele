# Source of these pages

Three pages of the SLSA specification, copied from
`slsa-framework/slsa` at its tag `v1.2`, commit
`19e4e2f005f871270c4f555fc47afecfb37f3efe`, read 2026-12-26:

- `build-requirements.md.fixture` and `source-requirements.md.fixture`:
  the pages of those names under `docs/spec/v1.2/`, byte for byte.
- `dependency-track.md.fixture`: `docs/spec/draft/dependency-track.md`,
  a draft that SLSA v1.2 approves no part of. Lines 47 and 120 each held
  two spaces and nothing else; those four bytes are removed, because
  `lint:editorconfig` refuses trailing white space. Every other byte is
  the page's.

Each is saved as `<page>.md.fixture`, never as `<page>.md`: under its own
name this repository's Markdown lint would read it as its own.

They are the specification's prose, under its own licence, which
`REUSE.toml` declares for them: the Community Specification License 1.0
(`LICENSE.md` at that commit), and the Apache License 2.0 for the
portions its `README.md` says predate that licence and were not brought
under it. Nothing there says which lines those are. The test in
`internal/level/requirements_test.go` holds each requirement's text to
them, so a page is never edited: a later version of the specification is
recorded beside this one.
