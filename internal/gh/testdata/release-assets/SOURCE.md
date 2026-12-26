# Source of this capture

What the forge states of a release's assets, one answer of each form,
read 2026-12-26 (stele#764) with `gh api`:

- `cli-v2.108.0.json`: `GET /repos/cli/cli/releases/tags/v2.108.0`, a
  release each of whose assets the forge states a digest for;
- `cli-v2.40.0.json`: `GET /repos/cli/cli/releases/tags/v2.40.0`, one
  uploaded before it began to, whose every `digest` is `null`.

Each drops the release's notes (`body`), which are its authors' prose,
who published, uploaded and reacted to it, and the forge's opaque
`node_id`s. Everything else is as it was answered.
