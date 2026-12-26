# Source of this capture

`note-1edb12c.json.published` is one link of this repository's own
ledger, byte for byte: the git note `refs/notes/commits` held for
`1edb12ca55f28e0fd242b016758dfb70c1f2afb9` (`main`), read 2026-12-26.
Taken with nothing hand-written:

```bash
git fetch origin refs/notes/commits:refs/notes/commits
git cat-file blob 7401b5d7e2dcc900f7a0fcf6834a3aa010090a77
```

The fuzz targets in `internal/chain/fuzz_test.go` start from it. Its
name does not end in `.json`, so no formatter rewrites the bytes the
next link's `noteSha256` covers.
