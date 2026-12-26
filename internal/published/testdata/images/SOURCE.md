# Source of this capture

The `images` input two jobs of one release were handed, release-lab
v0.29.3, `publish` run 50279476332 of 2026-12-18, read 2026-12-26 out of
each job's log. Nothing in them is hand-written; `jq` laid them out:

```bash
gh api repos/monumental-archive/release-lab/actions/jobs/<job>/logs \
  | sed -n 's/.*UNTRUSTED_IMAGES: \(\[.*\)/\1/p' | head -1 | jq .
```

- `oci-image.json`: job 155093919531, "Tag the image index". One image,
  the three keys the reader uses.
- `pgrx-extension-images.json`: job 155094150809, "Assemble and sign
  extension images VSA". Five images of one repository, each with `pg`
  beside them, a key the reader leaves alone.

They seed `FuzzParseImages` in `internal/published/fuzz_test.go`.
