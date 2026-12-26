# Source of this capture

An attestation listing the forge answers by link, and what each link
answers, read 2026-12-26 (stele#763):

- `listing.json`: `GET /repos/cli/cli/attestations/sha256:09e70fd9…f691e`
  (`gh_2.108.0_linux_amd64.tar.gz` of cli/cli release `v2.108.0`), taken
  with `gh api`, whole and re-indented. Each `bundle` is `null` as the
  forge answered it. Each `bundle_url` was a time-limited signed URL on
  another host, which is never committed; it is replaced by the path of
  the file below, and the test puts its own server in front.
- `bundle-1.snappy.bin` to `bundle-4.snappy.bin`: the body each address
  answered, in the listing's order and byte for byte, read with `curl`
  and no credential. Each was answered as HTTP 200,
  `Content-Type: application/x-snappy`, and is one snappy block holding
  a Sigstore bundle: a release attestation, then three of SLSA
  provenance.
