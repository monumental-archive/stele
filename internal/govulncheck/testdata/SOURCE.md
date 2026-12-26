# Source of this capture

`pup-seed.jsonl` is one run of govulncheck v1.11.0, the version
`mise.toml` pins, under go1.27.5, taken 2026-12-26 (stele#510) in a
clone of `ericchiang/pup` at commit
`5a57cf111366c7c08999a34b2afd7ba36d58a96d`:

```bash
govulncheck -json ./... | jq -c 'select(has("osv") | not)'
```

The filter changes two things. It leaves out the `osv` messages, which
are whole entries of the Go vulnerability database, other people's
prose, and which the reader does not read. It writes each message on
one line, where govulncheck indents it. The config, SBOM, progress and
finding messages keep every field. The findings reach all three levels.
