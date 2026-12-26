# Source of this capture

`report.json` is osv-scanner 2.8.0's report over an inventory of two
packages, `serde_cbor` 0.11.2 and `golang.org/x/text` 0.3.7, taken
2026-12-26 (stele#751) with the arguments `osv.Runner` gives:

```bash
osv-scanner scan source -L <inventory>.spdx.json --format json
```

The advisories' prose is left out. What stays is identifiers, versions,
ranges and dates.
