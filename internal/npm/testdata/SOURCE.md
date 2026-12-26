# Source of this capture

`checkout-seed.json` is what npm 11.19.1 printed, byte for byte, taken
2026-12-26 (stele#510) over the `package.json` and `package-lock.json`
of `actions/checkout` at v7.0.1, commit
`3d3c42e5aac5ba805825da76410c181273ba90b1`:

```bash
npm ls --all --json --package-lock-only \
  --omit=dev --omit=peer --omit=optional
```

These are the arguments `npm.Runner` gives. Neither this repository nor
the belt pins an npm.
