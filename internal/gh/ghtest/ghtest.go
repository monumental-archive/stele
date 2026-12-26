// Package ghtest is test support: what a scripted forge says of a
// release's assets, taken from their bytes as the live one takes it, so
// that no fake states a size or a digest its own bytes do not have.
package ghtest

import (
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gh"
)

// Listing is a release's listing: the assets named, in order, each with
// the size and the digest of its bytes. A name with no bytes is listed
// as the empty file, which is all a test that reads names alone needs.
func Listing(names []string, files map[string][]byte) []gh.ReleaseAsset {
	out := make([]gh.ReleaseAsset, 0, len(names))

	for _, name := range names {
		out = append(out, gh.ReleaseAsset{
			Name: name, Size: int64(len(files[name])), SHA256: chain.SHA256Hex(files[name]),
		})
	}

	return out
}

// Head is the first n bytes of an asset, or all of a shorter one.
func Head(raw []byte, n int64) []byte { return raw[:min(int64(len(raw)), n)] }
