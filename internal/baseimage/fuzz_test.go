// Fuzz targets for the two pin readers (#510): a base's reference is
// typed into another repository's Dockerfile or policy, and its grammar
// is half ours and half go-containerregistry's. The seeds are the
// references the package's own tests read.

package baseimage_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/baseimage"
)

// addPins seeds a target with references of both kinds: what refuses one
// kind refuses the other, in its own words.
func addPins(f *testing.F) {
	f.Helper()

	for _, ref := range []string{
		"ghcr.io/acme/db:latest@" + pinDigest,
		"ghcr.io/acme/ext:1.2.3-pg18@" + pinDigest,
		"localhost:5000/acme/ext:1@" + pinDigest,
		"postgres:14-bookworm@" + pinDigest,
		"docker.io/library/postgres:14-bookworm@" + pinDigest,
		"ghcr.io/acme/db:latest",
		"ghcr.io/acme/db@" + pinDigest,
		"localhost:5000/acme/db@" + pinDigest,
		"ghcr.io/acme/db:@" + pinDigest,
		"ghcr.io/acme/db:latest@sha256:abc",
		"ghcr.io/Acme/db:latest@" + pinDigest,
	} {
		f.Add(ref)
	}
}

func FuzzParsePin(f *testing.F) {
	addPins(f)

	f.Fuzz(func(_ *testing.T, ref string) {
		if _, err := baseimage.ParsePin(ref); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzParseUpstreamPin(f *testing.F) {
	addPins(f)

	f.Fuzz(func(_ *testing.T, ref string) {
		if _, err := baseimage.ParseUpstreamPin(ref); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
