// Fuzz targets for the readers of a base image (#510). Its reference is
// typed into another repository's Dockerfile or policy, in a grammar half
// ours and half go-containerregistry's; its provenance is what its
// publisher's registry serves. The references are the ones the package's
// own tests read, and the provenance is the recorded one.

package baseimage_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/baseimage"
	"github.com/monumental-archive/stele/internal/oci"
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

// FuzzJudgeUpstream takes the provenance of two platforms, none where
// there are no bytes, and the source a policy says each must name.
func FuzzJudgeUpstream(f *testing.F) {
	images := recorded(f)
	for _, p := range images {
		f.Add(images[0].Statements[0], p.Statements[0], pgRepository, "14/bookworm")
	}

	f.Add(images[0].Statements[0], []byte(nil), pgRepository, "14/bookworm")

	f.Fuzz(func(_ *testing.T, first, second []byte, repository, directory string) {
		platforms := []oci.PlatformStatements{{Platform: "linux/amd64"}, {Platform: "linux/arm64/v8"}}

		for i, statement := range [][]byte{first, second} {
			if len(statement) > 0 {
				platforms[i].Statements = [][]byte{statement}
			}
		}

		if _, err := baseimage.JudgeUpstream(pgRef, platforms, repository, directory); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
