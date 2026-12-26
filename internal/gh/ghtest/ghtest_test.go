package ghtest_test

import (
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
)

// TestListing: each asset is listed in the order named, with its own
// bytes' size and digest.
func TestListing(t *testing.T) {
	t.Parallel()

	got := ghtest.Listing([]string{"b", "a"}, map[string][]byte{"b": []byte("abc")})
	want := []gh.ReleaseAsset{
		{Name: "b", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{Name: "a", SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	}

	if !slices.Equal(got, want) {
		t.Errorf("Listing = %+v, want %+v", got, want)
	}
}

// TestHead: a head is as long as was asked for, or as the asset is.
func TestHead(t *testing.T) {
	t.Parallel()

	for n, want := range map[int64]string{2: "ab", 3: "abc", 4: "abc"} {
		if got := string(ghtest.Head([]byte("abc"), n)); got != want {
			t.Errorf("Head(abc, %d) = %q, want %q", n, got, want)
		}
	}
}
