package chaintest_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
)

// TestLink: what Link renders is a link to the one reader, with the
// ledger pointer it was given.
func TestLink(t *testing.T) {
	t.Parallel()

	const rev = "1111111111111111111111111111111111111111"

	founding := chaintest.Link(chaintest.Founding)

	first, ok, err := chain.Read(founding)
	if err != nil || !ok {
		t.Fatalf("Read = %v, %v, want a link", ok, err)
	}

	if ptr, genesis, lerr := first.Ledger(); lerr != nil || !genesis || ptr != nil {
		t.Errorf("Ledger = %v, %v, %v, want genesis", ptr, genesis, lerr)
	}

	next, ok, err := chain.Read(chaintest.Link(chaintest.Following(rev, founding)))
	if err != nil || !ok {
		t.Fatalf("Read = %v, %v, want a link", ok, err)
	}

	ptr, genesis, err := next.Ledger()
	if err != nil || genesis || *ptr.Revision != rev || *ptr.NoteSHA256 != chain.SHA256Hex(founding) {
		t.Errorf("Ledger = %+v, %v, %v, want the pointer to %s", ptr, genesis, err, rev)
	}
}
