package chain_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// TestDocExamplesValidate runs every fenced example in
// docs/chain-format.md through the implementation. The canon's old
// format doc drifted into describing a note the engine refuses
// (stele#101) exactly because it was prose nothing executed; here a
// doc example the engine refuses is a red build. Fences are tagged
// `json note` and `json predicate`; the reader refuses a document with
// none of either, so deleting the examples cannot silently pass.
func TestDocExamplesValidate(t *testing.T) {
	t.Parallel()

	const spec = "../../docs/chain-format.md"

	for _, body := range clitest.Fences(t, spec, "json note") {
		n, err := jsonx.DecodeBytes[chain.Note]([]byte(body))
		if err != nil {
			t.Errorf("doc note example does not decode: %v", err)

			continue
		}

		if err := n.Validate(); err != nil {
			t.Errorf("doc note example is refused by Validate: %v", err)
		}
	}

	for _, body := range clitest.Fences(t, spec, "json predicate") {
		p, err := jsonx.DecodeBytes[chain.Predicate]([]byte(body))
		if err != nil {
			t.Errorf("doc predicate example does not decode: %v", err)

			continue
		}

		if _, _, err := p.Ledger(); err != nil {
			t.Errorf("doc predicate example is refused by Ledger: %v", err)
		}
	}
}
