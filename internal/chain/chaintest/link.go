package chaintest

import (
	"encoding/base64"
	"fmt"

	"github.com/monumental-archive/stele/internal/chain"
)

// Founding is the ledgerPrev of a link that founds its chain.
const Founding = "null"

// Following is the ledgerPrev of a link signed on top of the note on
// another revision.
func Following(rev string, note []byte) string {
	return fmt.Sprintf(`{"revision": %q, "noteSha256": %q}`, rev, chain.SHA256Hex(note))
}

// Link renders the note of a link with the given ledgerPrev, a JSON
// value. Its structure is whole, so chain.Read reads it as a link and
// its ledger pointer can be asked for. It attests no revision and its
// bundles prove nothing, so no walk that verifies one accepts it.
func Link(ledgerPrev string) []byte {
	half := func(statement string) string {
		return fmt.Sprintf(`{"payloadType": %q, "statement": %q, "bundle": {}}`,
			chain.StatementType, base64.StdEncoding.EncodeToString([]byte(statement)))
	}

	return fmt.Appendf(nil, `{"version": %d, "provenance": %s, "vsa": %s}`,
		chain.NoteV3, half(`{"predicate": {"ledgerPrev": `+ledgerPrev+`}}`), half(`{}`))
}
