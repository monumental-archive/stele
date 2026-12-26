package assertcmd

import (
	"net/http"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/verify"
)

// assertEnv is what `stele assert` is handed.
type assertEnv struct {
	*command.Env

	// newTagVerifier builds the verifier of release-tag signatures.
	newTagVerifier func(rootJSON []byte, sanPattern, issuer string) (assert.TagVerifier, error)
	// newDeepVerifier builds the evidence walk's full-depth options.
	newDeepVerifier func(
		vp *policy.Policy, tags assert.TagResolver, bv verify.BundleVerifier, history sourcechain.Histories,
	) (*assert.FullDepth, error)
	// newPublishedFetcher builds the read of the stores that serve a
	// release's files.
	newPublishedFetcher func() assert.BytesFetcher
	// newLogHTTP and newLogClock are the certificate log's transport and
	// the clock its reads are bounded by.
	newLogHTTP  func() ctlog.Doer
	newLogClock func() ctlog.Clock
	// newSignerForge builds the forge a logged certificate is reconciled
	// through, and the web origin certificates name that forge by.
	newSignerForge func(forge gh.Forge, git *gitfetch.Session) (assert.SignerForge, string, error)
}

// newAssertEnv is the environment the binary runs the command in.
func newAssertEnv(base *command.Env) *assertEnv {
	return &assertEnv{
		Env: base,

		newTagVerifier: func(rootJSON []byte, sanPattern, issuer string) (assert.TagVerifier, error) {
			return loadTagTrust(rootJSON, sanPattern, issuer)
		},
		newDeepVerifier:     engineFullDepth,
		newPublishedFetcher: func() assert.BytesFetcher { return published.New(assertName(targetPublished)) },
		newLogHTTP:          func() ctlog.Doer { return &http.Client{} },
		newLogClock:         func() ctlog.Clock { return ctlog.WallClock{} },
		newSignerForge: func(forge gh.Forge, git *gitfetch.Session) (assert.SignerForge, string, error) {
			return signerForgeOf(forge, git)
		},
	}
}
