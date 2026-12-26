// The clients a command reads the forge through, and the recordings it
// replays one from.

package command

import (
	"fmt"
	"io"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/gitfetch"
)

// newGitSession builds the session a walk reads git objects through
// (stele#384): every repository fetched once, from the same forge
// server the forge reads go to and with the same credential.
func newGitSession(token string, want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
	return &gitfetch.Session{
		Remote: gitfetch.GitHubRemote(gh.DefaultServer), Token: token, Want: want, Log: log,
	}
}

// CloseSession removes what a walk fetched. A directory that will not
// go is said, never swallowed: the property is that nothing is left
// behind.
func CloseSession(s io.Closer, stderr io.Writer) {
	if err := s.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err) //nolint:errcheck // a warning: the run's own verdict stands
	}
}

// newStoreClient builds the client over the forge's attestation store.
func newStoreClient(token string, noRetry bool) *ghstore.Client {
	c := ghstore.New(token)
	if noRetry {
		// The auditor stance: a wrong digest refuses now instead of
		// riding the just-published propagation ladder (#19 item 4).
		c.Attempts = 1
	}

	return c
}

// OpenSnapshot opens the recording --snapshot names.
func OpenSnapshot(dir string) (gh.Snapshot, error) {
	s, err := gh.OpenSnapshot(dir)
	if err != nil {
		return gh.Snapshot{}, fmt.Errorf("--snapshot: %w", err)
	}

	return s, nil
}
