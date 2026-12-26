// Fuzz targets for the bytes a certificate log and an earlier run hand
// this package (#510): a log answers what it likes, its leaves hold
// whatever certificate somebody submitted, and a checkpoint is a file
// kept outside this process. The seeds are the log's own answers and
// checkpoints stele wrote; each directory's SOURCE.md says where they
// came from.

package ctlog_test

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/trust"
)

// The two recorded checkpoints, the older tree first, and the log's
// proof that the first tree is a prefix of the second.
const (
	olderCheckpoint = "testdata/checkpoint-pass-seed.json"
	newerCheckpoint = "testdata/checkpoint-budget-seed.json"
	recordedProof   = "testdata/get-sth-consistency-seed.json"
)

// recordedEntries are the captured get-entries answers.
func recordedEntries(f *testing.F) [][]byte {
	f.Helper()

	return slices.Concat(
		testfile.Glob(f, filepath.Join(capturedDir, "ct-*.json")),
		testfile.Glob(f, "testdata/ct-*.json"),
	)
}

// recordedHead is the tree head of a recorded checkpoint.
func recordedHead(f *testing.F, path string) *ctlog.TreeHead {
	f.Helper()

	cp, err := ctlog.ReadCheckpoint(path)
	if err != nil {
		f.Fatal(err)
	}

	return &cp.TreeHead
}

// answering is a log that gives each input as its answer. One server
// lasts the whole target, since a server for each input would use up
// the machine's ports. The budget lets a refused read be asked again.
func answering(f *testing.F) func(answer) *ctlog.Client {
	f.Helper()

	const budget = 10 * time.Second

	served, script, _ := client(f, budget)

	return func(a answer) *ctlog.Client {
		script.restart(a)

		c := newClock()

		return &ctlog.Client{URL: served.URL, HTTP: served.HTTP, Clock: c, Deadline: c.Now().Add(budget)}
	}
}

// FuzzParseLeaf also reads the Fulcio extensions of each certificate it
// gets, which nothing but a leaf hands to Certificate.Fulcio.
func FuzzParseLeaf(f *testing.F) {
	for _, page := range recordedEntries(f) {
		f.Add(leafOf(f, page))
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		cert, err := ctlog.ParseLeaf(data)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		if _, err := cert.Fulcio(); err != nil {
			return
		}
	})
}

func FuzzReadCheckpoint(f *testing.F) {
	for _, checkpoint := range testfile.Glob(f, "testdata/checkpoint-*.json") {
		f.Add(string(checkpoint))
	}

	f.Fuzz(func(t *testing.T, body string) {
		if _, err := ctlog.ReadCheckpoint(writeFile(t, body)); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzTreeHead varies the whole answer: its status and the headers a
// refusal is read from as well as its body. Every read classifies its
// answer in one place, so the other two targets vary the body alone.
func FuzzTreeHead(f *testing.F) {
	ask := answering(f)

	head := string(testfile.Read(f, "testdata/get-sth-seed.json"))
	f.Add(http.StatusOK, "", "", "", head)
	f.Add(http.StatusTooManyRequests, "1", "", "", "")
	f.Add(http.StatusForbidden, "", "0", "1798324116", "")
	f.Add(http.StatusServiceUnavailable, "", "", "", "")

	f.Fuzz(func(t *testing.T, status int, retryAfter, remaining, reset, body string) {
		if status < http.StatusOK || status > 599 {
			return // no final status of an HTTP answer
		}

		log := ask(answer{status: status, body: body, header: map[string]string{
			"Retry-After": retryAfter, "X-Ratelimit-Remaining": remaining, "X-Ratelimit-Reset": reset,
		}})

		if _, err := log.TreeHead(t.Context()); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzConsistency(f *testing.F) {
	ask := answering(f)

	older, newer := recordedHead(f, olderCheckpoint), recordedHead(f, newerCheckpoint)
	f.Add(older.TreeSize, newer.TreeSize, string(testfile.Read(f, recordedProof)))

	f.Fuzz(func(t *testing.T, first, second uint64, body string) {
		if _, err := ask(ok(body)).Consistency(t.Context(), first, second); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzEntries(f *testing.F) {
	ask := answering(f)

	for _, page := range recordedEntries(f) {
		f.Add(uint64(0), uint64(0), string(page))
	}

	f.Fuzz(func(t *testing.T, start, end uint64, body string) {
		if _, err := ask(ok(body)).Entries(t.Context(), start, end); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzVerifyTreeHead varies the head. Which keys may sign one is the
// trusted root's to say, so the key is the recorded log's.
func FuzzVerifyTreeHead(f *testing.F) {
	trusted, err := trust.LoadRoot(testfile.Read(f, "../trust/testdata/trusted-root-seed.json"))
	if err != nil {
		f.Fatal(err)
	}

	verifier, err := ctlog.NewVerifier(trusted, "https://ctfe.sigstore.dev/2022")
	if err != nil {
		f.Fatal(err)
	}

	for _, path := range []string{olderCheckpoint, newerCheckpoint} {
		h := recordedHead(f, path)
		f.Add(h.TreeSize, h.Timestamp, h.RootHash, h.Signature)
	}

	f.Fuzz(func(_ *testing.T, size, timestamp uint64, rootHash, signature []byte) {
		head := &ctlog.TreeHead{TreeSize: size, Timestamp: timestamp, RootHash: rootHash, Signature: signature}
		if err := verifier.VerifyTreeHead(head); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// proofNodes is a log that serves these nodes as every proof.
type proofNodes [][]byte

func (p proofNodes) Consistency(context.Context, uint64, uint64) ([][]byte, error) { return p, nil }

// FuzzVerifyConsistency varies both heads and the proof, whose bytes are
// cut into nodes the length of a digest, the last one shorter where they
// do not divide.
func FuzzVerifyConsistency(f *testing.F) {
	const digest = 32

	older, newer := recordedHead(f, olderCheckpoint), recordedHead(f, newerCheckpoint)

	nodes, err := answering(f)(ok(string(testfile.Read(f, recordedProof)))).
		Consistency(f.Context(), older.TreeSize, newer.TreeSize)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(older.TreeSize, older.RootHash, newer.TreeSize, newer.RootHash, slices.Concat(nodes...))

	f.Fuzz(func(t *testing.T, olderSize uint64, olderRoot []byte, newerSize uint64, newerRoot, proof []byte) {
		prev := &ctlog.TreeHead{TreeSize: olderSize, RootHash: olderRoot}
		next := &ctlog.TreeHead{TreeSize: newerSize, RootHash: newerRoot}
		served := proofNodes(slices.Collect(slices.Chunk(proof, digest)))

		if err := ctlog.VerifyConsistency(t.Context(), prev, next, served); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
