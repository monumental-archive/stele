// What a command is handed: its output streams, and a constructor for
// each thing it depends on (stele#592). Run builds the real one; a test
// builds its own and calls run.

package cli

import (
	"context"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cargo"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/npm"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/pkgtime"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// env is one run's environment.
type env struct {
	stdout, stderr io.Writer

	// resolveTrustedRoot obtains the planned root's bytes; one of its
	// two origins reaches the network.
	resolveTrustedRoot func(context.Context, trust.RootPlan) ([]byte, error)
	// newBundleVerifier builds the cryptographic verifier from a
	// trusted root.
	newBundleVerifier func(rootJSON []byte) (verify.BundleVerifier, error)
	// newStore builds the attestation store; noRetry fails fast.
	newStore func(noRetry bool) verify.Store
	// openHistory reads a protected branch's chain history from a local
	// clone.
	openHistory func(ctx context.Context, dir string, b *policy.ProtectedBranch) (*chain.History, error)
	// openSourceGit opens the clone a source verdict is held against.
	openSourceGit func(ctx context.Context, dir string) (sourceGit, error)
	// newForge builds the forge client.
	newForge func() gh.Forge
	// newAttestor builds the store attestor a first-party base is
	// proved through.
	newAttestor func(forge gh.Forge, bv verify.BundleVerifier, issuer string) assert.Attestor
	// newOCIReader builds the registry read of a published image.
	newOCIReader func() oci.Reader
	// clock is the instant a measurement, or a statement that is signed,
	// is stamped with.
	clock func() time.Time
	// newPkgTime builds the resolver of a dependency's publication time.
	newPkgTime func() pkgtime.Resolver
	// newPinTags builds the tag resolver the signing pins resolve
	// through; the func it returns removes what the resolver fetched.
	newPinTags func(log func(string, ...any)) (assert.TagResolver, func() error)
	// newStatementReader builds the registry read of an index's
	// per-platform provenance.
	newStatementReader func() oci.StatementReader
	// newTagVerifier builds the verifier of release-tag signatures.
	newTagVerifier func(rootJSON []byte, sanPattern, issuer string) (assert.TagVerifier, error)
	// newDeepVerifier builds the evidence walk's full-depth options.
	newDeepVerifier func(
		vp *policy.Policy, tags assert.TagResolver, bv verify.BundleVerifier, history sourceHistories,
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
	// newScanner builds the advisory scanner.
	newScanner func() osv.Scanner
	// newGitSession builds the session a walk reads git objects through.
	newGitSession func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session

	// openDeriveGit opens the clone a release is derived from.
	openDeriveGit func(ctx context.Context, dir string) (deriveHistory, error)
	// openFactsGit opens the released checkout.
	openFactsGit func(ctx context.Context, dir string) (factsHistory, error)
	// newClient builds the forge client for the reads gh.Forge does not
	// carry: a release by its tag, and the rules in force. Concrete,
	// because the live client is both a gh.Forge and a gh.RulesReader
	// and a capture wraps the one to record the other.
	newClient func() *gh.Client
	// newMetaClient is newClient for the forge at serverURL, the one the
	// caller's facts name: a client pinned to github.com would fold a
	// stranger's licence and description into a release's signed
	// annotations.
	newMetaClient func(serverURL string) *gh.Client
	// newDependencyGraph builds the read of the forge's dependency-graph
	// export.
	newDependencyGraph func() dependencyGraph
	// trackedManifests answers which dependency manifests the tree's
	// index tracks.
	trackedManifests func(ctx context.Context, tree string) ([]string, error)
	// readBinary reads a shipped binary's embedded build info.
	readBinary func(path string) (*buildinfo.BuildInfo, error)
	// newCargoResolver and newNpmResolver build the toolchains a
	// package's closure is resolved through.
	newCargoResolver func() cargo.Resolver
	newNpmResolver   func() npm.Resolver

	// newSigner builds the signer of what emit renders; it stages the
	// bytes in workDir.
	newSigner func(workDir string) emit.Signer
	// openEmitGit opens the clone a chain is emitted from; its ledger is
	// fetched from and pushed to remote, and its notes written by author.
	openEmitGit func(
		ctx context.Context, dir, notesRef, remote, token string, author gitrepo.Author,
	) (emit.Git, error)
	// cloneEmitGit prepares that clone in dir. Apart from openEmitGit
	// because it is the one that networks, and a run that does not ask
	// for it does not.
	cloneEmitGit func(
		ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (emit.Git, error)
	// resolveCommit is the forge's answer to which commit a ref names.
	resolveCommit func(ctx context.Context, owner, repo, ref string) (string, bool, error)
	// verifyTagSignature proves one release tag's signature.
	verifyTagSignature func(
		ctx context.Context, rootJSON, payload, sig []byte, id trust.TagIdentity, floor trust.TagFloor,
	) (*trust.TagVerdict, error)
}

// newEnv is the environment the binary runs in.
func newEnv(stdout, stderr io.Writer) *env {
	return &env{
		stdout: stdout,
		stderr: stderr,

		resolveTrustedRoot: trust.ResolveRoot,
		newBundleVerifier:  func(rootJSON []byte) (verify.BundleVerifier, error) { return loadTrustAdapter(rootJSON) },
		newStore:           func(noRetry bool) verify.Store { return newStoreClient(noRetry) },
		openHistory:        openCloneHistory,
		openSourceGit: func(ctx context.Context, dir string) (sourceGit, error) {
			return openWalkRepo(ctx, dir)
		},
		newForge: func() gh.Forge { return gh.New(forgeToken()) },
		newAttestor: func(forge gh.Forge, bv verify.BundleVerifier, issuer string) assert.Attestor {
			return storeAttestor{forge: forge, bv: bv, issuer: issuer}
		},
		newOCIReader: func() oci.Reader { return oci.Client{} },
		clock:        time.Now,
		newPkgTime:   func() pkgtime.Resolver { return pkgtime.New() },
		newPinTags: func(log func(string, ...any)) (assert.TagResolver, func() error) {
			s := openGitSession(gitfetch.Want{Tags: true, Shallow: true}, log)

			return &checkedTags{s: s}, s.Close
		},
		newStatementReader: func() oci.StatementReader { return oci.Client{} },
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
		newScanner:    func() osv.Scanner { return osv.Runner{} },
		newGitSession: openGitSession,

		openDeriveGit: func(ctx context.Context, dir string) (deriveHistory, error) {
			return gitrepo.Open(ctx, dir)
		},
		openFactsGit: func(ctx context.Context, dir string) (factsHistory, error) {
			return gitrepo.Open(ctx, dir)
		},
		newClient:          func() *gh.Client { return gh.New(forgeToken()) },
		newMetaClient:      func(serverURL string) *gh.Client { return gh.NewForServer(serverURL, forgeToken()) },
		newDependencyGraph: func() dependencyGraph { return gh.New(forgeToken()) },
		trackedManifests:   readTrackedManifests,
		readBinary:         buildinfo.ReadFile,
		newCargoResolver:   func() cargo.Resolver { return cargo.Runner{} },
		newNpmResolver:     func() npm.Resolver { return npm.Runner{} },

		newSigner: func(workDir string) emit.Signer { return cosignSigner{dir: workDir} },
		openEmitGit: func(
			ctx context.Context, dir, notesRef, remote, token string, author gitrepo.Author,
		) (emit.Git, error) {
			return openEmitGit(ctx, dir, notesRef, remote, token, author)
		},
		cloneEmitGit: func(
			ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
		) (emit.Git, error) {
			return cloneEmitGit(ctx, dir, notesRef, remote, token, branch, author)
		},
		resolveCommit: func(ctx context.Context, owner, repo, ref string) (string, bool, error) {
			return gh.New(forgeToken()).CommitSHA(ctx, owner, repo, ref)
		},
		verifyTagSignature: verifyTagSignature,
	}
}

// parse parses one command's flags. A refusal is a usage error, so it is
// written once, where every failure is. Asked for the flags (-h), it
// prints them to stdout and returns flag.ErrHelp, which ends the
// command as answered.
func (e *env) parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)

	err := fs.Parse(args)
	if err == nil {
		return nil
	}

	if !errors.Is(err, flag.ErrHelp) {
		return usageOf(fs.Name(), err)
	}

	var text strings.Builder

	fs.SetOutput(&text)
	fs.Usage()

	if _, werr := io.WriteString(e.stdout, text.String()); werr != nil {
		return asOutput(fmt.Errorf("write the flags: %w", werr))
	}

	return flag.ErrHelp
}

// progress is where a run says what it is doing. With --json, stdout
// carries exactly one report document, so progress moves to stderr — a
// consumer parses the stream whole.
func (e *env) progress(jsonOut bool) *latch {
	if jsonOut {
		return &latch{w: e.stderr}
	}

	return &latch{w: e.stdout}
}

// emitReport writes the sealed report (JSON or the human lines) and
// returns its verdict: nil for a PASS, else the failure of its class.
// An interrupted run has no verdict, so it writes none.
func (e *env) emitReport(ctx context.Context, rep *report.Report, jsonOut bool) error {
	if err := interrupted(ctx); err != nil {
		return err
	}

	// The report names the verb that sealed it, so a line in a log
	// says which run it came from. Taking it from the document
	// rather than from a literal is what keeps a second caller from
	// printing another verb's name over its own output.
	verb, _, _ := strings.Cut(rep.Target(), " ")

	if jsonOut {
		if err := rep.Encode(e.stdout); err != nil {
			return asOutput(err)
		}
	} else {
		out := &latch{w: e.stdout}
		findings := rep.Findings()
		for i := range findings {
			out.logf("%s: %s: %s: %s", verb, findings[i].Subject, findings[i].Assertion, findingLine(&findings[i]))
		}

		out.logf("%s: %s", verb, rep.Verdict())

		if out.err != nil {
			return asOutput(out.err)
		}
	}

	if rep.Passed() {
		return nil
	}

	if rep.Verdict() == report.VerdictFail {
		return asRefused(errReported)
	}

	// CANNOT_JUDGE — Seal admits no fourth verdict.
	return asBlind(fmt.Errorf("stele %s: the run could not see enough to judge", verb))
}
