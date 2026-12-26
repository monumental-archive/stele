// The signer-certificate target's inputs (stele#387): a policy naming
// the log and its signers, a checkpoint file the caller keeps, and the
// one decision a person makes — where a new checkpoint starts.
//
// Where the checkpoint is kept between runs and who is told about a
// finding are the caller's; this verb reads the file it is named and
// writes it back, and nothing else.

package assertcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
)

// defaultSignerBudget bounds a run that names no budget (stele#387).
const defaultSignerBudget = 20 * time.Minute

// startAtFlag is --start-at: a tree size, and whether one was given —
// zero is a real place to start, so "unset" cannot be spelled as zero.
type startAtFlag struct {
	size uint64
	set  bool
}

func (s *startAtFlag) String() string {
	if !s.set {
		return ""
	}

	return strconv.FormatUint(s.size, 10)
}

func (s *startAtFlag) Set(v string) error {
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return fmt.Errorf("--start-at takes a tree size: %w", err)
	}

	s.size, s.set = n, true

	return nil
}

// signerArgs is everything the target reads, parsed in one place.
type signerArgs struct {
	jsonOut  bool
	policy   command.PolicyFlag
	cpPath   string
	scope    population.Scope
	debtPath string
	budget   time.Duration
	startAt  startAtFlag
	root     command.RootFlags
}

// parseSignerArgs parses the target's flags.
func parseSignerArgs(e *assertEnv, args []string) (*signerArgs, error) {
	a := &signerArgs{}

	flags := flag.NewFlagSet(assertName(targetSignerCertificates), flag.ContinueOnError)
	a.policy.Register(flags, " (required)")
	flags.StringVar(&a.cpPath, "checkpoint", "",
		"the checkpoint file this run resumes from and rewrites after every done chunk (required)")
	flags.Var(&a.startAt, "start-at",
		"found a new checkpoint at this tree size — refused when the checkpoint file exists")
	flags.DurationVar(&a.budget, "budget", defaultSignerBudget,
		"how long the run may read; it stops at its last done chunk when this ends")
	flags.StringVar(&a.scope.Org, "org", "", "organisation whose population ran the signings (this or --repo)")
	flags.StringVar(&a.scope.Repo, "repo", "",
		"owner/name — the single-repository population (this or --org)")
	debtFlag(flags, &a.debtPath)
	a.root.Register(flags)
	flags.BoolVar(&a.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := a.check(flags.NArg()); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return a, nil
}

// assertSignerCertificates runs the signer-certificate watch.
func assertSignerCertificates(ctx context.Context, e *assertEnv, args []string) error {
	a, err := parseSignerArgs(e, args)
	if err != nil {
		return err
	}

	pol, cp, err := a.load()
	if err != nil {
		return command.UsageOf(assertName(targetSignerCertificates), err)
	}

	verifier, err := a.verifier(ctx, e, pol)
	if err != nil {
		return command.UsageOf(assertName(targetSignerCertificates), err)
	}

	return a.run(ctx, e, pol, cp, verifier)
}

// check names the first thing wrong with the invocation itself.
func (a *signerArgs) check(extra int) error {
	switch {
	case a.policy.Path == "":
		return errors.New("--policy is required")
	case a.cpPath == "":
		return errors.New("--checkpoint is required: where the judged prefix is kept is the caller's to say")
	case a.scope.Org == "" && a.scope.Repo == "":
		return errors.New("--org or --repo is required: a certificate's run must be in the population," +
			" and the population has an owner")
	case a.scope.Org != "" && a.scope.Repo != "":
		return errors.New("--org and --repo are exclusive: one population, named once")
	case a.scope.Repo != "" && !strings.Contains(a.scope.Repo, "/"):
		return errors.New("--repo must be owner/name")
	case a.budget <= 0:
		return errors.New("--budget must be a positive duration")
	case extra > 0:
		return errors.New("the log and its signers come from --policy; extra arguments name nothing")
	}

	return nil
}

// load reads the policy and the checkpoint, and refuses every way the
// two disagree with what this run was asked to do.
func (a *signerArgs) load() (*assert.Policy, *ctlog.Checkpoint, error) {
	doc, err := a.policy.Load()
	if err != nil {
		return nil, nil, err
	}

	pol := doc.Assert()

	if pol.SignerCertificates == nil {
		return nil, nil, errors.New("the policy declares no signerCertificates section")
	}

	cp, err := ctlog.ReadCheckpoint(a.cpPath)

	switch {
	case errors.Is(err, ctlog.ErrNoCheckpoint) && !a.startAt.set:
		return nil, nil, fmt.Errorf("no checkpoint at %s and no --start-at: starting is a decision a person makes, "+
			"never one a missing file makes — pass --start-at <tree size> to found one", a.cpPath)
	case errors.Is(err, ctlog.ErrNoCheckpoint):
		return pol, nil, nil
	case err != nil:
		return nil, nil, fmt.Errorf("--checkpoint: %w", err)
	case a.startAt.set:
		return nil, nil, fmt.Errorf("--start-at founds a new checkpoint and %s already holds one "+
			"(next %d): resume without --start-at, or remove the file knowingly", a.cpPath, cp.Next)
	case cp.Log != *pol.SignerCertificates.Log:
		return nil, nil, fmt.Errorf("the checkpoint at %s is %s's and the policy reads %s",
			a.cpPath, cp.Log, *pol.SignerCertificates.Log)
	}

	return pol, cp, nil
}

// verifier resolves the trusted root and takes its keys for the
// policy's log.
func (a *signerArgs) verifier(ctx context.Context, e *assertEnv, pol *assert.Policy) (*ctlog.Verifier, error) {
	rootJSON, err := a.root.Resolve(ctx, e.ResolveTrustedRoot)
	if err != nil {
		return nil, err
	}

	trusted, err := trust.LoadRoot(rootJSON)
	if err != nil {
		return nil, err
	}

	return ctlog.NewVerifier(trusted, *pol.SignerCertificates.Log)
}

// run resolves the population and the forge, and runs the watch.
func (a *signerArgs) run(
	ctx context.Context, e *assertEnv, pol *assert.Policy, cp *ctlog.Checkpoint, verifier *ctlog.Verifier,
) error {
	run := newAssertRun(e, targetSignerCertificates, a.scope.Subject(), a.jsonOut)

	// Whether a commit is on its repository's default branch is read
	// from the fetched history (stele#384): every branch, commits-only,
	// one fetch per repository a match names — none for a range that
	// holds no match.
	git := e.NewGitSession(gitfetch.Want{Heads: true}, run.out.Logf)
	if err := git.Check(ctx); err != nil {
		return command.UsageOf(assertName(targetSignerCertificates), err)
	}
	defer command.CloseSession(git, e.Stderr)

	forge := e.NewForge()

	pop, err := population.Resolve(ctx, a.scope, forge, pol.Population)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	sforge, server, err := e.newSignerForge(forge, git)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	j, err := openJournal(debtPathFor(pol, a.debtPath), targetSignerCertificates)
	if err != nil {
		return err
	}

	clock := e.newLogClock()
	path := a.cpPath

	w := &assert.SignerWatch{
		Policy:     pol,
		Population: pop,
		Server:     server,
		Log: &ctlog.Client{
			URL:       *pol.SignerCertificates.Log,
			HTTP:      e.newLogHTTP(),
			Clock:     clock,
			Deadline:  clock.Now().Add(a.budget),
			UserAgent: assertName(targetSignerCertificates),
		},
		Verifier:   verifier,
		Forge:      sforge,
		Checkpoint: cp,
		StartAt:    a.startAt.size,
		Save:       func(next *ctlog.Checkpoint) error { return ctlog.WriteCheckpoint(path, next) },
		Progress:   run.out.Logf,
	}

	rep, err := assert.SignerCertificates(ctx, w, j)

	// A log whose head did not verify is what could not be judged, not
	// the population.
	run.subject = *pol.SignerCertificates.Log

	return run.finish(ctx, rep, err, report.PopulationFromEvidence(0, "the log's tree head was not verified"))
}

// liveSignerForge is the reconciliation's forge: the run and the file
// are the forge client's own REST reads, and whether a commit is on its
// repository's default branch is the default branch, read from the
// forge, asked of the fetched history (stele#384) — every branch,
// commits-only, at full depth — never a second ancestry reader beside
// it. A commit that history does not hold is on no branch, and so not
// on the default one: the deleted-branch forgery is a finding.
type liveSignerForge struct {
	*gh.Client

	git *gitfetch.Session
}

// OnDefaultBranch implements assert.SignerForge. A repository the
// forge answers 404 for is a read that could not complete — absent and
// invisible to this credential are one answer — never a commit judged
// off its branch. So is a fetch or a git read that fails.
func (f liveSignerForge) OnDefaultBranch(ctx context.Context, owner, repo, sha string) (bool, error) {
	branch, found, err := f.DefaultBranch(ctx, owner, repo)
	if err != nil {
		return false, err
	}

	if !found {
		return false, fmt.Errorf("the forge answers 404 for %s/%s: absent, or not visible to this credential", owner, repo)
	}

	return f.git.OnBranch(ctx, owner, repo, sha, "refs/heads/"+branch)
}

// signerForgeOf is the live reconciliation forge over the run's forge
// client and git session, and the web origin certificates name that
// forge by: the server the client was built for (Client.Download is
// that origin, by NewForServer's construction).
func signerForgeOf(forge gh.Forge, git *gitfetch.Session) (liveSignerForge, string, error) {
	c, ok := forge.(*gh.Client)
	if !ok {
		return liveSignerForge{}, "", errors.New("this forge cannot read workflow runs")
	}

	return liveSignerForge{Client: c, git: git}, strings.TrimSuffix(c.Download, "/"), nil
}
