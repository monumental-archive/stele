// Package command is what a command line is made of: a node of the
// command tree and the walk that runs one, the environment a run is
// handed, how a run fails, the flags two commands read one way, and
// the documents they write. It reads and judges no evidence: that is
// an engine package's.
//
// A command's own package builds its node over its own environment,
// which embeds Env, and internal/cli hangs the nodes on the root.
package command

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// NounMode is what most verbs call the names under them.
const NounMode = "mode"

// The synopsis's two columns, as indents: a verb's line and the lines
// under it.
const (
	verbIndent = 2
	subIndent  = 4
	// verbWidth holds "stele <verb> <noun>" and the gap after it.
	verbWidth = 23
	// subGap separates a verb's longest sub name from the text.
	subGap = 2
)

// RunFunc is a command's code: the run's context and the arguments
// after its name in, its failure out.
type RunFunc func(ctx context.Context, args []string) error

// Bind is the RunFunc of a command that takes its environment too.
func Bind[E any](e E, run func(ctx context.Context, e E, args []string) error) RunFunc {
	return func(ctx context.Context, args []string) error { return run(ctx, e, args) }
}

// Leaf is the node of a command that takes its environment too.
func Leaf[E any](
	e E, name string, run func(ctx context.Context, e E, args []string) error, about string,
) *Node {
	return &Node{Name: name, About: about, Run: Bind(e, run)}
}

// Node is one node of the surface: a leaf that runs, or a parent whose
// subs are named by what the verb calls them. The dispatch, both
// refusals a wrong name meets, and the synopsis are all read from the
// tree of them, so none can name a command the others do not.
type Node struct {
	Name string
	// About is the synopsis text, one line of it per line.
	About string

	// Run is a leaf's code, nil on a parent.
	Run RunFunc

	// Noun is what a parent calls its subs: a mode, a target, a track.
	Noun string
	Subs []*Node

	// Flags runs a parent invoked with a flag where a sub would be.
	Flags RunFunc
	// Bare is what a parent invoked with nothing under it refuses with,
	// in place of the list of its subs.
	Bare func() string
	// Also is a second line of the missing-sub refusal.
	Also string
	// Hint replaces the list of names in the unknown-sub refusal.
	Hint string
}

// Run walks from root to the command args name, runs it, and returns the
// exit code of how it ended.
func Run(ctx context.Context, e *Env, root *Node, args []string) int {
	return conclude(ctx, e.Stderr, root.walk(ctx, args))
}

// Required says that a sub must be named, and lists the ones there are.
func (n *Node) Required() string {
	names := n.names()
	last := len(names) - 1

	return fmt.Sprintf("a %s is required: %s or %s", n.Noun, strings.Join(names[:last], ", "), names[last])
}

// Synopsis renders a verb's block: its own line, then its subs in one
// column, closed by a blank line.
func (n *Node) Synopsis() string {
	if len(n.Subs) == 0 {
		return entry(verbIndent, verbWidth, "stele "+n.Name, n.About)
	}

	longest := slices.MaxFunc(n.names(), func(a, b string) int { return cmp.Compare(len(a), len(b)) })

	var block strings.Builder

	block.WriteString(entry(verbIndent, verbWidth, "stele "+n.Name+" <"+n.Noun+">", n.About))

	for _, sub := range n.Subs {
		block.WriteString(entry(subIndent, len(longest)+subGap, sub.Name, sub.About))
	}

	block.WriteString("\n")

	return block.String()
}

// walk runs the command under n that args name.
func (n *Node) walk(ctx context.Context, args []string) error {
	path := n.Name

	for n.Run == nil {
		if len(args) == 0 {
			return AsUsage(errors.New(n.missing(path)))
		}

		if n.Flags != nil && strings.HasPrefix(args[0], "-") {
			return n.Flags(ctx, args)
		}

		sub := n.sub(args[0])
		if sub == nil {
			return AsUsage(errors.New(n.unknown(path, args[0])))
		}

		n, args = sub, args[1:]
		path += " " + n.Name
	}

	return n.Run(ctx, args)
}

// missing is the refusal for a parent invoked with nothing under it.
func (n *Node) missing(path string) string {
	if n.Bare != nil {
		return n.Bare()
	}

	text := path + ": " + n.Required()
	if n.Also != "" {
		text += "\n" + path + ": " + n.Also
	}

	return text
}

// unknown is the refusal for a name no sub carries.
func (n *Node) unknown(path, name string) string {
	accepted := n.Hint
	if accepted == "" {
		accepted = strings.Join(n.names(), ", ")
	}

	return fmt.Sprintf("%s: unknown %s %q (%s)", path, n.Noun, name, accepted)
}

// sub is the child of that name, nil when no child carries it.
func (n *Node) sub(name string) *Node {
	for _, sub := range n.Subs {
		if sub.Name == name {
			return sub
		}
	}

	return nil
}

// names lists the subs in their declared order.
func (n *Node) names() []string {
	names := make([]string, 0, len(n.Subs))
	for _, sub := range n.Subs {
		names = append(names, sub.Name)
	}

	return names
}

// entry renders one name and its text, every line of the text at the
// column after the name.
func entry(indent, width int, name, about string) string {
	margin := strings.Repeat(" ", indent+width)

	return fmt.Sprintf("%*s%-*s%s\n", indent, "", width, name, strings.ReplaceAll(about, "\n", "\n"+margin))
}
