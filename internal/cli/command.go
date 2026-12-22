// The command surface, declared once. The dispatch, both refusals a
// wrong name meets, and the synopsis are all read from this tree, so
// none of them can name a command the others do not.

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// nounMode is what most verbs call the names under them.
const nounMode = "mode"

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

// command is one node of the surface: a leaf that runs, or a parent
// whose subs are named by what the verb calls them.
type command struct {
	name string
	// about is the synopsis text, one line of it per line.
	about string

	// run is a leaf's code: the run's context, its environment and the
	// arguments after its name in, its failure out. nil on a parent.
	run func(ctx context.Context, e *env, args []string) error
	// oldRun is the form run replaces, on a leaf not moved to it yet
	// (stele#592): it writes its own failure and returns the exit code.
	oldRun func(args []string, stdout, stderr io.Writer) int
	// oldNamed is oldRun for the code several leaves share, which is told
	// the name of the one invoked.
	oldNamed func(name string, args []string, stdout, stderr io.Writer) int

	// noun is what a parent calls its subs: a mode, a target, a track.
	noun string
	subs []*command

	// flags runs a parent invoked with a flag where a sub would be.
	flags func(ctx context.Context, e *env, args []string) error
	// oldFlags is to flags what oldRun is to run.
	oldFlags func(args []string, stdout, stderr io.Writer) int
	// also is a second line of the missing-sub refusal.
	also string
	// hint replaces the list of names in the unknown-sub refusal.
	hint string
}

// tree declares the whole surface, in the order the synopsis prints it.
func tree() *command {
	return &command{
		name: "stele", noun: "command", hint: "run `stele help`",
		subs: []*command{
			{name: cmdHelp, run: runHelp, about: "show this synopsis"},
			{name: cmdVersion, run: runVersion, about: "report the build's module version"},
			verifyCommand(),
			deriveCommand(),
			assertCommand(),
			levelCommand(),
			emitCommand(),
		},
	}
}

// sub is the child of that name, nil when no child carries it.
func (c *command) sub(name string) *command {
	for _, sub := range c.subs {
		if sub.name == name {
			return sub
		}
	}

	return nil
}

// names lists the subs in their declared order.
func (c *command) names() []string {
	names := make([]string, 0, len(c.subs))
	for _, sub := range c.subs {
		names = append(names, sub.name)
	}

	return names
}

// required says that a sub must be named, and lists the ones there are.
func (c *command) required() string {
	names := c.names()
	last := len(names) - 1

	return fmt.Sprintf("a %s is required: %s or %s", c.noun, strings.Join(names[:last], ", "), names[last])
}

// missing is the refusal for a parent invoked with nothing under it.
func (c *command) missing(path string) string {
	text := path + ": " + c.required()
	if c.also != "" {
		text += "\n" + path + ": " + c.also
	}

	return text
}

// unknown is the refusal for a name no sub carries.
func (c *command) unknown(path, name string) string {
	accepted := c.hint
	if accepted == "" {
		accepted = strings.Join(c.names(), ", ")
	}

	return fmt.Sprintf("%s: unknown %s %q (%s)", path, c.noun, name, accepted)
}

// synopsis renders a verb's block: its own line, then its subs in one
// column, closed by a blank line.
func (c *command) synopsis() string {
	if len(c.subs) == 0 {
		return entry(verbIndent, verbWidth, "stele "+c.name, c.about)
	}

	longest := 0
	for _, name := range c.names() {
		longest = max(longest, len(name))
	}

	var block strings.Builder

	block.WriteString(entry(verbIndent, verbWidth, "stele "+c.name+" <"+c.noun+">", c.about))

	for _, sub := range c.subs {
		block.WriteString(entry(subIndent, longest+subGap, sub.name, sub.about))
	}

	block.WriteString("\n")

	return block.String()
}

// entry renders one name and its text, every line of the text at the
// column after the name.
func entry(indent, width int, name, about string) string {
	margin := strings.Repeat(" ", indent+width)

	return fmt.Sprintf("%*s%-*s%s\n", indent, "", width, name, strings.ReplaceAll(about, "\n", "\n"+margin))
}
