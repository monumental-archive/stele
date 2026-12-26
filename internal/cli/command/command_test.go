package command_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// none is the process's variables where it has none.
func none(string) string { return "" }

// surface is a small tree with each kind of node, whose commands say on
// said which of them ran and with what.
func surface(said *strings.Builder) *command.Node {
	says := func(name string) command.RunFunc {
		return command.Bind(name, func(_ context.Context, name string, args []string) error {
			said.WriteString(name + "(" + strings.Join(args, " ") + ")")

			return nil
		})
	}

	return &command.Node{
		Name: "tool", Noun: "command", Hint: "ask for help",
		Bare: func() string { return "the synopsis" },
		Subs: []*command.Node{
			{Name: "help", Run: says("help")},
			{Name: "weigh", Noun: command.NounMode, Subs: []*command.Node{
				{Name: "ox", Run: says("weigh ox")},
				{Name: "feather", Run: says("weigh feather")},
				{Name: "stone", Run: says("weigh stone")},
			}},
			{
				Name: "count", Noun: "thing", Also: "or --all", Flags: says("count"),
				Subs: []*command.Node{{Name: "one", Run: says("count one")}, {Name: "two", Run: says("count two")}},
			},
		},
	}
}

// TestRunWalksToTheCommand holds every branch of the walk to what it
// runs, or to its exit code and its exact words.
func TestRunWalksToTheCommand(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, args  string
		ran, stderr string
	}{
		{name: "nothing, where the root answers for itself", stderr: "the synopsis\n"},
		{name: "a leaf under the root", args: "help me", ran: "help(me)"},
		{name: "a leaf under a parent", args: "weigh ox --twice now", ran: "weigh ox(--twice now)"},
		{name: "a name the root hints about", args: "nope", stderr: "tool: unknown command \"nope\" (ask for help)\n"},
		{name: "a parent alone", args: "weigh", stderr: "tool weigh: a mode is required: ox, feather or stone\n"},
		{
			name: "a name no sub carries", args: "weigh nope",
			stderr: "tool weigh: unknown mode \"nope\" (ox, feather, stone)\n",
		},
		{
			name: "a flag, on a parent that takes none", args: "weigh --all",
			stderr: "tool weigh: unknown mode \"--all\" (ox, feather, stone)\n",
		},
		{
			name: "a parent alone that has another form", args: "count",
			stderr: "tool count: a thing is required: one or two\ntool count: or --all\n",
		},
		{name: "a flag, on a parent that takes them", args: "count --all now", ran: "count(--all now)"},
		{name: "a sub, on a parent that takes flags", args: "count two --all", ran: "count two(--all)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var (
				ran            strings.Builder
				stdout, stderr bytes.Buffer
			)

			want := command.ExitOK
			if tt.stderr != "" {
				want = command.ExitUsage
			}

			e := command.NewEnv(&stdout, &stderr, none)

			code := command.Run(t.Context(), e, surface(&ran), strings.Fields(tt.args))
			if code != want || ran.String() != tt.ran || stderr.String() != tt.stderr || stdout.Len() != 0 {
				t.Errorf("Run = %d, ran %q, stdout %q, stderr %q; want %d, %q, nothing and %q",
					code, ran.String(), stdout.String(), stderr.String(), want, tt.ran, tt.stderr)
			}
		})
	}
}

// TestSynopsisBlock pins the layout: a verb's text at column 25, its
// subs' at one column two past the longest name, every further line
// under the text it continues, and a blank line only after a block.
func TestSynopsisBlock(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		node *command.Node
		want string
	}{
		{
			name: "a bare command",
			node: &command.Node{Name: "help", About: "show this\nand that"},
			want: "" +
				"  stele help             show this\n" +
				"                         and that\n",
		},
		{
			name: "a verb",
			node: &command.Node{Name: "weigh", Noun: "thing", About: "weigh one\nthing:", Subs: []*command.Node{
				{Name: "ox", About: "the heavy\none"},
				{Name: "feather", About: "the light one"},
			}},
			want: "" +
				"  stele weigh <thing>    weigh one\n" +
				"                         thing:\n" +
				"    ox       the heavy\n" +
				"             one\n" +
				"    feather  the light one\n" +
				"\n",
		},
	} {
		if got := tt.node.Synopsis(); got != tt.want {
			t.Errorf("%s:\n%s\nwant:\n%s", tt.name, got, tt.want)
		}
	}
}
