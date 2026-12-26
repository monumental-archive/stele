package command

import (
	"fmt"
	"io"
)

// Latch adapts a writer into the engine's Logf, remembering the first
// write failure: a command must not report success after failing to say
// what it found.
type Latch struct {
	// Err is the first write that failed, nil while none has.
	Err error

	w io.Writer
}

// NewLatch latches w.
func NewLatch(w io.Writer) *Latch { return &Latch{w: w} }

// Logf writes one line.
func (l *Latch) Logf(format string, args ...any) { l.Print(fmt.Appendf(nil, format+"\n", args...)) }

// Print writes text as it is, unless a write has failed already.
func (l *Latch) Print(text []byte) {
	if l.Err == nil {
		_, l.Err = l.w.Write(text)
	}
}

// Outcome is how a command that wrote through l and returned err ended:
// a broken stream is an output failure whatever else happened, because
// what the command had to say was not all said.
func (l *Latch) Outcome(err error) error {
	if l.Err != nil {
		return AsOutput(l.Err)
	}

	return err
}
