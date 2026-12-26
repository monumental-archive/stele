// Package tbtest is test support for test support: it stands in for the
// testing.TB a helper is handed, so that the helper's own tests can see
// it refuse without failing themselves.
package tbtest

import (
	"fmt"
	"runtime"
	"slices"
	"testing"
)

// Refusal is how a helper failed the test that asked it.
type Refusal struct {
	// Said holds each failure's words, in order.
	Said []string
	// Blamed is the function the last of them is reported in: as testing
	// does, the first on the way to it that did not call itself a helper.
	// It is "" when each one did, which reports it in the test that
	// asked.
	Blamed string
}

// Refused runs ask over a stand-in for tb, whose temporary directory is
// dir, and returns how it refused: the zero Refusal when it did not.
func Refused(tb testing.TB, dir string, ask func(tb testing.TB)) Refusal {
	tb.Helper()

	r := &recorder{TB: tb, dir: dir, helpers: map[string]bool{}}
	done := make(chan struct{})

	// In a goroutine of its own, because Fatalf ends the one it is in.
	go func() {
		defer close(done)

		r.asks()
		ask(r)
	}()

	<-done

	return r.refusal
}

// recorder is a testing.TB that keeps what it is failed with.
type recorder struct {
	testing.TB

	dir     string
	helpers map[string]bool
	asker   string
	refusal Refusal
}

func (r *recorder) TempDir() string { return r.dir }

func (r *recorder) Helper() { r.helpers[callers()[0].Function] = true }

func (r *recorder) Errorf(format string, args ...any) { r.record(callers(), format, args) }

func (r *recorder) Fatalf(format string, args ...any) {
	r.record(callers(), format, args)
	runtime.Goexit()
}

// asks marks the function that calls it as the test's own.
func (r *recorder) asks() { r.asker = callers()[0].Function }

// record keeps one failure and the function it is reported in.
func (r *recorder) record(stack []runtime.Frame, format string, args []any) {
	blamed := slices.IndexFunc(stack, func(f runtime.Frame) bool { return !r.helpers[f.Function] })

	r.refusal.Said = append(r.refusal.Said, fmt.Sprintf(format, args...))
	r.refusal.Blamed = ""

	if name := stack[blamed].Function; name != r.asker {
		r.refusal.Blamed = name
	}
}

// callers is the stack above the method that calls it.
func callers() []runtime.Frame {
	const (
		// runtime.Callers, callers and the method itself.
		skip = 3
		// More than any helper's stack.
		depth = 32
	)

	pcs := make([]uintptr, depth)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(skip, pcs)])

	var stack []runtime.Frame

	for {
		frame, more := frames.Next()
		stack = append(stack, frame)

		if !more {
			return stack
		}
	}
}
