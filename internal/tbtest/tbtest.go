// Package tbtest is test support for test support: it stands in for the
// testing.TB a helper is handed, so that the helper's own tests can see
// it refuse without failing themselves.
package tbtest

import (
	"fmt"
	"runtime"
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
// dir, and returns how it refused: the zero Refusal when it did not. The
// stand-in with no dir refuses to give one, as testing does when it
// cannot make one.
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

func (r *recorder) TempDir() string {
	if r.dir == "" {
		r.record("no temporary directory", nil)
		runtime.Goexit()
	}

	return r.dir
}

func (r *recorder) Helper() { r.helpers[caller(fromMethod)] = true }

func (r *recorder) Errorf(format string, args ...any) { r.record(format, args) }

func (r *recorder) Fatalf(format string, args ...any) {
	r.record(format, args)
	runtime.Goexit()
}

// asks marks the function that calls it as the test's own.
func (r *recorder) asks() { r.asker = caller(fromMethod) }

// record keeps one failure and the function it is reported in: the first
// above the method that calls it that did not call itself a helper.
func (r *recorder) record(format string, args []any) {
	r.refusal.Said = append(r.refusal.Said, fmt.Sprintf(format, args...))

	skip := fromMethod + 1
	for r.helpers[caller(skip)] {
		skip++
	}

	r.refusal.Blamed = caller(skip)
	if r.refusal.Blamed == r.asker {
		r.refusal.Blamed = ""
	}
}

// fromMethod is caller's skip, in a method, for what calls the method:
// runtime.Callers, caller and the method itself.
const fromMethod = 3

// caller names the function skip frames above runtime.Callers.
func caller(skip int) string {
	//mutants:equivalent boundary_value 25 1 2 the first is the one read
	pcs := make([]uintptr, 1)
	runtime.Callers(skip, pcs)
	frame, _ := runtime.CallersFrames(pcs).Next()

	return frame.Function
}
