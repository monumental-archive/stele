// The schema document's examples, executed. docs/policy-schema.md
// taught the pre-#125 branch shape — `requiredProperties` on the
// branch instead of under `levels[]` — for two releases, and the
// canon's own migration was written against the loader's error
// message rather than against the doc (stele#150). Prose nothing
// executes drifts; this file makes the doc a test input.

package policyfile_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// TestSchemaDocExamplesLoad splices every `json policy-fragment` fence
// in docs/policy-schema.md into the `json policy` document at the
// object it names, and runs the composition through policyfile.Load.
//
// Composition rather than fence-by-fence loading, for two reasons: a
// fragment is a member list, not a document, so it has no meaning
// apart from the document it belongs to; and the composed document is
// what an adopter actually writes by following this file, so the
// load-time cross-check — every required property declared in the
// claims table — is exercised across the two examples that state
// those two halves. Examples that agree separately and contradict
// together were the drift this closes.
func TestSchemaDocExamplesLoad(t *testing.T) {
	t.Parallel()

	const schema = "../../docs/policy-schema.md"

	fragments := clitest.Tagged(t, schema, "json policy-fragment")
	if len(fragments) < 2 {
		t.Fatalf("found %d `json policy-fragment` example(s), want at least the roots-of-trust and claims sections",
			len(fragments))
	}

	composed := clitest.Fence(t, schema, "json policy")

	for _, f := range fragments {
		composed = splice(t, composed, f)
	}

	p, err := policyfile.Load([]byte(composed))
	if err != nil {
		t.Fatalf("the document's own examples do not compose into a policy Load accepts: %v\n%s", err, composed)
	}

	// The composition must be the whole teaching, not the host alone:
	// each fragment's section has to have landed where it was said to.
	switch {
	case len(p.SLSARootsOfTrust) == 0:
		t.Error("the slsaRootsOfTrust example did not reach the loaded policy")
	case p.Source == nil || p.Source.Claims == nil:
		t.Error("the claims example did not reach the loaded policy's source section")
	}
}

// splice merges one fragment's members into the document at the object
// its fence names after the tag, no name being the document root. A
// fragment naming an object the document does not carry is a fence
// pointing at nothing: a doc defect, not a silent no-op.
func splice(t *testing.T, document string, f clitest.Block) string {
	t.Helper()

	host := decodeObject(t, document, "the document example")
	members := decodeObject(t, "{"+f.Body+"}", "the "+f.Rest+" fragment")

	target := host
	if f.Rest != "" {
		nested, ok := host[f.Rest].(map[string]any)
		if !ok {
			t.Fatalf("the fragment names %q, which the document example does not carry as an object", f.Rest)
		}

		target = nested
	}

	for k, v := range members {
		if _, taken := target[k]; taken {
			t.Fatalf("the fragment restates %q, which the document example already carries — one shape, two places", k)
		}

		target[k] = v
	}

	merged, err := jsonx.Marshal(host)
	if err != nil {
		t.Fatalf("re-rendering the composed policy: %v", err)
	}

	return string(merged)
}

// decodeObject reads one JSON object, naming the example in the
// failure so a broken fence points at itself.
func decodeObject(t *testing.T, body, what string) map[string]any {
	t.Helper()

	v, err := jsonx.Value([]byte(body))
	if err != nil {
		t.Fatalf("%s is not JSON: %v", what, err)
	}

	obj, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not a JSON object", what)
	}

	return obj
}
