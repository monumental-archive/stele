package jsonx_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/jsonx"
)

// claim is the pointer-field shape the package contract mandates:
// absent and zero must be distinguishable.
type claim struct {
	Level *int `json:"level"`
}

func TestDecode(t *testing.T) {
	zero := 0
	three := 3

	tests := []struct {
		name      string
		input     string
		wantLevel *int
		wantErr   bool
	}{
		{name: "present non-zero", input: `{"level": 3}`, wantLevel: &three},
		{name: "present zero is not absent", input: `{"level": 0}`, wantLevel: &zero},
		{name: "absent is nil, never zero", input: `{}`, wantLevel: nil},
		{name: "unknown field is version skew, rejected", input: `{"level": 3, "extra": true}`, wantErr: true},
		{name: "malformed input rejected", input: `{"level":`, wantErr: true},
		{name: "trailing data rejected", input: `{"level": 3}{"level": 4}`, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := jsonx.DecodeBytes[claim]([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Decode(%q) succeeded, want error", tt.input)
				}

				return
			}

			if err != nil {
				t.Fatalf("Decode(%q) failed: %v", tt.input, err)
			}

			switch {
			case tt.wantLevel == nil:
				if got.Level != nil {
					t.Fatalf("Decode(%q).Level = %d, want nil (absent)", tt.input, *got.Level)
				}
			case got.Level == nil:
				t.Fatalf("Decode(%q).Level = nil, want %d", tt.input, *tt.wantLevel)
			case *got.Level != *tt.wantLevel:
				t.Fatalf("Decode(%q).Level = %d, want %d", tt.input, *got.Level, *tt.wantLevel)
			}
		})
	}
}

func TestDecodeTrailingDataError(t *testing.T) {
	_, err := jsonx.DecodeBytes[claim]([]byte(`{"level": 1} true`))
	if !errors.Is(err, jsonx.ErrTrailingData) {
		t.Fatalf("Decode with trailing data = %v, want ErrTrailingData", err)
	}
}

func TestEncode(t *testing.T) {
	var sb strings.Builder

	three := 3
	if err := jsonx.Encode(&sb, claim{Level: &three}); err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	if got, want := sb.String(), "{\"level\":3}\n"; got != want {
		t.Fatalf("Encode wrote %q, want %q", got, want)
	}
}

// TestEncodeIndent: jq's layout — two-space indent, a trailing
// newline, and no HTML escaping of a name that carries `&` or `<`.
func TestEncodeIndent(t *testing.T) {
	var sb strings.Builder

	v := map[string]any{"a": []string{"x&<y"}}
	if err := jsonx.EncodeIndent(&sb, v); err != nil {
		t.Fatalf("EncodeIndent failed: %v", err)
	}

	if got, want := sb.String(), "{\n  \"a\": [\n    \"x&<y\"\n  ]\n}\n"; got != want {
		t.Fatalf("EncodeIndent wrote %q, want %q", got, want)
	}

	err := jsonx.EncodeIndent(failWriter{}, v)
	if want := "jsonx: encode: " + errSink.Error(); err == nil || err.Error() != want {
		t.Fatalf("EncodeIndent to a failing writer = %v, want %s", err, want)
	}
}

// failWriter exercises the encode error guard — the guard-branch rule.
type failWriter struct{}

var errSink = errors.New("sink closed")

func (failWriter) Write([]byte) (int, error) { return 0, errSink }

func TestEncodeWriteFailure(t *testing.T) {
	err := jsonx.Encode(failWriter{}, claim{})
	if want := "jsonx: encode: " + errSink.Error(); err == nil || err.Error() != want {
		t.Fatalf("Encode to a failing writer = %v, want %s", err, want)
	}
}

// TestValueKeepsNumbersInTheirSourceSpelling is the reason Value
// exists rather than a bare json.Unmarshal into any. A matcher tree
// read from policy is compared against a forge response read the same
// way, and float64 is the wrong carrier for both sides: a GitHub node
// or ruleset id past 2^53 does not survive the round trip, so two
// equal ids would compare unequal — or, worse, two different ids would
// compare equal after both rounded to the same float.
func TestValueKeepsNumbersInTheirSourceSpelling(t *testing.T) {
	t.Parallel()

	// Past 2^53: the smallest integer float64 cannot represent exactly
	// is 9007199254740993, and it rounds to its even neighbour.
	const beyondFloat = "9007199254740993"

	got, err := jsonx.Value([]byte(`{"id": ` + beyondFloat + `}`))
	if err != nil {
		t.Fatalf("Value = %v", err)
	}

	obj, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("Value returned %T, want an object as map[string]any", got)
	}

	num, ok := obj["id"].(jsonx.Number)
	if !ok {
		t.Fatalf("id landed as %T, want jsonx.Number — a float cannot carry this id", obj["id"])
	}

	if num.String() != beyondFloat {
		t.Errorf("id = %s, want %s exactly", num, beyondFloat)
	}
}

// TestValueShapes: the two container shapes a matcher tree walks, and
// the scalars at its leaves, all arrive as the plain Go kinds a walk
// can type-switch on.
func TestValueShapes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"an object", `{"a": 1}`, "map[string]interface {}"},
		{"an array", `[1, 2]`, "[]interface {}"},
		{"a string", `"x"`, "string"},
		{"a bool", `true`, "bool"},
		{"a number", `1.5`, "json.Number"},
		{"null", `null`, "<nil>"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := jsonx.Value([]byte(tt.input))
			if err != nil {
				t.Fatalf("Value(%s) = %v", tt.input, err)
			}

			if kind := fmt.Sprintf("%T", got); kind != tt.want {
				t.Errorf("Value(%s) landed as %s, want %s", tt.input, kind, tt.want)
			}
		})
	}
}

// TestValueRefusals: there is no schema for Value to be strict about,
// so an unknown field is meaningless here — but a second value still
// is not one value. Policy and forge responses both arrive as whole
// documents, and silently reading the first of two would judge against
// half the input.
func TestValueRefusals(t *testing.T) {
	t.Parallel()

	if _, err := jsonx.Value([]byte(`{"a":`)); err == nil {
		t.Error("Value accepted malformed input")
	}

	_, err := jsonx.Value([]byte(`{"a": 1} {"a": 2}`))
	if !errors.Is(err, jsonx.ErrTrailingData) {
		t.Errorf("Value with trailing data = %v, want ErrTrailingData", err)
	}

	// No schema means no unknown fields: whatever the tree carries is
	// the tree.
	if _, err := jsonx.Value([]byte(`{"anything": {"nested": []}}`)); err != nil {
		t.Errorf("Value refused a shape it has no schema for: %v", err)
	}
}

// TestDecodeBytes pins the deferred-sub-document entry point to the
// same contract as Decode: strict fields, one value.
func TestDecodeBytes(t *testing.T) {
	t.Parallel()

	type pair struct {
		A *int `json:"a"`
	}

	got, err := jsonx.DecodeBytes[pair]([]byte(`{"a": 1}`))
	if err != nil || got.A == nil || *got.A != 1 {
		t.Fatalf("DecodeBytes = %+v, %v", got, err)
	}

	if _, err := jsonx.DecodeBytes[pair]([]byte(`{"a": 1, "b": 2}`)); err == nil {
		t.Error("DecodeBytes accepted an unknown field")
	}
}

func TestDecodeForeign(t *testing.T) {
	t.Parallel()

	type envelope struct {
		Kept *string `json:"kept"`
	}

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "unknown fields are tolerated", input: `{"kept": "v", "novel": 1}`},
		{name: "not json is refused", input: `nonsense`, wantErr: true},
		{name: "trailing data is refused", input: `{"kept": "v"} {}`, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := jsonx.DecodeForeign[envelope]([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatal("DecodeForeign accepted what it must refuse")
				}

				return
			}

			if err != nil {
				t.Fatalf("DecodeForeign = %v", err)
			}

			if got.Kept == nil || *got.Kept != "v" {
				t.Errorf("Kept = %v, want v", got.Kept)
			}
		})
	}
}

// TestMarshal pins the encode-side contract the signing legs depend
// on: exactly one value, and NO trailing newline — Encode's newline
// would change the bytes that get hashed, base64-carried and verified.
func TestMarshal(t *testing.T) {
	t.Parallel()

	three := 3

	got, err := jsonx.Marshal(claim{Level: &three})
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	if want := `{"level":3}`; string(got) != want {
		t.Fatalf("Marshal = %q, want %q — the signed bytes carry no newline", got, want)
	}
}

// TestMarshalRefusesUnrenderable is the guard branch: a value
// encoding/json cannot render must surface as an error, never as
// half a document.
func TestMarshalRefusesUnrenderable(t *testing.T) {
	t.Parallel()

	got, err := jsonx.Marshal(make(chan int))
	_, unsupported := errors.AsType[*json.UnsupportedTypeError](err)
	if !unsupported || !strings.HasPrefix(err.Error(), "jsonx: marshal: ") {
		t.Fatalf("Marshal(chan) = %q, %v; want a refusal naming the operation and carrying its cause", got, err)
	}

	if got != nil {
		t.Fatalf("Marshal(chan) returned %q alongside its error — a refusal carries no bytes", got)
	}
}

// versioned is a schema-carrying shape under the DecodeVersioned
// contract.
type versioned struct {
	Schema *int    `json:"schema"`
	Name   *string `json:"name"`
}

func TestDecodeVersioned(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "matching schema decodes", input: `{"schema": 2, "name": "x"}`},
		{name: "absent schema refused", input: `{"name": "x"}`, wantErr: "schema is absent"},
		{
			name:  "newer schema refused with a version error",
			input: `{"schema": 9, "name": "x"}`, wantErr: "not the implemented schema",
		},
		// The reason this function exists (stele#107): on a document
		// from a DIFFERENT schema whose fields this implementation does
		// not know, the version gate must win over the unknown-field
		// refusal — the reader is told the document is another version,
		// not that a field is a typo.
		{
			name:  "old schema with unknown fields is a version error",
			input: `{"schema": 1, "storeVsaFromCanon": true}`, wantErr: "not the implemented schema",
		},
		{
			name:  "matching schema with unknown field is field skew",
			input: `{"schema": 2, "surprise": true}`, wantErr: "unknown object member name",
		},
		{name: "malformed input rejected", input: `{"schema":`, wantErr: "decode"},
		{name: "trailing data rejected", input: `{"schema": 2}{"schema": 2}`, wantErr: "trailing data"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := jsonx.DecodeVersioned[versioned]([]byte(tt.input), 2)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("DecodeVersioned(%q) error = %v, want %q", tt.input, err, tt.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("DecodeVersioned(%q) failed: %v", tt.input, err)
			}

			if got.Schema == nil || *got.Schema != 2 {
				t.Fatalf("DecodeVersioned(%q).Schema = %v, want 2", tt.input, got.Schema)
			}
		})
	}
}

// A concatenated stream is not one document, which is the whole
// difference from DecodeForeign: trailing data there is an error,
// here it is the next value.
func TestDecodeForeignStream(t *testing.T) {
	t.Parallel()

	type msg struct {
		N *int `json:"n"`
	}

	got, err := jsonx.DecodeForeignStream[msg]([]byte(`{"n":1}{"n":2}
	  {"n":3}`))
	if err != nil {
		t.Fatalf("DecodeForeignStream: %v", err)
	}

	if len(got) != 3 {
		t.Fatalf("decoded %d values, want 3", len(got))
	}

	for i := range got {
		if got[i].N == nil || *got[i].N != i+1 {
			t.Errorf("value %d = %v, want %d", i, got[i].N, i+1)
		}
	}
}

// An empty stream is zero values, not an error: a producer that
// emitted nothing is a fact for the caller to judge, not a decode
// failure. What the caller must NOT be handed is a prefix it cannot
// tell from the whole, so a stream that breaks mid-value fails.
func TestDecodeForeignStreamEdges(t *testing.T) {
	t.Parallel()

	type msg struct {
		N *int `json:"n"`
	}

	empty, err := jsonx.DecodeForeignStream[msg]([]byte(""))
	if err != nil || empty != nil {
		t.Fatalf("empty stream = (%v, %v), want (nil, nil)", empty, err)
	}

	// Unknown fields are tolerated — foreign schemas grow.
	grown, err := jsonx.DecodeForeignStream[msg]([]byte(`{"n":1,"added_later":true}`))
	if err != nil || len(grown) != 1 {
		t.Fatalf("unknown field = (%v, %v), want one value", grown, err)
	}

	truncated, err := jsonx.DecodeForeignStream[msg]([]byte(`{"n":1}{"n":`))
	if err == nil {
		t.Fatal("a truncated stream decoded clean")
	}

	if truncated != nil {
		t.Errorf("values = %v, want nothing — a prefix must not pass as the whole", truncated)
	}

	if !strings.Contains(err.Error(), "value 2") {
		t.Errorf("err = %v, want it to name which value failed", err)
	}
}

// TestCompact: whitespace goes and nothing else moves — key order,
// escapes and number spellings are the document's own — and anything
// that is not exactly one value is refused.
func TestCompact(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, in, want, err string
	}{
		{"whitespace only", "{\n  \"b\": 1,\n  \"a\": [ 1.0, \"x\\u00e9\" ]\n}\n", "{\"b\":1,\"a\":[1.0,\"x\\u00e9\"]}", ""},
		{"already compact", `{"a":null}`, `{"a":null}`, ""},
		{"not JSON", `{"a":`, "", "jsonx: compact: "},
		{"nothing", ``, "", "jsonx: compact: "},
		{"two values", `{} {}`, "", "jsonx: compact: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := jsonx.Compact([]byte(tt.in))
			if tt.err != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tt.err) {
					t.Fatalf("Compact = %q, %v; want a refusal opening %q", got, err, tt.err)
				}

				return
			}

			if err != nil || string(got) != tt.want {
				t.Fatalf("Compact = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// attested is the document every decoder is fed for the two spelling
// rules: one tagged key, beside the schema DecodeVersioned gates on.
type attested struct {
	Schema     *int    `json:"schema"`
	AttesterID *string `json:"attesterId"`
}

// opening is what a decoder of allDecoders says before the cause of a
// refusal. The cause's own words are the library's, and no test holds
// them: a Go release may reword them.
func opening(decoder string) string {
	switch decoder {
	case "Value":
		return "jsonx: value: "
	case "Compact":
		return "jsonx: compact: "
	case "DecodeForeignStream":
		return "jsonx: decode stream: value 1: "
	default:
		return "jsonx: decode: "
	}
}

// strictDecoders refuse what they do not know; foreignDecoders tolerate
// an unknown key and nothing else.
func strictDecoders() map[string]func([]byte) (*attested, error) {
	return map[string]func([]byte) (*attested, error){
		"DecodeBytes": jsonx.DecodeBytes[attested],
		"DecodeVersioned": func(b []byte) (*attested, error) {
			return jsonx.DecodeVersioned[attested](b, 1)
		},
	}
}

func foreignDecoders() map[string]func([]byte) (*attested, error) {
	return map[string]func([]byte) (*attested, error){
		"DecodeForeign": jsonx.DecodeForeign[attested],
		"DecodeForeignStream": func(b []byte) (*attested, error) {
			values, err := jsonx.DecodeForeignStream[attested](b)
			if err != nil {
				return nil, err
			}

			return &values[0], nil
		},
	}
}

// allDecoders is every reader the package has, for the rules that hold
// whatever the document is read into.
func allDecoders() map[string]func([]byte) error {
	decoders := map[string]func([]byte) error{
		"Value":   func(b []byte) error { _, err := jsonx.Value(b); return err },
		"Compact": func(b []byte) error { _, err := jsonx.Compact(b); return err },
	}

	for _, typed := range []map[string]func([]byte) (*attested, error){strictDecoders(), foreignDecoders()} {
		for name, decode := range typed {
			decoders[name] = func(b []byte) error { _, err := decode(b); return err }
		}
	}

	return decoders
}

// TestDecodeRefusesAKeyInAnotherCase (stele#650): a key names a field
// only as the field spells it. To a strict decoder any other spelling is
// an unknown key; to a foreign one it is an unknown key too, so it is
// passed over and never read into the field.
func TestDecodeRefusesAKeyInAnotherCase(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"ATTESTERID", "attesterid"} {
		in := []byte(`{"schema": 1, "` + key + `": "a"}`)

		for name, decode := range strictDecoders() {
			t.Run(name+"/"+key, func(t *testing.T) {
				t.Parallel()

				got, err := decode(in)
				if want := `unknown object member name "` + key + `"`; err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("%s(%s) = %+v, %v; want a refusal naming %q", name, in, got, err, want)
				}
			})
		}

		for name, decode := range foreignDecoders() {
			t.Run(name+"/"+key, func(t *testing.T) {
				t.Parallel()

				got, err := decode(in)
				if err != nil {
					t.Fatalf("%s(%s) = %v, want the unknown key tolerated", name, in, err)
				}

				if got.AttesterID != nil {
					t.Errorf("%s(%s) read %q into the field tagged attesterId, want it unset", name, in, *got.AttesterID)
				}
			})
		}
	}
}

// TestDecodeRefusesARepeatedKey (stele#650): an object that states a key
// twice has no one reading, so no function here reads it, the foreign
// and the schemaless ones included, however deep the object sits.
func TestDecodeRefusesARepeatedKey(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		`{"schema": 1, "attesterId": "a", "attesterId": "a"}`,
		`{"schema": 1, "attesterId": "a", "attesterId": "b"}`,
	} {
		for name, decode := range allDecoders() {
			t.Run(name+"/"+in, func(t *testing.T) {
				t.Parallel()

				err := decode([]byte(in))
				if !errors.Is(err, jsontext.ErrDuplicateName) || !strings.HasPrefix(err.Error(), opening(name)) {
					t.Fatalf("%s(%s) = %v, want %q and ErrDuplicateName", name, in, err, opening(name))
				}
			})
		}
	}

	t.Run("in a value a foreign decoder passes over", func(t *testing.T) {
		t.Parallel()

		got, err := jsonx.DecodeForeign[attested]([]byte(`{"novel": {"k": 1, "k": 2}}`))
		if !errors.Is(err, jsontext.ErrDuplicateName) || !strings.HasPrefix(err.Error(), "jsonx: decode: ") {
			t.Fatalf("DecodeForeign = %+v, %v; want ErrDuplicateName", got, err)
		}
	})

	for name, decode := range strictDecoders() {
		t.Run("in two cases/"+name, func(t *testing.T) {
			t.Parallel()

			got, err := decode([]byte(`{"schema": 1, "attesterId": "a", "ATTESTERID": "a"}`))
			if want := `unknown object member name "ATTESTERID"`; err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s = %+v, %v; want a refusal naming %q", name, got, err, want)
			}
		})
	}
}

// TestDecodeTellsAbsentFromNull: a pointer field is nil for an absent
// key and for a null one, and a Raw tells the two apart — the
// distinction a chain link's ledgerPrev is read by.
func TestDecodeTellsAbsentFromNull(t *testing.T) {
	t.Parallel()

	type fields struct {
		Pointer *string   `json:"pointer"`
		Raw     jsonx.Raw `json:"raw"`
	}

	for _, tt := range []struct {
		name, in    string
		wantPointer string
		wantNil     bool
		wantRaw     string
	}{
		{name: "absent", in: `{}`, wantNil: true},
		{name: "null", in: `{"pointer": null, "raw": null}`, wantNil: true, wantRaw: "null"},
		{name: "a value", in: `{"pointer": "v", "raw": { "k" : 1.0 }}`, wantPointer: "v", wantRaw: `{ "k" : 1.0 }`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := jsonx.DecodeBytes[fields]([]byte(tt.in))
			if err != nil {
				t.Fatalf("DecodeBytes(%s) = %v", tt.in, err)
			}

			switch {
			case tt.wantNil:
				if got.Pointer != nil {
					t.Errorf("Pointer = %q, want nil", *got.Pointer)
				}
			case got.Pointer == nil || *got.Pointer != tt.wantPointer:
				t.Errorf("Pointer = %v, want %q", got.Pointer, tt.wantPointer)
			}

			if (got.Raw == nil) != (tt.wantRaw == "") || string(got.Raw) != tt.wantRaw {
				t.Errorf("Raw = %#v (%s), want %q", got.Raw, got.Raw, tt.wantRaw)
			}
		})
	}
}

// TestDecodeRefusesInvalidUnicode (stele#650): a byte or an escape that
// is no character is refused by every decoder, never read as U+FFFD,
// which would make two different names one.
func TestDecodeRefusesInvalidUnicode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ name, in string }{
		{"an invalid byte", "{\"schema\": 1, \"attesterId\": \"\xff\"}"},
		{"an unpaired surrogate", `{"schema": 1, "attesterId": "\ud800"}`},
	} {
		for name, decode := range allDecoders() {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				err := decode([]byte(tt.in))

				_, unreadable := errors.AsType[*jsontext.SyntacticError](err)
				if !unreadable || !strings.HasPrefix(err.Error(), opening(name)) {
					t.Fatalf("%s(%q) = %v, want %q and the cause", name, tt.in, err, opening(name))
				}
			})
		}
	}
}

// enclosed is a document carried as text inside another, so its own
// misfit arrives inside the outer one.
type enclosed struct {
	Name string `json:"name"`
}

func (e *enclosed) UnmarshalText(text []byte) error {
	type plain enclosed

	if err := jsonv2.Unmarshal(text, (*plain)(e)); err != nil {
		return fmt.Errorf("enclosed: %w", err)
	}

	return nil
}

// firstKey is an object read by its own method for its first key, so an
// empty object is refused at the brace that ends it.
type firstKey struct{}

func (*firstKey) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if _, err := dec.ReadToken(); err != nil {
		return fmt.Errorf("first key: %w", err)
	}

	return &jsonv2.SemanticError{JSONKind: dec.PeekKind(), GoType: reflect.TypeFor[string]()}
}

// TestDecodeRefusalSentence (stele#650): what a refusal says is this
// package's, whole and the same in every process. The library's own
// sentence is not: it opens with one of two verbs at random.
func TestDecodeRefusalSentence(t *testing.T) {
	t.Parallel()

	type leaf struct {
		Count *int `json:"count"`
	}

	type document struct {
		Name  *string   `json:"name"`
		Leaf  *leaf     `json:"leaf"`
		Inner *enclosed `json:"inner"`
		First *firstKey `json:"first"`
	}

	for _, tt := range []struct{ name, in, want string }{
		{"an unknown key of the document", `{"surprise": 1}`, `unknown object member name "surprise"`},
		{"an unknown key below it", `{"leaf": {"surprise": 1}}`, `unknown object member name "surprise" within "/leaf"`},
		{"the document itself", `7`, "JSON number where Go jsonx_test.document is wanted"},
		{"a string", `{"leaf": {"count": "x"}}`, `JSON string where Go int is wanted within "/leaf/count"`},
		{"an object", `{"name": {}}`, `JSON object where Go string is wanted within "/name"`},
		{"an array", `{"name": []}`, `JSON array where Go string is wanted within "/name"`},
		{"a boolean", `{"name": true}`, `JSON true where Go string is wanted within "/name"`},
		{"an object that ends too soon", `{"first": {}}`, `JSON } where Go string is wanted within "/first"`},
		{
			"a misfit inside a misfit", `{"inner": "{\"name\": 3}"}`,
			`JSON string where Go jsonx_test.enclosed is wanted within "/inner": ` +
				`JSON number where Go string is wanted within "/name"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := jsonx.DecodeBytes[document]([]byte(tt.in))
			if want := "jsonx: decode: " + tt.want; err == nil || err.Error() != want {
				t.Fatalf("DecodeBytes(%s) = %v\nwant %s", tt.in, err, want)
			}
		})
	}

	t.Run("a value of the right kind that does not fit", func(t *testing.T) {
		t.Parallel()

		_, err := jsonx.DecodeBytes[document]([]byte(`{"leaf": {"count": 1.5}}`))
		if want := `jsonx: decode: JSON number where Go int is wanted within "/leaf/count": `; !errors.Is(
			err, strconv.ErrSyntax,
		) || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("DecodeBytes = %v\nwant %s and the cause", err, want)
		}
	})

	t.Run("in a foreign document", func(t *testing.T) {
		t.Parallel()

		_, err := jsonx.DecodeForeign[document]([]byte(`{"name": 3}`))
		if want := `jsonx: decode: JSON number where Go string is wanted within "/name"`; err == nil || err.Error() != want {
			t.Fatalf("DecodeForeign = %v\nwant %s", err, want)
		}
	})

	t.Run("in a stream, by the value that does not fit", func(t *testing.T) {
		t.Parallel()

		_, err := jsonx.DecodeForeignStream[document]([]byte(`{"name": "a"} {"name": 3}`))
		if want := `jsonx: decode stream: value 2: JSON number where Go string is wanted within "/name"`; err == nil ||
			err.Error() != want {
			t.Fatalf("DecodeForeignStream = %v\nwant %s", err, want)
		}
	})

	t.Run("in the schema gate", func(t *testing.T) {
		t.Parallel()

		_, err := jsonx.DecodeVersioned[document]([]byte(`{"schema": "1"}`), 1)
		if want := `jsonx: decode: JSON string where Go int is wanted within "/schema"`; err == nil || err.Error() != want {
			t.Fatalf("DecodeVersioned = %v\nwant %s", err, want)
		}
	})
}

// TestEpochIsTheDocumentedOne: docs/policy-schema.md tells an adopter
// which schema number to declare, and the gate refuses every other.
func TestEpochIsTheDocumentedOne(t *testing.T) {
	t.Parallel()

	doc, err := os.ReadFile("../../docs/policy-schema.md")
	if err != nil {
		t.Fatalf("read the schema document: %v", err)
	}

	if want := fmt.Sprintf("Current: **%d** ", jsonx.Epoch); !strings.Contains(string(doc), want) {
		t.Fatalf("docs/policy-schema.md does not state %q, the epoch the gate implements", want)
	}
}
