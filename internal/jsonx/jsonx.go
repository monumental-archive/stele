// Package jsonx is the one package in this module permitted to import
// encoding/json, its v2 and their jsontext — depguard enforces the
// boundary (.golangci.yml). The reason is a data property no linter can
// see: both decoders silently turn an absent field into a zero value,
// which is hostile in a tool whose job is asserting that facts are
// PRESENT. Everything read goes through encoding/json/v2; everything
// written stays on encoding/json, whose bytes are signed and hashed.
// The contract here:
//
//   - Types decoded through this package declare every
//     must-be-present field as a POINTER, so absent (nil) and zero
//     (pointer to zero) are distinguishable, and the caller's
//     validation rejects nil explicitly.
//   - A format stele owns is read strictly: an unknown field is a typo,
//     a version skew or a forgery signal, never noise, so DecodeBytes
//     refuses it. A format a specification or another tool owns is read
//     the way its owner says, and its owner extends it: DecodeForeign
//     ignores what it does not know.
//   - A key matches its field's name exactly, and an object that states
//     a key twice is refused, whichever function reads it: a document
//     two parsers can read differently is one two parties can be shown
//     differently (stele#650). Text that is not valid Unicode is
//     refused for the same reason, never replaced.
//   - Trailing data after the value is an error: one document means
//     one document.
package jsonx

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

// ErrTrailingData reports input that continues past the first value.
var ErrTrailingData = errors.New("jsonx: trailing data after value")

// strict is what every reader here refuses in the text itself, whatever
// type it is read into: a repeated key and invalid Unicode. It is stated
// once because the library's own defaults differ by function: a decoder
// refuses both, and jsontext.Value.Compact permits both.
func strict() []jsontext.Options {
	return []jsontext.Options{jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false)}
}

// Raw is a deferred JSON value, byte-preserved. It exists so decode
// types outside this package can carry an arbitrary sub-document (an
// in-toto predicate) without importing encoding/json themselves —
// the boundary stays whole.
type Raw = json.RawMessage

// DecodeBytes decodes exactly one JSON value from b into a fresh T,
// rejecting unknown fields and trailing data.
func DecodeBytes[T any](b []byte) (*T, error) {
	return decodeOne[T](b, "decode", jsonv2.RejectUnknownMembers(true))
}

// decodeOne is the one reader of a whole document: exactly one JSON
// value from b into a fresh T, and nothing after it. what names the
// caller's operation in the refusal.
func decodeOne[T any](b []byte, what string, opts ...jsonv2.Options) (*T, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(b), strict()...)

	value := new(T)
	if err := jsonv2.UnmarshalDecode(dec, value, opts...); err != nil {
		return nil, fmt.Errorf("jsonx: %s: %w", what, refusal(err))
	}

	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, ErrTrailingData
	}

	return value, nil
}

// refusal words why a document was not read. The library's own sentence
// for a value that does not fit its type opens with a verb it picks at
// random once per process, and a refusal lands in findings, whose text
// is the same for the same input: so the sentence is written here, from
// the error's fields. Any other error (syntax, a repeated key) carries
// no such verb and is returned as it is.
func refusal(err error) error {
	misfit, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok {
		return err
	}

	if errors.Is(misfit.Err, jsonv2.ErrUnknownName) {
		return fmt.Errorf("unknown object member name %q%s",
			misfit.JSONPointer.LastToken(), within(misfit.JSONPointer.Parent()))
	}

	found := fmt.Sprintf("JSON %s where Go %s is wanted%s",
		kindName(misfit.JSONKind), misfit.GoType, within(misfit.JSONPointer))
	if misfit.Err == nil {
		return errors.New(found)
	}

	return fmt.Errorf("%s: %w", found, refusal(misfit.Err))
}

// within places a refusal in the document, and says nothing where the
// place is the whole document.
func within(place jsontext.Pointer) string {
	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if place == "" {
		return ""
	}

	return fmt.Sprintf(" within %q", string(place))
}

// kindName is a JSON kind in words: the library spells the two
// containers as their opening bracket.
func kindName(kind jsontext.Kind) string {
	if kind == jsontext.KindBeginObject {
		return "object"
	}

	if kind == jsontext.KindBeginArray {
		return "array"
	}

	return kind.String()
}

// DecodeForeign decodes one JSON value from b ignoring unknown fields.
// A format a specification owns is read the way the specification says;
// a format stele owns is read strictly, by DecodeBytes. The first kind
// is what comes through here: the in-toto statement and the SLSA
// predicates, whose specifications say a consumer must ignore a field it
// does not recognise, each read by the Parse of the package that owns
// its type, and API responses whose schema somebody else extends.
//
// Ignored means the field changes nothing: it is never evidence of
// anything. Unknown fields are ALL it tolerates: a key in another case
// is an unknown one, and a repeated key is refused. Trailing data is
// still an error: one document means one document.
func DecodeForeign[T any](b []byte) (*T, error) {
	return decodeOne[T](b, "decode")
}

// DecodeForeignStream decodes a CONCATENATED stream of JSON values
// from b, tolerating unknown fields, under DecodeForeign's contract
// for each value. It is the shape a streaming producer writes when it
// emits one value per event with no enclosing array — govulncheck
// -json is the case this exists for.
//
// Trailing data is not an error here; it is the next value, which is
// the whole difference from DecodeForeign. What IS an error is a
// value that fails to decode: a truncated stream is a producer that
// stopped, and returning the values read so far would report a
// partial run as a complete one. The caller gets everything or the
// failure, never a prefix it cannot tell from the whole.
func DecodeForeignStream[T any](b []byte) ([]T, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(b), strict()...)

	var out []T

	for {
		var value T

		err := jsonv2.UnmarshalDecode(dec, &value)
		if errors.Is(err, io.EOF) {
			return out, nil
		}

		if err != nil {
			return nil, fmt.Errorf("jsonx: decode stream: value %d: %w", len(out)+1, refusal(err))
		}

		out = append(out, value)
	}
}

// Epoch is the one document epoch every live-read stele document
// carries — the policy and the report reference this constant,
// never a local copy, so the "one number" of docs/versioning.md is
// one definition and a bump that lands on one document and misses
// another is unrepresentable (share the definition, never share the
// derivation). Identifiers written into history — chain note
// version, evidence-manifest schema — keep their own numbers and do
// not reference this.
const Epoch = 11

// DecodeVersioned decodes one schema-versioned document under the
// DecodeBytes contract, with the version gate structurally first: the
// declared `schema` field is peeked tolerantly before the strict
// decode, so an absent or unimplemented schema refuses with a VERSION
// error even when the rest of the document is unreadable to this
// implementation. The order is the point (stele#107): a version gate
// that runs after strict decoding never fires — the unknown-field
// refusal wins the race and a version skew reports as a field typo.
// The rule for when `want` moves is docs/versioning.md.
func DecodeVersioned[T any](b []byte, want int) (*T, error) {
	var peek struct {
		Schema *int `json:"schema"`
	}

	dec := jsontext.NewDecoder(bytes.NewReader(b), strict()...)
	if err := jsonv2.UnmarshalDecode(dec, &peek); err != nil {
		return nil, fmt.Errorf("jsonx: decode: %w", refusal(err))
	}

	switch {
	case peek.Schema == nil:
		return nil, errors.New("jsonx: schema is absent")
	case *peek.Schema != want:
		return nil, fmt.Errorf(
			"jsonx: schema %d is not the implemented schema %d — refusing, never best-efforting", *peek.Schema, want,
		)
	}

	return DecodeBytes[T](b)
}

// Marshal renders v as one JSON value in memory — the encode-side
// counterpart of DecodeBytes, for building the Raw sub-documents and
// statement bytes the emit leg signs. No trailing newline: the bytes
// returned are exactly the bytes hashed, base64-carried and verified.
func Marshal(v any) (Raw, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("jsonx: marshal: %w", err)
	}

	return b, nil
}

// Encode writes v to w followed by a newline, the canonical layout for
// line-oriented evidence files.
func Encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("jsonx: encode: %w", err)
	}

	return nil
}

// EncodeIndent writes v to w indented by two spaces and followed by a
// newline, with no HTML escaping — the layout `jq` prints, for the
// documents a build leg used to write with it (stele#396), so a
// producer that replaces a jq line writes the bytes it wrote.
func EncodeIndent(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("jsonx: encode: %w", err)
	}

	return nil
}

// Value decodes one arbitrary JSON value — the entry point for data
// whose shape is not known to any Go type: a policy-declared matcher
// tree and the forge response it runs against. Objects land as
// map[string]any, arrays as []any, and numbers as json.Number rather
// than float64: an equality test between an id read from policy and
// the same id read from an API must not depend on whether both
// survived a round trip through a binary float.
//
// Unknown fields have no meaning here (there is no schema to be
// unknown to), but trailing data is still an error.
func Value(b []byte) (any, error) {
	v, err := decodeOne[any](b, "value", jsonv2.WithUnmarshalers(jsonv2.UnmarshalFromFunc(keepNumber)))
	if err != nil {
		return nil, err
	}

	return *v, nil
}

// keepNumber types an untyped destination as Number where the next
// value is a number, and leaves the decoding itself to the package.
func keepNumber(dec *jsontext.Decoder, v *any) error {
	if dec.PeekKind() == jsontext.KindNumber {
		//mutants:equivalent string_literal 15 "" "mutated" the decoder overwrites the text, only the type is kept
		*v = Number("")
	}

	return errors.ErrUnsupported
}

// Compact renders one JSON value with its insignificant whitespace
// removed and nothing else changed — key order, string escapes and
// number spellings stay exactly as written, the `jq -c` rendering of a
// document whose bytes carry nothing jq would respell. It refuses a
// repeated key, text that is not valid Unicode, and anything that is not
// exactly one value.
func Compact(b []byte) ([]byte, error) {
	out := jsontext.Value(bytes.Clone(b))
	if err := out.Compact(strict()...); err != nil {
		return nil, fmt.Errorf("jsonx: compact: %w", err)
	}

	return out, nil
}

// Number is a JSON number in its source spelling — see Value.
type Number = json.Number
