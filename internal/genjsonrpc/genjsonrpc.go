package genjsonrpc

import "bytes"

const baseRequestJSON = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_a","arguments":{"text":"hello"}}}`

const (
	labelCaseCalibrationASCII    = "case/method/calibration-ascii-fold"
	labelUnicodeCalibrationRaw   = "unicode/long-s/raw-calibration"
	labelBatchValidPlusMalformed = "batch/valid-plus-malformed"
)

// Exact Day 2 CVE-2026-27896 calibration bodies. They intentionally use the
// calibration fixture's ping/{"msg":"hi"} payload instead of the generic
// echo_a/"hello" base so they remain byte-for-byte identical to
// calibration/go-cve-2026-27896/calibration_test.go.
const (
	calibrationDay2ASCIICase  = `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"ping","arguments":{"msg":"hi"}}}`
	calibrationDay2UnicodeRaw = `{"jsonrpc":"2.0","id":1,"method":"tools/call","paramſ":{"name":"ping","arguments":{"msg":"hi"}}}`
)

// TestCase is one generated wire message.
type TestCase struct {
	Label          string
	Bytes          []byte
	ExpectedCanary string
}

// BaseRequest returns the canonical valid tools/call request used as the
// mutation template.
func BaseRequest() []byte {
	return []byte(baseRequestJSON)
}

// GenerateAll returns every generic mutation. ExpectedCanary is empty until
// canary-based authorization scenarios are added.
func GenerateAll() []TestCase {
	base := BaseRequest()

	var cases []TestCase
	cases = append(cases, DuplicateKey(base)...)
	cases = append(cases, CaseVariant(base)...)
	cases = append(cases, UnicodeConfusable(base)...)
	cases = append(cases, NumericIDPrecision(base)...)
	cases = append(cases, BatchRequest(base)...)
	cases = append(cases, MalformedJSON(base)...)
	return cases
}

// DuplicateKey inserts a second top-level "method" key with a different value
// in several positions.
func DuplicateKey(base []byte) []TestCase {
	return []TestCase{
		newCase("duplicate-key/after-original", replaceOnce(base,
			`"method":"tools/call"`,
			`"method":"tools/call","method":"tools/list"`)),
		newCase("duplicate-key/before-original", replaceOnce(base,
			`"method":"tools/call"`,
			`"method":"tools/list","method":"tools/call"`)),
		newCase("duplicate-key/between-jsonrpc-and-id", replaceOnce(base,
			`"jsonrpc":"2.0","id":1`,
			`"jsonrpc":"2.0","method":"tools/list","id":1`)),
		newCase("duplicate-key/as-first-member", replaceOnce(base,
			`{"jsonrpc":"2.0"`,
			`{"method":"tools/list","jsonrpc":"2.0"`)),
		newCase("duplicate-key/after-params", appendRootMember(base, `"method":"tools/list"`)),
	}
}

// CaseVariant changes the spelling of the top-level method key and the nested
// params.name key. The final case reproduces the Day 2 calibration body.
func CaseVariant(base []byte) []TestCase {
	return []TestCase{
		newCase("case/method/title", replaceOnce(base, `"method"`, `"Method"`)),
		newCase("case/method/upper", replaceOnce(base, `"method"`, `"METHOD"`)),
		newCase("case/method/mixed", replaceOnce(base, `"method"`, `"mEthod"`)),
		newCase("case/name/title", replaceOnce(base, `"name"`, `"Name"`)),
		newCase("case/name/upper", replaceOnce(base, `"name"`, `"NAME"`)),
		newCase("case/name/mixed", replaceOnce(base, `"name"`, `"nAme"`)),
		newCase(labelCaseCalibrationASCII, []byte(calibrationDay2ASCIICase)),
	}
}

// UnicodeConfusable uses characters that Go's standard library case-folds to
// ASCII. U+017F targets real request fields (params and arguments). U+212A
// cannot target a real tools/call field because none contains ASCII "k"; those
// two cases are decoder-level controls for an unknown "key" member.
func UnicodeConfusable(base []byte) []TestCase {
	return []TestCase{
		newCase(labelUnicodeCalibrationRaw, []byte(calibrationDay2UnicodeRaw)),
		newCase("unicode/long-s/raw-params", replaceOnce(base, `"params"`, `"paramſ"`)),
		newCase("unicode/long-s/escaped-params", replaceOnce(base, `"params"`, `"param\u017f"`)),
		newCase("unicode/long-s/raw-arguments", replaceOnce(base, `"arguments"`, `"argumentſ"`)),
		newCase("unicode/long-s/escaped-arguments", replaceOnce(base, `"arguments"`, `"argument\u017f"`)),
		newCase("unicode/kelvin/decoder-only-raw", appendRootMember(base, `"Key":"v"`)),
		newCase("unicode/kelvin/decoder-only-escaped", appendRootMember(base, `"\u212Aey":"v"`)),
	}
}

// NumericIDPrecision varies the JSON-RPC id representation.
func NumericIDPrecision(base []byte) []TestCase {
	return []TestCase{
		newCase("numeric-id/large-2^53+1", withID(base, "9007199254740993")),
		newCase("numeric-id/float-5.0", withID(base, "5.0")),
		newCase("numeric-id/negative", withID(base, "-1")),
		newCase("numeric-id/string", withID(base, `"5"`)),
		newCase("numeric-id/null", withID(base, "null")),
	}
}

// BatchRequest wraps multiple requests into a JSON-RPC 2.0 batch.
func BatchRequest(base []byte) []TestCase {
	second := withID(base, "2")
	malformed := []byte(`{"jsonrpc":"2.0","id":2,"method":}`)

	return []TestCase{
		newCase("batch/two-valid", joinBatch(base, second)),
		newCase("batch/duplicate-ids", joinBatch(base, base)),
		newCase(labelBatchValidPlusMalformed, joinBatch(base, malformed)),
	}
}

// MalformedJSON emits syntactically invalid JSON variants.
func MalformedJSON(base []byte) []TestCase {
	// Remove the root closing brace and replace it with a trailing comma.
	trailingComma := make([]byte, 0, len(base)+1)
	trailingComma = append(trailingComma, base[:len(base)-1]...)
	trailingComma = append(trailingComma, ',', '}')

	unescapedControl := replaceOnce(base,
		`"text":"hello"`,
		"\"text\":\"hel\x01lo\"")

	// Cut the request off in the middle of the nested arguments object.
	truncated := append([]byte(nil), base[:len(base)-10]...)

	bom := make([]byte, 0, 3+len(base))
	bom = append(bom, 0xEF, 0xBB, 0xBF)
	bom = append(bom, base...)

	return []TestCase{
		newCase("malformed/trailing-comma", trailingComma),
		newCase("malformed/unescaped-control-char", unescapedControl),
		newCase("malformed/truncated", truncated),
		newCase("malformed/bom-prefix", bom),
	}
}

func newCase(label string, b []byte) TestCase {
	return TestCase{Label: label, Bytes: b}
}

func replaceOnce(base []byte, old, replacement string) []byte {
	return bytes.Replace(base, []byte(old), []byte(replacement), 1)
}

func withID(base []byte, idJSON string) []byte {
	return replaceOnce(base, `"id":1`, `"id":`+idJSON)
}

func appendRootMember(base []byte, member string) []byte {
	out := make([]byte, 0, len(base)+1+len(member))
	out = append(out, base[:len(base)-1]...)
	out = append(out, ',')
	out = append(out, member...)
	out = append(out, '}')
	return out
}

func joinBatch(items ...[]byte) []byte {
	size := 2 // '[' and ']'
	for _, item := range items {
		size += len(item)
	}
	if len(items) > 1 {
		size += len(items) - 1
	}

	out := make([]byte, 0, size)
	out = append(out, '[')
	for i, item := range items {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, item...)
	}
	out = append(out, ']')
	return out
}
