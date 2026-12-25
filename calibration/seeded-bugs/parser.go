// Package seededbugs implements a synthetic, network-free calibration suite:
// toy JSON-RPC parsers with one deliberately seeded bug each, diffed against a
// strict CorrectBaseline through internal/oracle.Classify. It measures how well
// genjsonrpc's mutation categories detect known bug classes independent of how
// many real-world CVEs are available for calibration.
package seededbugs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// parser is a drastically simplified stand-in for "how would an SDK interpret
// this JSON-RPC body". ok=false means the toy parser rejects the body outright.
type parser func(raw []byte) (method, toolName, argsNorm string, ok bool)

type duplicatePolicy int

const (
	rejectDuplicates duplicatePolicy = iota
	firstKeyWins
	lastKeyWins
)

type idPolicy int

const (
	strictID idPolicy = iota
	coerceStringID
	coerceFloatID
)

// options selects exactly one (or a documented combination of) seeded bug
// behaviors. CorrectBaseline uses the zero value: strict ASCII keys, exact
// case, duplicate keys rejected, integer/null id required, no trailing data,
// no BOM, no trailing commas, no unescaped control characters, no batches.
type options struct {
	caseInsensitiveMethod bool
	caseInsensitiveName   bool
	duplicates            duplicatePolicy
	id                    idPolicy
	ignoreTrailingData    bool
	foldLongS             bool
	foldFullWidthDigits   bool
	acceptNonASCIIKeys    bool
	firstBatchElementOnly bool
	stripTrailingCommas   bool
	stripBOM              bool
	escapeControlChars    bool
}

// parseWith walks a single JSON object via json.Decoder.Token() so duplicate
// member names and numeric literals survive intact, then applies the selected
// quirks. It never performs network I/O or starts a server.
func parseWith(raw []byte, opts options) (method, toolName, argsNorm string, ok bool) {
	body := append([]byte(nil), raw...)
	if opts.stripBOM {
		body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	}
	if opts.stripTrailingCommas {
		body = removeTrailingCommas(body)
	}
	if opts.escapeControlChars {
		body = escapeControlChars(body)
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	first, err := dec.Token()
	if err != nil {
		return "", "", "", false
	}

	root := body
	if first == json.Delim('[') {
		if !opts.firstBatchElementOnly {
			return "", "", "", false
		}
		var firstElement json.RawMessage
		if err := dec.Decode(&firstElement); err != nil {
			return "", "", "", false
		}
		root = firstElement
	} else if first != json.Delim('{') {
		return "", "", "", false
	}

	members, trailing, err := walkObject(root)
	if err != nil {
		return "", "", "", false
	}
	if trailing && !opts.ignoreTrailingData {
		return "", "", "", false
	}

	seen := make(map[string]bool, len(members))
	var idRaw json.RawMessage
	methodValues := []json.RawMessage(nil)
	var paramsRaw json.RawMessage

	for _, m := range members {
		if seen[m.key] && opts.duplicates == rejectDuplicates {
			return "", "", "", false
		}
		seen[m.key] = true

		folded := normalizeKey(m.key, opts)
		if !opts.acceptNonASCIIKeys && !asciiOnly(folded) {
			return "", "", "", false
		}

		if m.key == "id" {
			idRaw = m.value
		}
		if isMethodKey(m.key, folded, opts) {
			methodValues = append(methodValues, m.value)
		}
		if isParamsKey(m.key, folded, opts) && paramsRaw == nil {
			paramsRaw = m.value
		}
	}

	if !validID(idRaw, opts.id) {
		return "", "", "", false
	}

	switch opts.duplicates {
	case firstKeyWins:
		if len(methodValues) > 0 {
			methodValues = methodValues[:1]
		}
	case lastKeyWins:
		if len(methodValues) > 0 {
			methodValues = methodValues[len(methodValues)-1:]
		}
	case rejectDuplicates:
		// At most one method key survived the duplicate check above.
	}
	if len(methodValues) > 0 {
		if err := json.Unmarshal(methodValues[0], &method); err != nil {
			return "", "", "", false
		}
	}

	if paramsRaw == nil {
		return method, "", "", true
	}
	paramsMembers, _, err := walkObject(paramsRaw)
	if err != nil {
		return "", "", "", false
	}
	for _, m := range paramsMembers {
		folded := normalizeKey(m.key, opts)
		if !opts.acceptNonASCIIKeys && !asciiOnly(folded) {
			return "", "", "", false
		}
		if (m.key == "name" || (opts.caseInsensitiveName && strings.EqualFold(m.key, "name"))) && toolName == "" {
			if err := json.Unmarshal(m.value, &toolName); err != nil {
				return "", "", "", false
			}
		}
		if m.key == "arguments" {
			argsNorm, err = canonicalArguments(m.value, opts)
			if err != nil {
				return "", "", "", false
			}
		}
	}
	return method, toolName, argsNorm, true
}

type member struct {
	key   string
	value json.RawMessage
}

// walkObject parses one JSON object into ordered members and reports whether
// there were bytes after the closing brace.
func walkObject(raw []byte) ([]member, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if tok != json.Delim('{') {
		return nil, false, errors.New("root is not an object")
	}

	var members []member
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false, errors.New("object key is not a string")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false, err
		}
		members = append(members, member{key: key, value: value})
	}
	if _, err := dec.Token(); err != nil {
		return nil, false, err
	}

	trailing := false
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		trailing = true
	}
	return members, trailing, nil
}

func normalizeKey(key string, opts options) string {
	if opts.foldLongS {
		key = strings.ReplaceAll(key, "\u017f", "s")
	}
	if opts.foldFullWidthDigits {
		key = foldFullWidthDigits(key)
	}
	return key
}

func foldFullWidthDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= '\uFF10' && r <= '\uFF19' {
			b.WriteRune('0' + (r - '\uFF10'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func asciiOnly(s string) bool {
	for _, r := range s {
		if r > 0x7F {
			return false
		}
	}
	return true
}

func isMethodKey(key, folded string, opts options) bool {
	if opts.foldLongS && folded == "method" {
		return true
	}
	if opts.caseInsensitiveMethod {
		return strings.EqualFold(key, "method")
	}
	return key == "method"
}

func isParamsKey(key, folded string, opts options) bool {
	if opts.foldLongS && folded == "params" {
		return true
	}
	return key == "params"
}

// validID checks the JSON-RPC id literal. The toy parser's return tuple has no
// id field, so id bugs are modeled as accept/reject divergence.
func validID(raw json.RawMessage, policy idPolicy) bool {
	if len(raw) == 0 {
		return false
	}
	s := string(raw)
	if s == "null" {
		return true
	}
	if policy == coerceStringID && len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		if len(inner) > 0 && (inner[0] == '-' || isDigit(inner[0])) {
			allDigits := true
			for i := 1; i < len(inner); i++ {
				if !isDigit(inner[i]) {
					allDigits = false
					break
				}
			}
			if allDigits {
				return true
			}
		}
	}
	if s[0] == '"' {
		return false
	}
	hasFraction := strings.ContainsAny(s, ".eE")
	if hasFraction {
		return policy == coerceFloatID
	}
	return true
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func canonicalArguments(raw json.RawMessage, opts options) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", err
	}
	if opts.foldFullWidthDigits {
		value = foldDigitsInValue(value)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func foldDigitsInValue(value any) any {
	switch node := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, v := range node {
			out[foldFullWidthDigits(k)] = foldDigitsInValue(v)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, v := range node {
			out[i] = foldDigitsInValue(v)
		}
		return out
	case string:
		return foldFullWidthDigits(node)
	default:
		return value
	}
}

// removeTrailingCommas deletes commas immediately preceding '}' or ']' outside
// of JSON string literals, modeling a trailing-comma-tolerant parser.
func removeTrailingCommas(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	for i, b := range raw {
		if inString {
			out = append(out, b)
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		if b == '"' {
			inString = true
			out = append(out, b)
			continue
		}
		if b == ',' {
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\n' || raw[j] == '\r') {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
		}
		out = append(out, b)
	}
	return out
}

// escapeControlChars turns raw control bytes inside JSON strings into \u00XX
// escapes, modeling a parser that tolerates unescaped control characters.
func escapeControlChars(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	for _, b := range raw {
		if inString {
			if escaped {
				out = append(out, b)
				escaped = false
				continue
			}
			if b == '\\' {
				out = append(out, b)
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
				out = append(out, b)
				continue
			}
			if b < 0x20 {
				const hex = "0123456789abcdef"
				out = append(out, '\\', 'u', '0', '0', hex[b>>4], hex[b&0x0f])
				continue
			}
			out = append(out, b)
			continue
		}
		if b == '"' {
			inString = true
		}
		out = append(out, b)
	}
	return out
}

func hashArgs(argsNorm string) string {
	if argsNorm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(argsNorm))
	return hex.EncodeToString(sum[:])
}

// observation builds the oracle tuple used by the calibration suite. Because
// there is no auth or execution layer, AuthorizationResult is "n/a" and
// ExecutionResult is empty on both sides; accept/reject divergence surfaces as
// ExtractionFailed and triggers at least TierSemantic in oracle.Classify.
func observation(p parser, raw []byte) oracle.Observation {
	method, toolName, argsNorm, ok := p(raw)
	return oracle.Observation{
		Principal:           "a",
		Transport:           "http",
		MessageType:         "request",
		Method:              method,
		ToolName:            toolName,
		ArgsNormalized:      argsNorm,
		ArgsHash:            hashArgs(argsNorm),
		AuthorizationResult: oracle.AuthNotApplicable,
		ExecutionResult:     "",
		AcceptancePath:      "http",
		ExtractionFailed:    !ok,
	}
}
