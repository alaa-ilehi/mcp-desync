package seededbugs

import (
	"fmt"
	"strings"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// CorrectBaseline is the strict, bug-free reference parser: exact lowercase
// ASCII keys, no duplicate object members, integer/null id only, no trailing
// data, no BOM, no trailing commas, no unescaped control characters, and no
// JSON-RPC batches. Every seeded variant differs from it in exactly one way.
func CorrectBaseline(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{})
}

// CaseInsensitiveMethod represents CVE-2026-27896: a deserializer that folds
// the "method" key case-insensitively (Go strings.EqualFold / struct-tag
// fallback), letting "Method" or "METHOD" reach the same handler as "method".
// It is the positive control for the calibration suite.
func CaseInsensitiveMethod(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{caseInsensitiveMethod: true})
}

// CaseInsensitiveNameKey represents case-insensitive struct field matching for
// nested params.name, where "Name" or "NAME" resolves to the echo_a tool.
func CaseInsensitiveNameKey(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{caseInsensitiveName: true})
}

// FirstKeyWins represents duplicate-key resolution that keeps the first
// occurrence of "method", ignoring later conflicting keys.
func FirstKeyWins(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{duplicates: firstKeyWins})
}

// LastKeyWins represents the opposite duplicate-key resolution, keeping the
// last occurrence of "method". Because CorrectBaseline rejects duplicate keys
// outright, both resolution orders diverge from the reference.
func LastKeyWins(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{duplicates: lastKeyWins})
}

// IDTypeCoercion represents JSON-RPC implementations that silently coerce a
// quoted numeric id ("5") to a number. Since the toy parser tuple has no id
// field, the divergence is expressed as accept vs reject (ExtractionFailed).
func IDTypeCoercion(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{id: coerceStringID})
}

// FloatIDCoercion represents float64-based id parsing that truncates numeric
// literals with a fractional part (5.0 -> 5) instead of rejecting them.
func FloatIDCoercion(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{id: coerceFloatID})
}

// UnicodeLongSFold represents the exact Unicode case-folding half of
// CVE-2026-27896: U+017F LONG S ("ſ", raw or \u017f) folds to ASCII "s" in key
// names, so "paramſ" is treated as "params".
func UnicodeLongSFold(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{foldLongS: true})
}

// NonASCIIKeyAccepted represents permissive Unicode key names: keys containing
// non-ASCII runes (such as U+212A KELVIN SIGN in "Key") are accepted and
// ignored rather than rejected as invalid identifier characters.
func NonASCIIKeyAccepted(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{acceptNonASCIIKeys: true})
}

// FirstBatchElementOnly represents a JSON-RPC batch handler that parses only
// the first array element and silently drops the remaining requests.
func FirstBatchElementOnly(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{firstBatchElementOnly: true})
}

// TrailingCommaTolerant represents a lenient JSON parser that accepts a comma
// immediately before a closing object or array delimiter.
func TrailingCommaTolerant(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{stripTrailingCommas: true})
}

// BOMTolerant represents a decoder that strips a UTF-8 BOM (EF BB BF) before
// parsing, while a strict peer rejects the same body.
func BOMTolerant(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{stripBOM: true})
}

// ControlCharTolerant represents a parser that accepts raw control bytes
// inside JSON strings instead of requiring \uXXXX escaping.
func ControlCharTolerant(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{escapeControlChars: true})
}

// TrailingDataIgnored represents a parser that stops at the root closing brace
// and ignores non-whitespace trailing garbage after it.
func TrailingDataIgnored(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{ignoreTrailingData: true})
}

// UnicodeNormalizationBug represents a different confusable fold than the real
// CVE: full-width digits U+FF10..U+FF19 ("０-９") are normalized to ASCII digits
// in keys and argument values.
func UnicodeNormalizationBug(raw []byte) (string, string, string, bool) {
	return parseWith(raw, options{foldFullWidthDigits: true})
}

// Variant binds one seeded parser to the genjsonrpc label prefix that targets
// its bug class, plus the honest expectation of whether the generator catches
// it today.
type Variant struct {
	Name         string
	BugClass     string
	Parser       parser
	TargetPrefix string
	WantCaught   bool
	Gap          string
}

// Variants returns every seeded bug in stable reporting order.
func Variants() []Variant {
	return []Variant{
		{
			Name:         "CaseInsensitiveMethod",
			BugClass:     "CVE-2026-27896 case-insensitive method key",
			Parser:       CaseInsensitiveMethod,
			TargetPrefix: "case/method/",
			WantCaught:   true,
		},
		{
			Name:         "CaseInsensitiveNameKey",
			BugClass:     "case-insensitive nested params.name key",
			Parser:       CaseInsensitiveNameKey,
			TargetPrefix: "case/name/",
			WantCaught:   true,
		},
		{
			Name:         "FirstKeyWins",
			BugClass:     "first-wins duplicate-key resolution",
			Parser:       FirstKeyWins,
			TargetPrefix: "duplicate-key/",
			WantCaught:   true,
		},
		{
			Name:         "LastKeyWins",
			BugClass:     "last-wins duplicate-key resolution",
			Parser:       LastKeyWins,
			TargetPrefix: "duplicate-key/",
			WantCaught:   true,
		},
		{
			Name:         "IDTypeCoercion",
			BugClass:     "string/number JSON-RPC id coercion",
			Parser:       IDTypeCoercion,
			TargetPrefix: "numeric-id/string",
			WantCaught:   true,
		},
		{
			Name:         "FloatIDCoercion",
			BugClass:     "float64 id truncation",
			Parser:       FloatIDCoercion,
			TargetPrefix: "numeric-id/float-5.0",
			WantCaught:   true,
		},
		{
			Name:         "UnicodeLongSFold",
			BugClass:     "U+017F Unicode case folding (CVE mechanism)",
			Parser:       UnicodeLongSFold,
			TargetPrefix: "unicode/long-s/",
			WantCaught:   true,
		},
		{
			Name:         "NonASCIIKeyAccepted",
			BugClass:     "permissive non-ASCII / U+212A key names",
			Parser:       NonASCIIKeyAccepted,
			TargetPrefix: "unicode/kelvin/",
			WantCaught:   true,
		},
		{
			Name:         "FirstBatchElementOnly",
			BugClass:     "batch truncation to first element",
			Parser:       FirstBatchElementOnly,
			TargetPrefix: "batch/",
			WantCaught:   true,
		},
		{
			Name:         "TrailingCommaTolerant",
			BugClass:     "trailing comma acceptance",
			Parser:       TrailingCommaTolerant,
			TargetPrefix: "malformed/trailing-comma",
			WantCaught:   true,
		},
		{
			Name:         "BOMTolerant",
			BugClass:     "UTF-8 BOM stripping asymmetry",
			Parser:       BOMTolerant,
			TargetPrefix: "malformed/bom-prefix",
			WantCaught:   true,
		},
		{
			Name:         "ControlCharTolerant",
			BugClass:     "unescaped control character acceptance",
			Parser:       ControlCharTolerant,
			TargetPrefix: "malformed/unescaped-control-char",
			WantCaught:   true,
		},
		{
			Name:         "TrailingDataIgnored",
			BugClass:     "trailing garbage after root value ignored",
			Parser:       TrailingDataIgnored,
			TargetPrefix: "malformed/trailing-",
			WantCaught:   true,
		},
		{
			Name:         "UnicodeNormalizationBug",
			BugClass:     "full-width digit to ASCII digit normalization",
			Parser:       UnicodeNormalizationBug,
			TargetPrefix: "unicode/fullwidth-digit/",
			WantCaught:   true,
		},
	}
}

// Result is one row of the detection-rate table.
type Result struct {
	Bug        string
	BugClass   string
	Caught     bool
	Label      string // first targeted label reaching >= TierSemantic
	Tier       oracle.DisagreementTier
	Note       string
	WantCaught bool
}

// Evaluate runs every seeded variant against genjsonrpc.GenerateAll(), diffing
// CorrectBaseline and the variant through oracle.Classify. It returns one row
// per variant in Variants() order.
func Evaluate() []Result {
	cases := genjsonrpc.GenerateAll()
	baseline := make([]oracle.Observation, len(cases))
	for i, tc := range cases {
		baseline[i] = observation(CorrectBaseline, tc.Bytes)
	}

	results := make([]Result, 0, len(Variants()))
	for _, v := range Variants() {
		row := Result{Bug: v.Name, BugClass: v.BugClass, Note: v.Gap, WantCaught: v.WantCaught}
		for i, tc := range cases {
			if !strings.HasPrefix(tc.Label, v.TargetPrefix) {
				continue
			}
			variant := observation(v.Parser, tc.Bytes)
			tier := oracle.Classify(baseline[i], variant)
			if tier >= oracle.TierSemantic {
				row.Caught = true
				row.Label = tc.Label
				row.Tier = tier
				break
			}
		}
		results = append(results, row)
	}
	return results
}

// RenderTable formats the detection-rate results as plain text.
func RenderTable(results []Result) string {
	var b strings.Builder
	caught := 0
	fmt.Fprintf(&b, "%-26s %-7s %-38s %-10s %s\n", "BUG", "CAUGHT", "TRIGGER LABEL", "TIER", "NOTE")
	for _, r := range results {
		if r.Caught {
			caught++
		}
		label := r.Label
		if label == "" {
			label = "-"
		}
		note := r.Note
		if r.Caught != r.WantCaught {
			note = "EXPECTATION CHANGED: update calibration expectation"
		}
		fmt.Fprintf(&b, "%-26s %-7t %-38s %-10s %s\n", r.Bug, r.Caught, label, r.Tier, note)
	}
	fmt.Fprintf(&b, "\ndetected %d/%d seeded bugs (%.1f%%)\n", caught, len(results), 100*float64(caught)/float64(len(results)))
	return b.String()
}
