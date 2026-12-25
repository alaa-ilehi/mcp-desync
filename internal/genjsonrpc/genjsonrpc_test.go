package genjsonrpc

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestBaseRequest(t *testing.T) {
	base := BaseRequest()
	if !json.Valid(base) {
		t.Fatalf("BaseRequest() is not valid JSON: %q", base)
	}

	var req struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  struct {
			Name      string `json:"name"`
			Arguments struct {
				Text string `json:"text"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(base, &req); err != nil {
		t.Fatalf("unmarshal BaseRequest(): %v", err)
	}
	if req.JSONRPC != "2.0" {
		t.Errorf("jsonrpc = %q, want %q", req.JSONRPC, "2.0")
	}
	if req.ID != 1 {
		t.Errorf("id = %d, want 1", req.ID)
	}
	if req.Method != "tools/call" {
		t.Errorf("method = %q, want %q", req.Method, "tools/call")
	}
	if req.Params.Name != "echo_a" {
		t.Errorf("params.name = %q, want %q", req.Params.Name, "echo_a")
	}
	if req.Params.Arguments.Text != "hello" {
		t.Errorf("params.arguments.text = %q, want %q", req.Params.Arguments.Text, "hello")
	}
}

func TestGenerateAll(t *testing.T) {
	cases := GenerateAll()
	if len(cases) < 25 {
		t.Fatalf("GenerateAll() produced %d cases, want at least 25", len(cases))
	}

	labels := make(map[string]struct{}, len(cases))
	payloads := make(map[string]string, len(cases))
	counts := make(map[string]int)

	for _, tc := range cases {
		if tc.Label == "" {
			t.Error("generated case has an empty label")
			continue
		}
		if len(tc.Bytes) == 0 {
			t.Errorf("case %q has empty bytes", tc.Label)
		}
		if tc.ExpectedCanary != "" {
			t.Errorf("case %q has ExpectedCanary %q, want empty", tc.Label, tc.ExpectedCanary)
		}
		if _, exists := labels[tc.Label]; exists {
			t.Errorf("duplicate label %q", tc.Label)
		}
		labels[tc.Label] = struct{}{}

		if other, exists := payloads[string(tc.Bytes)]; exists {
			t.Errorf("cases %q and %q have identical bytes", other, tc.Label)
		}
		payloads[string(tc.Bytes)] = tc.Label

		prefix, _, _ := strings.Cut(tc.Label, "/")
		counts[prefix]++
	}

	minimums := map[string]int{
		"duplicate-key": 4,
		"case":          6,
		"unicode":       9,
		"numeric-id":    5,
		"batch":         3,
		"malformed":     6,
	}
	for prefix, want := range minimums {
		if got := counts[prefix]; got < want {
			t.Errorf("strategy %q produced %d cases, want at least %d", prefix, got, want)
		}
	}
}

func TestGeneratedJSONValidity(t *testing.T) {
	for _, tc := range GenerateAll() {
		wantValid := !strings.HasPrefix(tc.Label, "malformed/") && tc.Label != labelBatchValidPlusMalformed
		if got := json.Valid(tc.Bytes); got != wantValid {
			t.Errorf("json.Valid(%q) = %v, want %v; bytes=%q", tc.Label, got, wantValid, tc.Bytes)
		}
	}
}

func TestUnicodeConfusableTargets(t *testing.T) {
	cases := casesByLabel(UnicodeConfusable(BaseRequest()))

	checks := []struct {
		label     string
		substring string
	}{
		{"unicode/long-s/raw-params", "paramſ"},
		{"unicode/long-s/escaped-params", `param\u017f`},
		{"unicode/long-s/raw-arguments", "argumentſ"},
		{"unicode/long-s/escaped-arguments", `argument\u017f`},
		// U+212A cases are decoder-level controls, not real tools/call fields.
		{"unicode/kelvin/decoder-only-raw", "Key"},
		{"unicode/kelvin/decoder-only-escaped", `\u212Aey`},
		// Full-width digits target a different normalization bug class than ſ/K.
		{"unicode/fullwidth-digit/raw-argument-value", "hell\uFF10"},
		{"unicode/fullwidth-digit/raw-argument-key", "text\uFF11"},
	}
	for _, check := range checks {
		tc, ok := cases[check.label]
		if !ok {
			t.Errorf("missing Unicode case %q", check.label)
			continue
		}
		if !bytes.Contains(tc.Bytes, []byte(check.substring)) {
			t.Errorf("case %q does not contain %q: %q", check.label, check.substring, tc.Bytes)
		}
	}
}

func TestCalibrationAlignment(t *testing.T) {
	path := filepath.Join("..", "..", "calibration", "go-cve-2026-27896", "calibration_test.go")
	calibration := calibrationConstants(t, path, "bodyASCIICase", "bodyUnicodeRaw")
	cases := casesByLabel(GenerateAll())

	checks := []struct {
		label    string
		constant string
	}{
		{labelCaseCalibrationASCII, "bodyASCIICase"},
		{labelUnicodeCalibrationRaw, "bodyUnicodeRaw"},
	}
	for _, check := range checks {
		tc, ok := cases[check.label]
		if !ok {
			t.Fatalf("missing generated calibration case %q", check.label)
		}
		want := []byte(calibration[check.constant])
		if !bytes.Equal(tc.Bytes, want) {
			t.Errorf("%s is not byte-identical to calibration %s:\n got: %q\nwant: %q",
				check.label, check.constant, tc.Bytes, want)
		}
	}
}

func casesByLabel(cases []TestCase) map[string]TestCase {
	byLabel := make(map[string]TestCase, len(cases))
	for _, tc := range cases {
		byLabel[tc.Label] = tc
	}
	return byLabel
}

func calibrationConstants(t *testing.T, path string, names ...string) map[string]string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse calibration source %s: %v", path, err)
	}

	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}

	found := make(map[string]string, len(names))
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			valueSpec, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range valueSpec.Names {
				if !wanted[name.Name] || i >= len(valueSpec.Values) {
					continue
				}
				lit, ok := valueSpec.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("calibration constant %s is not a string literal", name.Name)
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquote calibration constant %s: %v", name.Name, err)
				}
				found[name.Name] = value
			}
		}
	}

	for _, name := range names {
		if _, ok := found[name]; !ok {
			t.Fatalf("calibration constant %s not found in %s", name, path)
		}
	}
	return found
}
