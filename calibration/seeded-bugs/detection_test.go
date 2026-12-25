package seededbugs

import (
	"strings"
	"testing"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// TestCorrectBaselineNeverDisagrees confirms the strict reference parser is
// deterministic across every generated case, so any disagreement reported in
// the table comes from a seeded variant alone.
func TestCorrectBaselineNeverDisagrees(t *testing.T) {
	for _, tc := range genjsonrpc.GenerateAll() {
		a := observation(CorrectBaseline, tc.Bytes)
		b := observation(CorrectBaseline, tc.Bytes)
		if tier := oracle.Classify(a, b); tier != oracle.TierNone {
			t.Errorf("baseline disagrees with itself on %q: tier=%v", tc.Label, tier)
		}
		if a.AuthorizationResult != oracle.AuthNotApplicable || a.ExecutionResult != "" {
			t.Errorf("baseline observation has auth=%q execution=%q, want n/a and empty",
				a.AuthorizationResult, a.ExecutionResult)
		}
	}
}

// TestSeededBugDetection runs the full detection matrix and asserts each
// variant matches its documented expectation for the specific genjsonrpc
// category that targets it. The plain-text table is logged for `go test -v`
// and is also available from cmd/report.
func TestSeededBugDetection(t *testing.T) {
	variants := Variants()
	if len(variants) < 10 {
		t.Fatalf("Variants() returned %d seeded bugs, want at least 10", len(variants))
	}

	results := Evaluate()
	if len(results) != len(variants) {
		t.Fatalf("Evaluate() returned %d rows, want %d", len(results), len(variants))
	}

	t.Logf("\n%s", RenderTable(results))

	caught := 0
	for i, row := range results {
		v := variants[i]
		if row.Bug != v.Name {
			t.Errorf("row %d bug = %q, want %q", i, row.Bug, v.Name)
		}
		if row.Caught != v.WantCaught {
			t.Errorf("%s: caught = %v, want %v (trigger %q; gap %q)",
				v.Name, row.Caught, v.WantCaught, row.Label, v.Gap)
			continue
		}
		if row.Caught && row.Tier < oracle.TierSemantic {
			t.Errorf("%s: Tier = %v, want at least semantic", v.Name, row.Tier)
		}
		if row.Caught {
			caught++
			if !strings.HasPrefix(row.Label, v.TargetPrefix) {
				t.Errorf("%s: trigger label %q does not match target prefix %q",
					v.Name, row.Label, v.TargetPrefix)
			}
		} else if row.Label != "" {
			t.Errorf("%s: unexpected trigger label %q for uncaught bug", v.Name, row.Label)
		}
	}

	// Pin the honest detection rate so generator improvements surface as a
	// deliberate expectation update rather than silently changing the table.
	if caught != 14 || len(results)-caught != 0 {
		t.Errorf("detection rate = %d/%d, want 14/14 (100%%) with no documented gaps", caught, len(results))
	}

	table := RenderTable(results)
	for _, want := range []string{
		"CaseInsensitiveMethod",
		"case/method/title",
		"TrailingDataIgnored",
		"malformed/trailing-data/garbage-byte",
		"UnicodeNormalizationBug",
		"unicode/fullwidth-digit/raw-argument-value",
		"detected 14/14 seeded bugs (100.0%)",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("detection table missing %q:\n%s", want, table)
		}
	}

	// Positive control: the exact Day 2 CVE-2026-27896 calibration body must
	// be caught by CaseInsensitiveMethod at TierSemantic or higher.
	for _, tc := range genjsonrpc.GenerateAll() {
		if tc.Label != "case/method/calibration-ascii-fold" {
			continue
		}
		tier := oracle.Classify(observation(CorrectBaseline, tc.Bytes), observation(CaseInsensitiveMethod, tc.Bytes))
		if tier < oracle.TierSemantic {
			t.Errorf("calibration-ascii-fold Tier = %v, want at least semantic", tier)
		}
	}
}
