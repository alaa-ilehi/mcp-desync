package engineb

import (
	"strings"
	"testing"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

func TestGenerateMirroredHeaderCases(t *testing.T) {
	cases := Generate()
	if len(cases) != 18 {
		t.Fatalf("Generate() returned %d cases, want 18", len(cases))
	}

	byLabel := make(map[string]TestCase, len(cases))
	for _, tc := range cases {
		if _, exists := byLabel[tc.Label]; exists {
			t.Fatalf("Generate() returned duplicate label %q", tc.Label)
		}
		byLabel[tc.Label] = tc
	}

	for _, label := range []string{
		"method/matching",
		"method/header-tools_call-body-tools_list",
		"method/header-tools_list-body-tools_call",
		"method/case-variant/lower",
		"method/case-variant/upper",
		"method/missing-header",
		"method/duplicate-header/tools_call-then-tools_list",
		"method/duplicate-header/tools_list-then-tools_call",
		"independent/name-matches-method-mismatches",
		"independent/method-matches-name-mismatches",
	} {
		if _, exists := byLabel[label]; !exists {
			t.Errorf("Generate() missing case %q", label)
		}
	}

	baseMethod, baseName, _ := interpretBody(genjsonrpc.BaseRequest())
	for _, tt := range []struct {
		label string
		want  string
	}{
		{"independent/name-matches-method-mismatches", "Mcp-Method"},
		{"independent/method-matches-name-mismatches", "Mcp-Name"},
	} {
		tc := byLabel[tt.label]
		if len(tc.Headers) != 2 {
			t.Errorf("%s has %d headers, want both mirrored headers", tt.label, len(tc.Headers))
			continue
		}
		obs := oracle.Observation{Method: baseMethod, ToolName: baseName}
		if got := mismatchedHeaderField(tc.Headers, obs); got != tt.want {
			t.Errorf("%s mismatch field = %q, want %q", tt.label, got, tt.want)
		}
	}
}

func TestAcceptedMirroredHeaderMismatchIsReported(t *testing.T) {
	cases := make(map[string]TestCase)
	for _, tc := range Generate() {
		cases[tc.Label] = tc
	}

	obs := oracle.Observation{
		Method:              "tools/call",
		ToolName:            "echo_a",
		AuthorizationResult: oracle.AuthAllowed,
		ExecutionResult:     "same response",
	}
	for _, tt := range []struct {
		label string
		field string
	}{
		{"independent/name-matches-method-mismatches", "Mcp-Method"},
		{"independent/method-matches-name-mismatches", "Mcp-Name"},
	} {
		finding := findingFromObservations(cases[tt.label], obs, obs)
		if finding.Tier != oracle.TierSecurity {
			t.Errorf("%s accepted mismatch Tier = %s, want security", tt.label, finding.Tier)
		}
		if finding.MismatchedHeaderField != tt.field {
			t.Errorf("%s mismatch field = %q, want %q", tt.label, finding.MismatchedHeaderField, tt.field)
		}
		if !strings.Contains(finding.Summary(), "mismatched header/body field="+tt.field) {
			t.Errorf("%s summary does not identify mismatch field: %q", tt.label, finding.Summary())
		}
	}
}

func TestReportSummaryOmitsExecutionPayloads(t *testing.T) {
	finding := Finding{
		GatewayObs: oracle.Observation{
			AuthorizationResult: oracle.AuthError,
			ExecutionResult:     strings.Repeat("gateway-payload", 100),
		},
		BackendObs: oracle.Observation{
			AuthorizationResult: oracle.AuthAllowed,
			ExecutionResult:     strings.Repeat("backend-payload", 100),
		},
		MismatchedHeaderField: "Mcp-Method",
	}

	got := reportSummary(finding)
	if want := "authorization; mismatch=Mcp-Method (gateway=error, backend=allowed)"; got != want {
		t.Fatalf("reportSummary() = %q, want %q", got, want)
	}
	if strings.Contains(got, "payload") {
		t.Errorf("reportSummary() includes execution payload: %q", got)
	}
}
