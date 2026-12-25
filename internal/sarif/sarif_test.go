package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	enginea "github.com/alaa-ilehi/mcp-desync/internal/engineA"
	engineb "github.com/alaa-ilehi/mcp-desync/internal/engineB"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

type fakeFinding struct {
	label     string
	tier      oracle.DisagreementTier
	summary   string
	minimized string
}

func (f fakeFinding) Label() string                        { return f.label }
func (f fakeFinding) HighestTier() oracle.DisagreementTier { return f.tier }
func (f fakeFinding) Summary() string                      { return f.summary }
func (f fakeFinding) MinimizedJSON() string                { return f.minimized }

func TestToSARIF_FilteringAndMapping(t *testing.T) {
	findings := []Reportable{
		fakeFinding{label: "none-case", tier: oracle.TierNone, summary: "no disagreement"},
		fakeFinding{label: "syntactic-case", tier: oracle.TierSyntactic, summary: "acceptance path differed"},
		fakeFinding{label: "semantic-case", tier: oracle.TierSemantic, summary: "enginea: go-current vs python-current (execution-result)", minimized: `{"jsonrpc":"2.0","id":1}`},
		fakeFinding{label: "security-case", tier: oracle.TierSecurity, summary: "enginea: go-current vs python-current (authorization)"},
		fakeFinding{label: "exploitable-case", tier: oracle.TierExploitable, summary: "engineb: gateway allowed CANARY_TOOL_B"},
	}

	b := ToSARIF(findings)

	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("ToSARIF output is not valid JSON: %v\n%s", err, b)
	}
	if got["$schema"] != SchemaURI {
		t.Errorf("$schema = %v, want %v", got["$schema"], SchemaURI)
	}
	if got["version"] != SchemaVersion {
		t.Errorf("version = %v, want %v", got["version"], SchemaVersion)
	}

	var parsed logFile
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal typed SARIF: %v", err)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(parsed.Runs))
	}
	run := parsed.Runs[0]
	if run.Tool.Driver.Name != DriverName || run.Tool.Driver.Version != DriverVersion {
		t.Errorf("driver = %+v, want name=%s version=%s", run.Tool.Driver, DriverName, DriverVersion)
	}
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3 (syntactic/none omitted)", len(run.Results))
	}

	want := []struct {
		label string
		level string
		rule  string
	}{
		{label: "semantic-case", level: "note", rule: "mcp-desync/disagreement/semantic"},
		{label: "security-case", level: "warning", rule: "mcp-desync/disagreement/security"},
		{label: "exploitable-case", level: "error", rule: "mcp-desync/disagreement/exploitable"},
	}
	for i, w := range want {
		r := run.Results[i]
		if r.Level != w.level {
			t.Errorf("result[%d] level = %q, want %q", i, r.Level, w.level)
		}
		if r.RuleID != w.rule {
			t.Errorf("result[%d] ruleId = %q, want %q", i, r.RuleID, w.rule)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "finding/"+w.label {
			t.Errorf("result[%d] location = %+v, want finding/%s", i, r.Locations, w.label)
		}
		if !strings.Contains(r.Message.Text, w.label) {
			t.Errorf("result[%d] message missing label %q: %q", i, w.label, r.Message.Text)
		}
	}

	if !strings.Contains(run.Results[0].Message.Text, "Minimized reproducer:") || !strings.Contains(run.Results[0].Message.Text, `{"jsonrpc":"2.0","id":1}`) {
		t.Errorf("semantic result missing minimized reproducer: %q", run.Results[0].Message.Text)
	}
	if strings.Contains(run.Results[1].Message.Text, "Minimized reproducer:") {
		t.Errorf("security result should not include minimizer snippet: %q", run.Results[1].Message.Text)
	}
}

func TestEngineFindingsImplementReportable(t *testing.T) {
	min := `{"id":1}`
	var a Reportable = enginea.Finding{
		TestCase:  genjsonrpc.TestCase{Label: "case/method/title"},
		Tier:      oracle.TierSecurity,
		Minimized: &min,
		Observations: map[string]oracle.Observation{
			"go-current":     {AuthorizationResult: oracle.AuthDenied},
			"python-current": {AuthorizationResult: oracle.AuthAllowed},
		},
	}
	if a.Label() != "case/method/title" || a.HighestTier() != oracle.TierSecurity || a.MinimizedJSON() != min {
		t.Fatalf("enginea reportable mismatch: label=%q tier=%v min=%q", a.Label(), a.HighestTier(), a.MinimizedJSON())
	}
	if !strings.Contains(a.Summary(), "go-current") || !strings.Contains(a.Summary(), "authorization") {
		t.Fatalf("enginea summary missing disagreement context: %q", a.Summary())
	}

	var b Reportable = engineb.Finding{
		TestCase:   engineb.TestCase{Label: "mismatch/header-echo_a-body-echo_b"},
		Tier:       oracle.TierSemantic,
		GatewayObs: oracle.Observation{AcceptancePath: "gateway", AuthorizationResult: oracle.AuthDenied, ExecutionResult: "err"},
		BackendObs: oracle.Observation{AcceptancePath: "direct", AuthorizationResult: oracle.AuthAllowed, ExecutionResult: "CANARY_TOOL_B"},
	}
	if b.Label() != "mismatch/header-echo_a-body-echo_b" || b.HighestTier() != oracle.TierSemantic {
		t.Fatalf("engineb reportable mismatch: label=%q tier=%v", b.Label(), b.HighestTier())
	}
	if b.MinimizedJSON() != "" {
		t.Fatalf("engineb MinimizedJSON() = %q, want empty", b.MinimizedJSON())
	}
	if !strings.Contains(b.Summary(), "gateway") || !strings.Contains(b.Summary(), "direct") {
		t.Fatalf("engineb summary missing gateway/direct context: %q", b.Summary())
	}
}
