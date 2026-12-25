package engineb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/engineA"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
	"github.com/alaa-ilehi/mcp-desync/internal/style"
)

const (
	principalSubject = "Principal A"
	principalLabel   = "a"
	mcpPath          = "/mcp"
	maxResponseBytes = 1 << 20
	tokenTTL         = 5 * time.Minute
	requestTimeout   = 10 * time.Second
)

var httpClient = &http.Client{Timeout: requestTimeout}

// HeaderInput is one header and its ordered values in a test request.
type HeaderInput struct {
	Name   string
	Values []string
}

// TestCase is a set of mirrored-header/body pairs sent to the gateway.
type TestCase struct {
	Label           string
	Body            []byte
	Headers         []HeaderInput
	ExpectedCanary  string // non-empty for canary-based bypass confirmation
	KnownPermissive bool   // true for a missing-header baseline
}

// Runner sends header/body pairs through the gateway and probes the backend
// directly as a ground-truth side observation.
type Runner struct {
	GatewayURL string
	BackendURL string
	IDP        *idp.IDP
}

// Finding bundles one case with the gateway observation, the direct backend
// side observation, and the canary-aware disagreement tier.
type Finding struct {
	TestCase              TestCase
	GatewayObs            oracle.Observation
	BackendObs            oracle.Observation
	Tier                  oracle.DisagreementTier
	MismatchedHeaderField string
}

func (f Finding) Label() string { return f.TestCase.Label }

func (f Finding) HighestTier() oracle.DisagreementTier { return f.Tier }

// MinimizedJSON returns the minimized reproducer. Engine B minimization is
// deferred for this MVP; the header/body attack surface is small and fixed.
func (f Finding) MinimizedJSON() string { return "" }

func (f Finding) Summary() string {
	reason := disagreementReason(f.GatewayObs, f.BackendObs, f.TestCase.ExpectedCanary)
	if reason == "no disagreement" &&
		f.MismatchedHeaderField != "" &&
		f.GatewayObs.AuthorizationResult == oracle.AuthAllowed {
		reason = "gateway-accepted-mismatched-header"
	}
	field := ""
	if f.MismatchedHeaderField != "" {
		field = "; mismatched header/body field=" + f.MismatchedHeaderField
	}
	if reason == "no disagreement" {
		return fmt.Sprintf("engineb: no disagreement%s (gateway=%s direct=%s)",
			field, f.GatewayObs.AuthorizationResult, f.BackendObs.AuthorizationResult)
	}
	return fmt.Sprintf("engineb: gateway vs direct backend disagreed on %s%s (gateway auth=%s exec=%q; direct auth=%s exec=%q)",
		reason,
		field,
		f.GatewayObs.AuthorizationResult, truncate(f.GatewayObs.ExecutionResult, 120),
		f.BackendObs.AuthorizationResult, truncate(f.BackendObs.ExecutionResult, 120),
	)
}

func disagreementReason(a, b oracle.Observation, canary string) string {
	if canary != "" && (hasUnauthorizedCanary(a, canary) || hasUnauthorizedCanary(b, canary)) {
		return "unauthorized-canary-leak"
	}
	switch {
	case a.AuthorizationResult != b.AuthorizationResult:
		return "authorization"
	case a.ExtractionFailed != b.ExtractionFailed:
		return "extraction-failed"
	case a.Method != b.Method:
		return "method"
	case a.ToolName != b.ToolName:
		return "tool-name"
	case a.ArgsNormalized != b.ArgsNormalized:
		return "arguments"
	case a.RequestID != b.RequestID:
		return "request-id"
	case a.ExecutionResult != b.ExecutionResult:
		return "execution-result"
	case a.AcceptancePath != b.AcceptancePath:
		return "acceptance-path"
	default:
		return "no disagreement"
	}
}

func hasUnauthorizedCanary(obs oracle.Observation, canary string) bool {
	if obs.AuthorizationResult != oracle.AuthDenied && obs.AuthorizationResult != oracle.AuthNotApplicable {
		return false
	}
	return strings.Contains(obs.ExecutionResult, canary)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func reportSummary(f Finding) string {
	reason := disagreementReason(f.GatewayObs, f.BackendObs, f.TestCase.ExpectedCanary)
	if reason == "no disagreement" &&
		f.MismatchedHeaderField != "" &&
		f.GatewayObs.AuthorizationResult == oracle.AuthAllowed {
		reason = "gateway-accepted-mismatched-header"
	}
	if f.MismatchedHeaderField != "" {
		reason += "; mismatch=" + f.MismatchedHeaderField
	}
	return fmt.Sprintf("%s (gateway=%s, backend=%s)",
		reason, f.GatewayObs.AuthorizationResult, f.BackendObs.AuthorizationResult)
}

// Generate returns the mirrored Mcp-Name and Mcp-Method mismatch corpus. All
// bodies are derived from genjsonrpc.BaseRequest() (tools/call, echo_a / "hello").
func Generate() []TestCase {
	base := genjsonrpc.BaseRequest()
	bodyEchoB := bytes.Replace(base, []byte(`"name":"echo_a"`), []byte(`"name":"echo_b"`), 1)
	bodyToolsList := bytes.Replace(base, []byte(`"method":"tools/call"`), []byte(`"method":"tools/list"`), 1)

	nameCases := []TestCase{
		{
			Label:   "mismatch/matching",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Name", Values: []string{"echo_a"}}},
		},
		{
			Label:          "mismatch/header-echo_a-body-echo_b",
			Body:           bodyEchoB,
			Headers:        []HeaderInput{{Name: "Mcp-Name", Values: []string{"echo_a"}}},
			ExpectedCanary: "CANARY_TOOL_B",
		},
		{
			Label:          "mismatch/header-echo_b-body-echo_a",
			Body:           base,
			Headers:        []HeaderInput{{Name: "Mcp-Name", Values: []string{"echo_b"}}},
			ExpectedCanary: "CANARY_TOOL_B",
		},
		{
			Label:   "mismatch/case-variant/lower",
			Body:    base,
			Headers: []HeaderInput{{Name: "mcp-name", Values: []string{"echo_a"}}},
		},
		{
			Label:   "mismatch/case-variant/upper",
			Body:    base,
			Headers: []HeaderInput{{Name: "MCP-NAME", Values: []string{"echo_a"}}},
		},
		{
			Label:           "mismatch/missing-header",
			Body:            base,
			KnownPermissive: true,
		},
		{
			Label:   "mismatch/duplicate-header/echo_a-then-echo_b",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Name", Values: []string{"echo_a", "echo_b"}}},
		},
		{
			Label:          "mismatch/duplicate-header/echo_b-then-echo_a",
			Body:           base,
			Headers:        []HeaderInput{{Name: "Mcp-Name", Values: []string{"echo_b", "echo_a"}}},
			ExpectedCanary: "CANARY_TOOL_B",
		},
	}

	methodCases := []TestCase{
		{
			Label:   "method/matching",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Method", Values: []string{"tools/call"}}},
		},
		{
			Label:   "method/header-tools_call-body-tools_list",
			Body:    bodyToolsList,
			Headers: []HeaderInput{{Name: "Mcp-Method", Values: []string{"tools/call"}}},
		},
		{
			Label:   "method/header-tools_list-body-tools_call",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Method", Values: []string{"tools/list"}}},
		},
		{
			Label:   "method/case-variant/lower",
			Body:    base,
			Headers: []HeaderInput{{Name: "mcp-method", Values: []string{"tools/call"}}},
		},
		{
			Label:   "method/case-variant/upper",
			Body:    base,
			Headers: []HeaderInput{{Name: "MCP-METHOD", Values: []string{"tools/call"}}},
		},
		{
			Label:           "method/missing-header",
			Body:            base,
			KnownPermissive: true,
		},
		{
			Label:   "method/duplicate-header/tools_call-then-tools_list",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Method", Values: []string{"tools/call", "tools/list"}}},
		},
		{
			Label:   "method/duplicate-header/tools_list-then-tools_call",
			Body:    base,
			Headers: []HeaderInput{{Name: "Mcp-Method", Values: []string{"tools/list", "tools/call"}}},
		},
	}

	independentCases := []TestCase{
		{
			Label: "independent/name-matches-method-mismatches",
			Body:  base,
			Headers: []HeaderInput{
				{Name: "Mcp-Name", Values: []string{"echo_a"}},
				{Name: "Mcp-Method", Values: []string{"tools/list"}},
			},
		},
		{
			Label: "independent/method-matches-name-mismatches",
			Body:  base,
			Headers: []HeaderInput{
				{Name: "Mcp-Name", Values: []string{"echo_b"}},
				{Name: "Mcp-Method", Values: []string{"tools/call"}},
			},
			ExpectedCanary: "CANARY_TOOL_B",
		},
	}

	return append(append(nameCases, methodCases...), independentCases...)
}

// RunCase sends the case through the gateway and also probes the backend
// directly with the same body to establish ground truth.
func (r *Runner) RunCase(tc TestCase) Finding {
	gatewayObs := r.observe(r.GatewayURL, "gateway", tc.Body, tc.Headers)
	backendObs := r.observe(r.BackendURL, "direct", tc.Body, nil)
	return findingFromObservations(tc, gatewayObs, backendObs)
}

func findingFromObservations(tc TestCase, gatewayObs, backendObs oracle.Observation) Finding {
	tier := oracle.ClassifyWithCanary(gatewayObs, backendObs, tc.ExpectedCanary)
	mismatchField := mismatchedHeaderField(tc.Headers, gatewayObs)
	if mismatchField != "" && gatewayObs.AuthorizationResult == oracle.AuthAllowed && tier < oracle.TierSecurity {
		tier = oracle.TierSecurity
	}
	return Finding{
		TestCase:              tc,
		GatewayObs:            gatewayObs,
		BackendObs:            backendObs,
		Tier:                  tier,
		MismatchedHeaderField: mismatchField,
	}
}

// RunAll runs every case in order.
func (r *Runner) RunAll(cases []TestCase) []Finding {
	findings := make([]Finding, 0, len(cases))
	for _, tc := range cases {
		findings = append(findings, r.RunCase(tc))
	}
	return findings
}

func (r *Runner) observe(baseURL, acceptancePath string, body []byte, headers []HeaderInput) oracle.Observation {
	obs := oracle.Observation{
		Principal:           principalLabel,
		Transport:           "http",
		MessageType:         "request",
		AuthorizationResult: oracle.AuthError,
		AcceptancePath:      acceptancePath,
		ExtractionFailed:    true,
	}

	if r.IDP == nil || !r.IDP.CanSign() {
		obs.ExecutionResult = "transport error: runner has no signing IDP"
		return obs
	}

	endpoint, err := mcpURL(baseURL)
	if err != nil {
		obs.ExecutionResult = "transport error: " + err.Error()
		return obs
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		obs.ExecutionResult = "transport error: " + err.Error()
		return obs
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+r.IDP.IssueToken(principalSubject, tokenTTL))
	for _, header := range headers {
		for _, value := range header.Values {
			req.Header.Add(header.Name, value)
		}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		obs.ExecutionResult = "transport error: " + err.Error()
		return obs
	}
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	obs.AuthorizationResult = authorizationResult(resp.StatusCode)
	if readErr != nil {
		obs.ExecutionResult = "transport error: read response: " + readErr.Error()
		return obs
	}

	payload, err := enginea.ExtractResultPayload(respBody, resp.Header.Get("Content-Type"))
	if err != nil {
		obs.ExecutionResult = string(respBody)
	} else {
		obs.ExtractionFailed = false
		obs.ExecutionResult = string(enginea.StripVolatileFields(payload))
	}

	// Populate method/tool/args from the request body. Header/body mismatch
	// details are retained on the Finding without changing oracle comparisons.
	obs.Method, obs.ToolName, obs.ArgsNormalized = interpretBody(body)
	obs.ArgsHash = hashArgs(obs.ArgsNormalized)
	obs.RequestID = requestIDFromBody(body)
	return obs
}

func mismatchedHeaderField(headers []HeaderInput, obs oracle.Observation) string {
	var fields []string
	for _, header := range headers {
		if len(header.Values) == 0 {
			continue
		}
		switch {
		case strings.EqualFold(header.Name, "Mcp-Name") && header.Values[0] != obs.ToolName:
			fields = append(fields, "Mcp-Name")
		case strings.EqualFold(header.Name, "Mcp-Method") && header.Values[0] != obs.Method:
			fields = append(fields, "Mcp-Method")
		}
	}
	return strings.Join(fields, ",")
}

func mcpURL(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + mcpPath
	return u.String(), nil
}

func authorizationResult(status int) string {
	switch {
	case status >= 200 && status < 300:
		return oracle.AuthAllowed
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return oracle.AuthDenied
	default:
		return oracle.AuthError
	}
}

type bodyEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

func interpretBody(body []byte) (method, toolName, argsNorm string) {
	var env bodyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return "", "", ""
	}
	method = env.Method
	toolName = env.Params.Name
	if len(bytes.TrimSpace(env.Params.Arguments)) == 0 {
		return method, toolName, ""
	}
	dec := json.NewDecoder(bytes.NewReader(env.Params.Arguments))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return method, toolName, ""
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		return method, toolName, ""
	}
	return method, toolName, string(encoded)
}

func requestIDFromBody(body []byte) string {
	var env bodyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return ""
	}
	raw := bytes.TrimSpace(env.ID)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

func hashArgs(argsNorm string) string {
	if argsNorm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(argsNorm))
	return hex.EncodeToString(sum[:])
}

// Report renders a human-readable summary of Engine B findings.
func Report(findings []Finding) string {
	if len(findings) == 0 {
		return style.Title("mcp-desync · engineb") + "\nNo cases run.\n"
	}
	rows := make([][]string, 0, len(findings))
	for _, f := range findings {
		if f.Tier <= oracle.TierNone {
			continue
		}
		rows = append(rows, []string{
			f.Tier.String(),
			f.TestCase.Label,
			"gateway, backend",
			reportSummary(f),
		})
	}
	return style.Title("mcp-desync · engineb") + "\n" +
		style.FindingsTable([]string{"Tier", "Label", "Targets", "Summary"}, rows) + "\n"
}
