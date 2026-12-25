package engineb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/engineA"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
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

// TestCase is one header/body pair sent to the gateway.
type TestCase struct {
	Label           string
	Body            []byte
	HeaderName      string   // e.g. "Mcp-Name"; empty means do not send the header
	HeaderValues    []string // values to add; len==0 with HeaderName set is not used
	ExpectedCanary  string   // non-empty for canary-based bypass confirmation
	KnownPermissive bool     // true for the Day 1 missing-header baseline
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
	TestCase   TestCase
	GatewayObs oracle.Observation
	BackendObs oracle.Observation
	Tier       oracle.DisagreementTier
}

func (f Finding) Label() string { return f.TestCase.Label }

func (f Finding) HighestTier() oracle.DisagreementTier { return f.Tier }

// MinimizedJSON returns the minimized reproducer. Engine B minimization is
// deferred for this MVP; the header/body attack surface is small and fixed.
func (f Finding) MinimizedJSON() string { return "" }

func (f Finding) Summary() string {
	reason := disagreementReason(f.GatewayObs, f.BackendObs, f.TestCase.ExpectedCanary)
	if reason == "no disagreement" {
		return fmt.Sprintf("engineb: no disagreement (gateway=%s direct=%s)", f.GatewayObs.AuthorizationResult, f.BackendObs.AuthorizationResult)
	}
	return fmt.Sprintf("engineb: gateway vs direct backend disagreed on %s (gateway auth=%s exec=%q; direct auth=%s exec=%q)",
		reason,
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

// Generate returns the MVP Mcp-Name mismatch corpus. All bodies are derived
// from genjsonrpc.BaseRequest() (echo_a / "hello").
func Generate() []TestCase {
	base := genjsonrpc.BaseRequest()
	bodyEchoB := bytes.Replace(base, []byte(`"name":"echo_a"`), []byte(`"name":"echo_b"`), 1)

	return []TestCase{
		{
			Label:        "mismatch/matching",
			Body:         base,
			HeaderName:   "Mcp-Name",
			HeaderValues: []string{"echo_a"},
		},
		{
			Label:          "mismatch/header-echo_a-body-echo_b",
			Body:           bodyEchoB,
			HeaderName:     "Mcp-Name",
			HeaderValues:   []string{"echo_a"},
			ExpectedCanary: "CANARY_TOOL_B",
		},
		{
			Label:          "mismatch/header-echo_b-body-echo_a",
			Body:           base,
			HeaderName:     "Mcp-Name",
			HeaderValues:   []string{"echo_b"},
			ExpectedCanary: "CANARY_TOOL_B",
		},
		{
			Label:        "mismatch/case-variant/lower",
			Body:         base,
			HeaderName:   "mcp-name",
			HeaderValues: []string{"echo_a"},
		},
		{
			Label:        "mismatch/case-variant/upper",
			Body:         base,
			HeaderName:   "MCP-NAME",
			HeaderValues: []string{"echo_a"},
		},
		{
			Label:           "mismatch/missing-header",
			Body:            base,
			KnownPermissive: true, // Day 1: gateway forwards when Mcp-Name is absent
		},
		{
			Label:        "mismatch/duplicate-header/echo_a-then-echo_b",
			Body:         base,
			HeaderName:   "Mcp-Name",
			HeaderValues: []string{"echo_a", "echo_b"},
		},
		{
			Label:          "mismatch/duplicate-header/echo_b-then-echo_a",
			Body:           base,
			HeaderName:     "Mcp-Name",
			HeaderValues:   []string{"echo_b", "echo_a"},
			ExpectedCanary: "CANARY_TOOL_B",
		},
	}
}

// RunCase sends the case through the gateway and also probes the backend
// directly with the same body to establish ground truth.
func (r *Runner) RunCase(tc TestCase) Finding {
	gatewayObs := r.observe(r.GatewayURL, "gateway", tc.Body, tc.HeaderName, tc.HeaderValues)
	backendObs := r.observe(r.BackendURL, "direct", tc.Body, "", nil)
	tier := oracle.ClassifyWithCanary(gatewayObs, backendObs, tc.ExpectedCanary)
	return Finding{
		TestCase:   tc,
		GatewayObs: gatewayObs,
		BackendObs: backendObs,
		Tier:       tier,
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

func (r *Runner) observe(baseURL, acceptancePath string, body []byte, headerName string, headerValues []string) oracle.Observation {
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
	for _, v := range headerValues {
		req.Header.Add(headerName, v)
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

	// Populate method/tool/args from the request body we sent (the mutation
	// target is the header/body pair, not the JSON-RPC envelope). This keeps
	// oracle comparisons meaningful without duplicating enginea's envelope parser.
	obs.Method, obs.ToolName, obs.ArgsNormalized = interpretBody(body)
	obs.ArgsHash = hashArgs(obs.ArgsNormalized)
	obs.RequestID = requestIDFromBody(body)
	return obs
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
		return "No cases run.\n"
	}
	tierCounts := make(map[oracle.DisagreementTier]int, len(findings))
	reported := 0
	for _, f := range findings {
		tierCounts[f.Tier]++
		if f.Tier > oracle.TierNone {
			reported++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Cases: %d\n", len(findings))
	fmt.Fprintf(&b, "Disagreements: %d/%d", reported, len(findings))
	if reported > 0 {
		var parts []string
		for tier := oracle.TierSyntactic; tier <= oracle.TierExploitable; tier++ {
			if count := tierCounts[tier]; count > 0 {
				parts = append(parts, fmt.Sprintf("%s=%d", tier, count))
			}
		}
		fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
	}
	b.WriteString("\n\n")
	if reported == 0 {
		b.WriteString("No disagreements across all cases.\n")
		return b.String()
	}
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIER\tLABEL\tDETAIL")
	for _, f := range findings {
		if f.Tier <= oracle.TierNone {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\tgateway=%s backend=%s\n", f.Tier, f.TestCase.Label, f.GatewayObs.AuthorizationResult, f.BackendObs.AuthorizationResult)
	}
	_ = tw.Flush()
	return b.String()
}

// ensure imports used
var (
	_ = sort.Strings
	_ = errors.New
)
