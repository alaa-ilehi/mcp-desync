package enginea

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
	reasonLimit      = 300
)

// ErrTokenRejected indicates that a target answered with HTTP 401 or 403 for a
// token minted by the Runner's IDP. It usually means the target was started
// without the matching MCP_IDP_PUBLIC_KEY.
var ErrTokenRejected = errors.New("enginea: target rejected the IDP token")

var httpClient = &http.Client{Timeout: requestTimeout}

// Runner sends generated messages to the configured reference targets.
type Runner struct {
	Targets map[string]string // name -> base URL, e.g. "http://127.0.0.1:8081"
	IDP     *idp.IDP
}

// Finding bundles one generated case with every target observation and the
// highest pairwise disagreement tier seen across those targets.
type Finding struct {
	TestCase     genjsonrpc.TestCase
	Observations map[string]oracle.Observation
	Tier         oracle.DisagreementTier
}

// RunCase sends the raw case bytes to every target and returns one observation
// per target. Transport failures are recorded as observations rather than
// returned as errors, so a single unreachable target does not abort a run.
func (r *Runner) RunCase(tc genjsonrpc.TestCase) map[string]oracle.Observation {
	observations := make(map[string]oracle.Observation, len(r.Targets))
	for _, name := range sortedKeys(r.Targets) {
		observations[name] = r.observe(r.Targets[name], tc.Bytes)
	}
	return observations
}

// RunAll runs every case and records the highest disagreement tier across all
// target pairs for that case.
func (r *Runner) RunAll(cases []genjsonrpc.TestCase) []Finding {
	findings := make([]Finding, 0, len(cases))
	for _, tc := range cases {
		observations := r.RunCase(tc)
		findings = append(findings, Finding{
			TestCase:     tc,
			Observations: observations,
			Tier:         highestTier(tc, observations),
		})
	}
	return findings
}

// Probe checks that a target is reachable and accepts a token from the Runner's
// IDP. It sends the canonical valid request, so a success means the target is
// ready for Engine A rather than merely listening.
func (r *Runner) Probe(target string) error {
	baseURL, ok := r.Targets[target]
	if !ok {
		return fmt.Errorf("enginea: unknown target %q", target)
	}
	if r.IDP == nil || !r.IDP.CanSign() {
		return errors.New("enginea: runner IDP cannot sign tokens")
	}

	endpoint, err := mcpURL(baseURL)
	if err != nil {
		return fmt.Errorf("target %s: %w", target, err)
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(genjsonrpc.BaseRequest()))
	if err != nil {
		return fmt.Errorf("target %s: %w", target, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+r.IDP.IssueToken(principalSubject, tokenTTL))

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("target %s at %s is not responding: %w", target, endpoint, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: target %s at %s returned HTTP %d: %s",
			ErrTokenRejected, target, endpoint, resp.StatusCode, truncated(string(body)))
	default:
		return fmt.Errorf("target %s at %s returned HTTP %d: %s",
			target, endpoint, resp.StatusCode, truncated(string(body)))
	}
}

// Report renders a human-readable summary. Only findings above TierNone produce
// rows; the summary still reports the total number of cases and targets.
func Report(findings []Finding) string {
	if len(findings) == 0 {
		return "No cases run.\n"
	}

	targetNames := sortedKeys(findings[0].Observations)
	tierCounts := make(map[oracle.DisagreementTier]int, len(findings))
	reported := 0
	for _, finding := range findings {
		tierCounts[finding.Tier]++
		if finding.Tier > oracle.TierNone {
			reported++
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Cases: %d  Targets: %s\n", len(findings), strings.Join(targetNames, ", "))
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
	fmt.Fprintln(tw, "TIER\tLABEL\tTARGETS / REASON")
	for _, finding := range findings {
		if finding.Tier <= oracle.TierNone {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n",
			finding.Tier, finding.TestCase.Label, strings.Join(disagreeingPairs(finding), "; "))
	}
	_ = tw.Flush()

	return b.String()
}

func (r *Runner) observe(baseURL string, body []byte) oracle.Observation {
	obs := oracle.Observation{
		Principal:           principalLabel,
		Transport:           "http",
		MessageType:         "request",
		AuthorizationResult: oracle.AuthError,
		AcceptancePath:      "http",
	}

	if r.IDP == nil {
		obs.ExecutionResult = "transport error: runner has no IDP"
		return obs
	}
	if !r.IDP.CanSign() {
		obs.ExecutionResult = "transport error: runner IDP cannot sign tokens"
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

	resp, err := httpClient.Do(req)
	if err != nil {
		obs.ExecutionResult = "transport error: " + err.Error()
		return obs
	}
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	obs.AuthorizationResult = authorizationResult(resp.StatusCode)
	obs.ExecutionResult = normalizeExecutionResult(resp.Header.Get("Content-Type"), respBody)
	if readErr != nil {
		obs.ExecutionResult = "transport error: read response: " + readErr.Error()
		return obs
	}

	envelopes := decodeEnvelopes(resp.Header.Get("Content-Type"), respBody)
	obs.RequestID = requestID(envelopes)
	obs.Method, obs.ToolName, obs.ArgsNormalized = interpretEnvelopes(envelopes)
	obs.ArgsHash = hashArgs(obs.ArgsNormalized)

	return obs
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

func highestTier(tc genjsonrpc.TestCase, observations map[string]oracle.Observation) oracle.DisagreementTier {
	names := sortedKeys(observations)
	highest := oracle.TierNone
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			tier := classify(tc, observations[names[i]], observations[names[j]])
			if tier > highest {
				highest = tier
			}
		}
	}
	return highest
}

func classify(tc genjsonrpc.TestCase, a, b oracle.Observation) oracle.DisagreementTier {
	if tc.ExpectedCanary != "" {
		return oracle.ClassifyWithCanary(a, b, tc.ExpectedCanary)
	}
	return oracle.Classify(a, b)
}

func disagreeingPairs(finding Finding) []string {
	names := sortedKeys(finding.Observations)
	var pairs []string
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			a := finding.Observations[names[i]]
			b := finding.Observations[names[j]]
			if classify(finding.TestCase, a, b) != finding.Tier {
				continue
			}
			pairs = append(pairs, fmt.Sprintf("%s vs %s (%s)", names[i], names[j], firstDifference(a, b)))
		}
	}
	if len(pairs) == 0 {
		pairs = append(pairs, "unknown pair")
	}
	return pairs
}

func firstDifference(a, b oracle.Observation) string {
	switch {
	case a.AuthorizationResult != b.AuthorizationResult:
		return "authorization"
	case a.Method != b.Method:
		return "method"
	case a.ToolName != b.ToolName:
		return "tool"
	case a.ArgsNormalized != b.ArgsNormalized:
		return "arguments"
	case a.RequestID != b.RequestID:
		return "request-id"
	case a.ExecutionResult != b.ExecutionResult:
		return "execution-result"
	case a.AcceptancePath != b.AcceptancePath:
		return "acceptance-path"
	case a.Principal != b.Principal:
		return "principal"
	case a.SessionID != b.SessionID:
		return "session"
	case a.Transport != b.Transport:
		return "transport"
	case a.MessageType != b.MessageType:
		return "message-type"
	case a.ArgsHash != b.ArgsHash:
		return "args-hash"
	default:
		return "unknown"
	}
}

type rpcEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
}

func decodeEnvelopes(contentType string, body []byte) []rpcEnvelope {
	payloads := [][]byte{body}
	if strings.HasPrefix(strings.ToLower(contentType), "text/event-stream") {
		payloads = sseData(body)
	}

	var envelopes []rpcEnvelope
	for _, payload := range payloads {
		envelopes = append(envelopes, parseEnvelopePayload(payload)...)
	}
	return envelopes
}

func sseData(body []byte) [][]byte {
	var payloads [][]byte
	var event []string

	flush := func() {
		if len(event) == 0 {
			return
		}
		data := strings.TrimSpace(strings.Join(event, "\n"))
		event = nil
		if data == "" {
			return
		}
		payloads = append(payloads, []byte(data))
	}

	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // SSE comment
		}

		field, value, found := strings.Cut(line, ":")
		if !found {
			field, value = line, ""
		}
		if field != "data" {
			continue // event, id, retry, or an unknown field
		}
		event = append(event, strings.TrimPrefix(value, " "))
	}
	flush()

	if len(payloads) == 0 {
		return [][]byte{body}
	}
	return payloads
}

// normalizeExecutionResult converts a response body into a canonical form for
// cross-target comparison. It removes transport framing (SSE fields, event
// boundaries) and SDK serialization noise while preserving every semantic
// field: JSON object keys are sorted, RPC batch responses are ordered by
// content, _meta.serverInfo is dropped, a false isError is treated as the
// default, and JSON embedded in a tool's text content is canonicalized.
//
// Bodies that are not valid JSON, including malformed server responses, fall
// back to their trimmed raw text so normalization never invents an outcome.
func normalizeExecutionResult(contentType string, body []byte) string {
	payloads := [][]byte{body}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream") {
		payloads = sseData(body)
	}

	normalized := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		value, ok := decodeJSONValue(payload)
		if !ok {
			return strings.TrimSpace(string(body))
		}

		value = normalizeJSONValue(value, false)
		value = sortJSONRPCBatch(value)

		encoded, err := json.Marshal(value)
		if err != nil {
			return strings.TrimSpace(string(body))
		}
		normalized = append(normalized, string(encoded))
	}

	if len(normalized) == 0 {
		return strings.TrimSpace(string(body))
	}
	return strings.Join(normalized, "\n")
}

// decodeJSONValue parses exactly one JSON value while preserving numeric
// literals so normalization does not round IDs or tool values through float64.
func decodeJSONValue(payload []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}

	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}

func normalizeJSONValue(value any, inMeta bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			if inMeta && isVolatileMetaKey(key) {
				continue
			}
			out[key] = normalizeJSONValue(child, inMeta || key == "_meta")
		}

		if _, isRPCEnvelope := v["jsonrpc"]; isRPCEnvelope {
			if result, ok := out["result"].(map[string]any); ok {
				normalizeToolResult(result)
			}
		}
		return out

	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = normalizeJSONValue(child, false)
		}
		return out

	default:
		return v
	}
}

// isVolatileMetaKey reports whether a _meta entry describes the server
// implementation rather than the request/response semantics. serverInfo is the
// canonical example: it differs between the Go and Python SDKs by design.
func isVolatileMetaKey(key string) bool {
	return key == "serverInfo" || strings.HasSuffix(key, "/serverInfo")
}

// normalizeToolResult removes SDK-default shape noise from a JSON-RPC result:
// isError=false is the default and is omitted by some SDKs, and text content
// often embeds JSON whose key order or indentation is SDK-specific.
func normalizeToolResult(result map[string]any) {
	if isError, ok := result["isError"].(bool); ok && !isError {
		delete(result, "isError")
	}

	content, ok := result["content"].([]any)
	if !ok {
		return
	}
	for _, item := range content {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if kind, _ := entry["type"].(string); kind != "text" {
			continue
		}
		text, ok := entry["text"].(string)
		if !ok {
			continue
		}
		if canonical, ok := normalizeEmbeddedJSON(text); ok {
			entry["text"] = canonical
		}
	}
}

func normalizeEmbeddedJSON(text string) (string, bool) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return "", false
	}

	value, ok := decodeJSONValue([]byte(trimmed))
	if !ok {
		return "", false
	}
	encoded, err := json.Marshal(normalizeJSONValue(value, false))
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

// sortJSONRPCBatch orders JSON-RPC batch responses by their content because the
// protocol does not require a particular response order.
func sortJSONRPCBatch(value any) any {
	items, ok := value.([]any)
	if !ok || !isJSONRPCBatch(items) {
		return value
	}

	sort.SliceStable(items, func(i, j int) bool {
		return encodeJSON(items[i]) < encodeJSON(items[j])
	})
	return items
}

func isJSONRPCBatch(items []any) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		envelope, ok := item.(map[string]any)
		if !ok {
			return false
		}
		if _, ok := envelope["jsonrpc"]; !ok {
			return false
		}
	}
	return true
}

func encodeJSON(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func parseEnvelopePayload(payload []byte) []rpcEnvelope {
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 {
		return nil
	}

	if payload[0] == '[' {
		var batch []rpcEnvelope
		if err := json.Unmarshal(payload, &batch); err != nil {
			return nil
		}
		return batch
	}

	var single rpcEnvelope
	if err := json.Unmarshal(payload, &single); err != nil {
		return nil
	}
	return []rpcEnvelope{single}
}

func requestID(envelopes []rpcEnvelope) string {
	ids := make([]string, 0, len(envelopes))
	for _, envelope := range envelopes {
		raw := bytes.TrimSpace(envelope.ID)
		if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
			continue
		}
		ids = append(ids, string(raw))
	}
	return strings.Join(ids, ",")
}

// interpretEnvelopes extracts the request tuple only when a server explicitly
// echoes it back. The reference echo targets return a result without echoing
// method/name/arguments, so those fields stay empty rather than being guessed
// from the request Engine A sent.
func interpretEnvelopes(envelopes []rpcEnvelope) (method, tool, args string) {
	for _, envelope := range envelopes {
		result := bytes.TrimSpace(envelope.Result)
		if len(result) == 0 || bytes.Equal(result, []byte("null")) {
			continue
		}

		var obj map[string]json.RawMessage
		if err := json.Unmarshal(result, &obj); err != nil {
			continue
		}

		if method == "" {
			method = jsonString(obj["method"])
		}
		if tool == "" {
			tool = jsonString(obj["tool"])
		}
		if tool == "" {
			tool = jsonString(obj["name"])
		}
		if args == "" {
			args = canonicalJSON(obj["arguments"])
		}
		if args == "" {
			args = canonicalJSON(obj["args"])
		}

		if params, ok := obj["params"]; ok {
			paramTool, paramArgs := interpretParams(params)
			if tool == "" {
				tool = paramTool
			}
			if args == "" {
				args = paramArgs
			}
		}

		if request, ok := obj["request"]; ok {
			requestMethod, requestTool, requestArgs := interpretRequest(request)
			if method == "" {
				method = requestMethod
			}
			if tool == "" {
				tool = requestTool
			}
			if args == "" {
				args = requestArgs
			}
		}
	}
	return method, tool, args
}

func interpretRequest(raw json.RawMessage) (method, tool, args string) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", "", ""
	}

	method = jsonString(obj["method"])
	if params, ok := obj["params"]; ok {
		tool, args = interpretParams(params)
	}
	return method, tool, args
}

func interpretParams(raw json.RawMessage) (tool, args string) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", ""
	}

	tool = jsonString(obj["name"])
	if tool == "" {
		tool = jsonString(obj["tool"])
	}
	args = canonicalJSON(obj["arguments"])
	if args == "" {
		args = canonicalJSON(obj["args"])
	}
	return tool, args
}

func jsonString(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}

	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func canonicalJSON(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}

	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func hashArgs(args string) string {
	if args == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(args))
	return hex.EncodeToString(sum[:])
}

func mcpURL(base string) (string, error) {
	base = strings.TrimSpace(base)
	if base == "" {
		return "", errors.New("empty target URL")
	}

	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse target URL %q: %w", base, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("target URL %q must include scheme and host", base)
	}

	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, mcpPath) {
		path += mcpPath
	}
	u.Path = path

	return u.String(), nil
}

func truncated(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= reasonLimit {
		return s
	}
	return s[:reasonLimit] + "..."
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
