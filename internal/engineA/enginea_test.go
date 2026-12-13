package enginea

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

func TestRunCaseSendsRawBytesAndToken(t *testing.T) {
	provider := idp.New()
	const response = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"hello"}}}`
	const normalized = `{"id":1,"jsonrpc":"2.0","result":{"structuredContent":{"text":"hello"}}}`

	fake := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", response
	})
	runner := &Runner{
		Targets: map[string]string{"go-current": fake.URL},
		IDP:     provider,
	}
	tc := genjsonrpc.TestCase{Label: "test/raw-bytes", Bytes: genjsonrpc.BaseRequest()}

	observations := runner.RunCase(tc)
	observation, ok := observations["go-current"]
	if !ok {
		t.Fatal("RunCase() did not return an observation for go-current")
	}

	body, auth := fake.request(t, 0)
	if !bytes.Equal(body, tc.Bytes) {
		t.Errorf("sent body = %q, want %q", body, tc.Bytes)
	}
	if !validBearer(provider, auth) {
		t.Errorf("Authorization header %q does not verify", auth)
	}

	header := fake.header(t, 0)
	if got := header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got, want := header.Get("Accept"), "application/json, text/event-stream"; got != want {
		t.Errorf("Accept = %q, want %q", got, want)
	}
	for _, name := range []string{"MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		if got := header.Get(name); got != "" {
			t.Errorf("Engine A sent %s = %q, want it omitted (Engine B scope)", name, got)
		}
	}

	if observation.AuthorizationResult != oracle.AuthAllowed {
		t.Errorf("AuthorizationResult = %q, want %q", observation.AuthorizationResult, oracle.AuthAllowed)
	}
	if observation.ExecutionResult != normalized {
		t.Errorf("ExecutionResult = %q, want normalized response %q", observation.ExecutionResult, normalized)
	}
	if observation.RequestID != "1" {
		t.Errorf("RequestID = %q, want 1", observation.RequestID)
	}
	if observation.Principal != "a" || observation.Transport != "http" ||
		observation.MessageType != "request" || observation.AcceptancePath != "http" {
		t.Errorf("unexpected observation metadata: %+v", observation)
	}
}

func TestRunCaseAuthorizationMapping(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   string
	}{
		{name: "ok", status: http.StatusOK, want: oracle.AuthAllowed},
		{name: "created", status: http.StatusCreated, want: oracle.AuthAllowed},
		{name: "no content", status: http.StatusNoContent, want: oracle.AuthAllowed},
		{name: "unauthorized", status: http.StatusUnauthorized, want: oracle.AuthDenied},
		{name: "forbidden", status: http.StatusForbidden, want: oracle.AuthDenied},
		{name: "bad request", status: http.StatusBadRequest, want: oracle.AuthError},
		{name: "server error", status: http.StatusInternalServerError, want: oracle.AuthError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := idp.New()
			fake := newFakeTarget(t, provider, func([]byte) (int, string, string) {
				return tt.status, "application/json", `{"jsonrpc":"2.0","id":1}`
			})
			runner := &Runner{Targets: map[string]string{"target": fake.URL}, IDP: provider}

			observation := runner.RunCase(genjsonrpc.TestCase{Bytes: genjsonrpc.BaseRequest()})["target"]
			if observation.AuthorizationResult != tt.want {
				t.Errorf("status %d: AuthorizationResult = %q, want %q",
					tt.status, observation.AuthorizationResult, tt.want)
			}
		})
	}
}

func TestRunCaseTransportError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	baseURL := server.URL
	server.Close()

	runner := &Runner{Targets: map[string]string{"target": baseURL}, IDP: idp.New()}
	observation := runner.RunCase(genjsonrpc.TestCase{Bytes: genjsonrpc.BaseRequest()})["target"]

	if observation.AuthorizationResult != oracle.AuthError {
		t.Errorf("AuthorizationResult = %q, want %q", observation.AuthorizationResult, oracle.AuthError)
	}
	if !strings.HasPrefix(observation.ExecutionResult, "transport error:") {
		t.Errorf("ExecutionResult = %q, want a transport error", observation.ExecutionResult)
	}
}

func TestRunCaseRequiresSigningIDP(t *testing.T) {
	tests := []struct {
		name string
		idp  *idp.IDP
		want string
	}{
		{name: "nil IDP", idp: nil, want: "no IDP"},
		{name: "verify-only IDP", idp: mustVerifier(t), want: "cannot sign"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := &Runner{
				Targets: map[string]string{"target": "http://127.0.0.1:1"},
				IDP:     tt.idp,
			}
			observation := runner.RunCase(genjsonrpc.TestCase{Bytes: genjsonrpc.BaseRequest()})["target"]
			if observation.AuthorizationResult != oracle.AuthError {
				t.Errorf("AuthorizationResult = %q, want %q", observation.AuthorizationResult, oracle.AuthError)
			}
			if !strings.Contains(observation.ExecutionResult, tt.want) {
				t.Errorf("ExecutionResult = %q, want it to contain %q", observation.ExecutionResult, tt.want)
			}
		})
	}
}

func TestRunCaseParsesSSE(t *testing.T) {
	provider := idp.New()
	const payload = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"structuredContent\":{\"text\":\"hello\"}}}\n\n"

	fake := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "text/event-stream; charset=utf-8", payload
	})
	runner := &Runner{Targets: map[string]string{"go-current": fake.URL}, IDP: provider}

	observation := runner.RunCase(genjsonrpc.TestCase{Bytes: genjsonrpc.BaseRequest()})["go-current"]
	if observation.RequestID != "1" {
		t.Errorf("RequestID = %q, want 1", observation.RequestID)
	}
	const want = `{"id":1,"jsonrpc":"2.0","result":{"structuredContent":{"text":"hello"}}}`
	if observation.ExecutionResult != want {
		t.Errorf("ExecutionResult = %q, want normalized SSE payload %q", observation.ExecutionResult, want)
	}
}

func TestNormalizeExecutionResult(t *testing.T) {
	const want = `{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"{\"handled_by\":\"principal_a_path\",\"text\":\"hello\"}","type":"text"}],"structuredContent":{"handled_by":"principal_a_path","text":"hello"}}}`

	tests := []struct {
		name        string
		contentType string
		body        string
		want        string
	}{
		{
			name:        "SSE framing stripped",
			contentType: "text/event-stream; charset=utf-8",
			body:        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
			want:        `{"id":1,"jsonrpc":"2.0","result":{"content":[]}}`,
		},
		{
			name:        "multi-line SSE data joined",
			contentType: "text/event-stream",
			body:        "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n",
			want:        `{"id":1,"jsonrpc":"2.0","result":{}}`,
		},
		{
			name:        "JSON keys sorted",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","result":{"b":1,"a":2},"id":1}`,
			want:        `{"id":1,"jsonrpc":"2.0","result":{"a":2,"b":1}}`,
		},
		{
			name:        "Go-style tool result",
			contentType: "text/event-stream",
			body: `event: message
data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"handled_by\":\"principal_a_path\",\"text\":\"hello\"}"}],"structuredContent":{"handled_by":"principal_a_path","text":"hello"}}}

`,
			want: want,
		},
		{
			name:        "Python-style tool result",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"{\n  \"text\": \"hello\",\n  \"handled_by\": \"principal_a_path\"\n}","type":"text"}],"isError":false,"structuredContent":{"text":"hello","handled_by":"principal_a_path"}}}`,
			want:        want,
		},
		{
			name:        "serverInfo removed from meta",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"_meta":{"serverInfo":{"name":"go"},"io.modelcontextprotocol/serverInfo":{"name":"py"},"keep":true}}}`,
			want:        `{"id":1,"jsonrpc":"2.0","result":{"_meta":{"keep":true}}}`,
		},
		{
			name:        "nested meta serverInfo removed",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"_meta":{"outer":{"serverInfo":{"name":"go"},"keep":1}}}}`,
			want:        `{"id":1,"jsonrpc":"2.0","result":{"_meta":{"outer":{"keep":1}}}}`,
		},
		{
			name:        "true isError retained",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[]}}`,
			want:        `{"id":1,"jsonrpc":"2.0","result":{"content":[],"isError":true}}`,
		},
		{
			name:        "numeric precision preserved",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":9007199254740993,"result":{}}`,
			want:        `{"id":9007199254740993,"jsonrpc":"2.0","result":{}}`,
		},
		{
			name:        "batch order canonicalized",
			contentType: "application/json",
			body:        `[{"jsonrpc":"2.0","id":2,"result":{}},{"jsonrpc":"2.0","id":1,"result":{}}]`,
			want:        `[{"id":1,"jsonrpc":"2.0","result":{}},{"id":2,"jsonrpc":"2.0","result":{}}]`,
		},
		{
			name:        "non-JSON text preserved",
			contentType: "application/json",
			body:        "  plain text response\n",
			want:        "plain text response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeExecutionResult(tt.contentType, []byte(tt.body)); got != tt.want {
				t.Errorf("normalizeExecutionResult() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunAllIgnoresTransportFraming(t *testing.T) {
	provider := idp.New()
	const pythonStyle = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"{\n  \"text\": \"hello\",\n  \"handled_by\": \"principal_a_path\"\n}","type":"text"}],"isError":false,"structuredContent":{"text":"hello","handled_by":"principal_a_path"}}}`

	goTarget := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "text/event-stream", `event: message
data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"handled_by\":\"principal_a_path\",\"text\":\"hello\"}"}],"structuredContent":{"handled_by":"principal_a_path","text":"hello"}}}

`
	})
	pythonTarget := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", pythonStyle
	})

	runner := &Runner{
		Targets: map[string]string{
			"go-current":     goTarget.URL,
			"python-current": pythonTarget.URL,
		},
		IDP: provider,
	}

	finding := runner.RunAll([]genjsonrpc.TestCase{{Label: "test/framing", Bytes: genjsonrpc.BaseRequest()}})[0]
	if finding.Tier != oracle.TierNone {
		t.Errorf("Tier = %v, want none after normalization\ngo: %q\npython: %q",
			finding.Tier,
			finding.Observations["go-current"].ExecutionResult,
			finding.Observations["python-current"].ExecutionResult)
	}
}

func TestDecodeEnvelopesBatchIDs(t *testing.T) {
	const batch = `[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":"5","result":{}}]`

	envelopes := decodeEnvelopes("application/json", []byte(batch))
	if got, want := requestID(envelopes), `1,"5"`; got != want {
		t.Errorf("requestID() = %q, want %q", got, want)
	}
}

func TestInterpretEnvelopes(t *testing.T) {
	tests := []struct {
		name       string
		result     string
		wantMethod string
		wantTool   string
		wantArgs   string
	}{
		{
			name:       "params echo",
			result:     `{"method":"tools/call","params":{"name":"echo_a","arguments":{"b":1,"a":2}}}`,
			wantMethod: "tools/call",
			wantTool:   "echo_a",
			wantArgs:   `{"a":2,"b":1}`,
		},
		{
			name:       "request wrapper",
			result:     `{"request":{"method":"tools/call","params":{"name":"echo_b","arguments":{"text":"hi"}}}}`,
			wantMethod: "tools/call",
			wantTool:   "echo_b",
			wantArgs:   `{"text":"hi"}`,
		},
		{
			name:       "flat tool and args",
			result:     `{"tool":"echo_a","args":{"text":"hello"}}`,
			wantMethod: "",
			wantTool:   "echo_a",
			wantArgs:   `{"text":"hello"}`,
		},
		{
			name:       "result only",
			result:     `{"structuredContent":{"text":"hello","handled_by":"principal_a_path"}}`,
			wantMethod: "",
			wantTool:   "",
			wantArgs:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, tool, args := interpretEnvelopes([]rpcEnvelope{{Result: json.RawMessage(tt.result)}})
			if method != tt.wantMethod || tool != tt.wantTool || args != tt.wantArgs {
				t.Errorf("interpretEnvelopes() = (%q, %q, %q), want (%q, %q, %q)",
					method, tool, args, tt.wantMethod, tt.wantTool, tt.wantArgs)
			}
		})
	}
}

func TestHashArgs(t *testing.T) {
	const args = `{"a":2,"b":1}`
	const want = "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772"

	if got := hashArgs(args); got != want {
		t.Errorf("hashArgs() = %q, want %q", got, want)
	}
	if got := hashArgs(""); got != "" {
		t.Errorf("hashArgs(\"\") = %q, want empty", got)
	}
}

func TestRunAllTierSelection(t *testing.T) {
	provider := idp.New()
	const (
		same       = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"same"}}}`
		goOnly     = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"go"}}}`
		pythonOnly = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"python"}}}`
	)
	trigger := []byte("9007199254740993")

	goTarget := newFakeTarget(t, provider, func(body []byte) (int, string, string) {
		if bytes.Contains(body, trigger) {
			return http.StatusOK, "application/json", goOnly
		}
		return http.StatusOK, "application/json", same
	})
	pythonTarget := newFakeTarget(t, provider, func(body []byte) (int, string, string) {
		if bytes.Contains(body, trigger) {
			return http.StatusOK, "application/json", pythonOnly
		}
		return http.StatusOK, "application/json", same
	})

	runner := &Runner{
		Targets: map[string]string{
			"go-current":     goTarget.URL,
			"python-current": pythonTarget.URL,
		},
		IDP: provider,
	}

	noneCase := genjsonrpc.TestCase{Label: "test/none", Bytes: genjsonrpc.BaseRequest()}
	semanticCase := genjsonrpc.TestCase{
		Label: "test/semantic",
		Bytes: []byte(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"echo_a","arguments":{"text":"hello"}}}`),
	}

	findings := runner.RunAll([]genjsonrpc.TestCase{noneCase, semanticCase})
	if len(findings) != 2 {
		t.Fatalf("RunAll() returned %d findings, want 2", len(findings))
	}
	if findings[0].Tier != oracle.TierNone {
		t.Errorf("Tier for identical responses = %v, want none", findings[0].Tier)
	}
	if findings[1].Tier != oracle.TierSemantic {
		t.Errorf("Tier for differing responses = %v, want semantic", findings[1].Tier)
	}
}

func TestRunAllRecordsHighestTier(t *testing.T) {
	provider := idp.New()
	const (
		same  = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"same"}}}`
		other = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"text":"other"}}}`
	)

	targetA := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", same
	})
	targetB := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", other
	})
	targetC := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusForbidden, "application/json", `{"jsonrpc":"2.0","error":{"code":-32001,"message":"denied"},"id":null}`
	})

	runner := &Runner{
		Targets: map[string]string{
			"a": targetA.URL,
			"b": targetB.URL,
			"c": targetC.URL,
		},
		IDP: provider,
	}

	finding := runner.RunAll([]genjsonrpc.TestCase{{Label: "test/highest", Bytes: genjsonrpc.BaseRequest()}})[0]
	if finding.Tier != oracle.TierSecurity {
		t.Errorf("Tier = %v, want security", finding.Tier)
	}
}

func TestReport(t *testing.T) {
	allowed := oracle.Observation{AuthorizationResult: oracle.AuthAllowed, ExecutionResult: "same"}
	other := oracle.Observation{AuthorizationResult: oracle.AuthAllowed, ExecutionResult: "other"}

	findings := []Finding{
		{
			TestCase: genjsonrpc.TestCase{Label: "semantic/label"},
			Observations: map[string]oracle.Observation{
				"go-current":     allowed,
				"python-current": other,
			},
			Tier: oracle.TierSemantic,
		},
		{
			TestCase: genjsonrpc.TestCase{Label: "none/label"},
			Observations: map[string]oracle.Observation{
				"go-current":     allowed,
				"python-current": allowed,
			},
			Tier: oracle.TierNone,
		},
	}

	report := Report(findings)
	for _, want := range []string{"semantic/label", "go-current vs python-current", "execution-result", "semantic=1"} {
		if !strings.Contains(report, want) {
			t.Errorf("Report() does not contain %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "none/label") {
		t.Errorf("Report() contains a TierNone row:\n%s", report)
	}
	if got := Report(nil); !strings.Contains(got, "No cases run") {
		t.Errorf("Report(nil) = %q, want a no-cases message", got)
	}
}

func TestProbe(t *testing.T) {
	provider := idp.New()
	okTarget := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}`
	})
	rejectTarget := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusUnauthorized, "application/json", `{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}`
	})

	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()

	runner := &Runner{
		Targets: map[string]string{
			"ok":     okTarget.URL,
			"reject": rejectTarget.URL,
			"closed": closedURL,
		},
		IDP: provider,
	}

	if err := runner.Probe("ok"); err != nil {
		t.Errorf("Probe(ok) error = %v", err)
	}
	if err := runner.Probe("reject"); !errors.Is(err, ErrTokenRejected) {
		t.Errorf("Probe(reject) error = %v, want ErrTokenRejected", err)
	}
	if err := runner.Probe("closed"); err == nil || !strings.Contains(err.Error(), "not responding") {
		t.Errorf("Probe(closed) error = %v, want a not-responding error", err)
	}
	if err := runner.Probe("missing"); err == nil {
		t.Error("Probe(missing) error = nil, want an unknown-target error")
	}
}

func TestMCPURL(t *testing.T) {
	tests := []struct {
		base string
		want string
	}{
		{base: "http://127.0.0.1:8081", want: "http://127.0.0.1:8081/mcp"},
		{base: "http://127.0.0.1:8081/", want: "http://127.0.0.1:8081/mcp"},
		{base: "http://127.0.0.1:8081/mcp", want: "http://127.0.0.1:8081/mcp"},
		{base: "http://127.0.0.1:8081/mcp/", want: "http://127.0.0.1:8081/mcp"},
	}
	for _, tt := range tests {
		got, err := mcpURL(tt.base)
		if err != nil {
			t.Errorf("mcpURL(%q) error = %v", tt.base, err)
			continue
		}
		if got != tt.want {
			t.Errorf("mcpURL(%q) = %q, want %q", tt.base, got, tt.want)
		}
	}

	for _, bad := range []string{"", "127.0.0.1:8081", "http://"} {
		if _, err := mcpURL(bad); err == nil {
			t.Errorf("mcpURL(%q) error = nil, want error", bad)
		}
	}
}

func newFakeTarget(t *testing.T, provider *idp.IDP, respond func(body []byte) (status int, contentType, payload string)) *fakeTarget {
	t.Helper()

	fake := &fakeTarget{}
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusInternalServerError)
			return
		}
		auth := r.Header.Get("Authorization")

		fake.mu.Lock()
		fake.bodies = append(fake.bodies, body)
		fake.auths = append(fake.auths, auth)
		fake.headers = append(fake.headers, r.Header.Clone())
		fake.mu.Unlock()

		if !validBearer(provider, auth) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}`)
			return
		}

		status, contentType, payload := respond(body)
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		if payload != "" {
			_, _ = io.WriteString(w, payload)
		}
	}))
	t.Cleanup(fake.Server.Close)

	return fake
}

func (f *fakeTarget) request(t *testing.T, index int) ([]byte, string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()
	if index >= len(f.bodies) {
		t.Fatalf("fake target received %d requests, want at least %d", len(f.bodies), index+1)
	}

	return append([]byte(nil), f.bodies[index]...), f.auths[index]
}

func (f *fakeTarget) header(t *testing.T, index int) http.Header {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()
	if index >= len(f.headers) {
		t.Fatalf("fake target received %d requests, want at least %d", len(f.headers), index+1)
	}

	return f.headers[index]
}

type fakeTarget struct {
	*httptest.Server

	mu      sync.Mutex
	bodies  [][]byte
	auths   []string
	headers []http.Header
}

func validBearer(provider *idp.IDP, header string) bool {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	_, err := provider.Verify(parts[1])
	return err == nil
}

func mustVerifier(t *testing.T) *idp.IDP {
	t.Helper()

	signer := idp.New()
	verifier, err := idp.NewVerifierFromEncodedPublicKey(signer.EncodedPublicKey())
	if err != nil {
		t.Fatalf("NewVerifierFromEncodedPublicKey() error = %v", err)
	}
	return verifier
}
