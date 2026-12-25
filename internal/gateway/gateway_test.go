package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/idp"
)

const (
	principalA  = "Principal A"
	requestBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
)

type testBackend struct {
	server *httptest.Server
	count  atomic.Int64

	mu      sync.Mutex
	bodies  []string
	headers []http.Header
}

func newTestBackend(t *testing.T) *testBackend {
	t.Helper()

	b := &testBackend{}
	b.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.count.Add(1)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read backend request body: %v", err)
		}
		b.mu.Lock()
		b.bodies = append(b.bodies, string(body))
		b.headers = append(b.headers, r.Header.Clone())
		b.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"result":"ok"}`)
	}))
	t.Cleanup(b.server.Close)

	return b
}

func (b *testBackend) lastHeaders() (http.Header, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.headers) == 0 {
		return nil, false
	}
	return b.headers[len(b.headers)-1], true
}

func (b *testBackend) lastBody() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.bodies) == 0 {
		return "", false
	}
	return b.bodies[len(b.bodies)-1], true
}

type testGateway struct {
	server   *httptest.Server
	handler  *gateway
	provider *idp.IDP
	logs     bytes.Buffer
}

func newTestGateway(t *testing.T, backendURL string) *testGateway {
	t.Helper()

	tg := &testGateway{provider: idp.New()}
	gw := New(backendURL, tg.provider).(*gateway)
	gw.logger = log.New(&tg.logs, "", 0)
	tg.handler = gw
	tg.server = httptest.NewServer(gw)
	t.Cleanup(tg.server.Close)

	return tg
}

func postMCP(t *testing.T, baseURL, authorization string, mcpName *string, body string) (*http.Response, []byte) {
	return postMCPWithHeaders(t, baseURL, authorization, mcpName, nil, body)
}

func postMCPWithHeaders(t *testing.T, baseURL, authorization string, mcpName, mcpMethod *string, body string) (*http.Response, []byte) {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, baseURL+mcpPath, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if mcpName != nil {
		req.Header.Set("Mcp-Name", *mcpName)
	}
	if mcpMethod != nil {
		req.Header.Set("Mcp-Method", *mcpMethod)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}

	return resp, respBody
}

func assertRPCError(t *testing.T, body []byte, wantCode int, wantMessage string) {
	t.Helper()

	var resp rpcErrorResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode JSON-RPC error: %v (body %q)", err, body)
	}
	if resp.JSONRPC != "2.0" {
		t.Errorf("jsonrpc = %q, want %q", resp.JSONRPC, "2.0")
	}
	if resp.Error.Code != wantCode {
		t.Errorf("error.code = %d, want %d", resp.Error.Code, wantCode)
	}
	if resp.Error.Message != wantMessage {
		t.Errorf("error.message = %q, want %q", resp.Error.Message, wantMessage)
	}
	if resp.ID != nil {
		t.Errorf("id = %v, want null", resp.ID)
	}
}

func assertLog(t *testing.T, gw *testGateway, want string) {
	t.Helper()

	if got := strings.TrimSpace(gw.logs.String()); got != want {
		t.Fatalf("log line = %q, want %q", got, want)
	}
}

func TestMatchingMcpNameForwards(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)
	header := "echo"

	resp, body := postMCP(t, gw.server.URL, "Bearer "+token, &header, requestBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
	}
	if string(body) != `{"result":"ok"}` {
		t.Fatalf("response body = %q, want backend body", body)
	}
	if got := backend.count.Load(); got != 1 {
		t.Fatalf("backend request count = %d, want 1", got)
	}

	gotBody, ok := backend.lastBody()
	if !ok {
		t.Fatal("backend did not record a request body")
	}
	if gotBody != requestBody {
		t.Fatalf("forwarded body = %q, want exact original body %q", gotBody, requestBody)
	}

	assertLog(t, gw,
		"decision=allowed principal=Principal A tool_name_header=echo tool_name_body=echo mcp_method_header=absent mcp_method_body=tools/call forwarded_as=echo request_id=1")
}

func TestMismatchedMcpNameBlocks(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)
	header := "other"

	resp, body := postMCP(t, gw.server.URL, "Bearer "+token, &header, requestBody)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusBadRequest, body)
	}
	assertRPCError(t, body, -32600, "Mcp-Name does not match params.name")

	if got := backend.count.Load(); got != 0 {
		t.Fatalf("backend request count = %d, want 0 (mismatch must not forward)", got)
	}

	assertLog(t, gw,
		"decision=rejected-mismatch principal=Principal A tool_name_header=other tool_name_body=echo mcp_method_header=absent mcp_method_body=tools/call forwarded_as=none request_id=1")
}

func TestMismatchedMcpMethodBlocks(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)
	method := "tools/list"

	resp, body := postMCPWithHeaders(t, gw.server.URL, "Bearer "+token, nil, &method, requestBody)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusBadRequest, body)
	}
	assertRPCError(t, body, -32600, "Mcp-Method does not match method")

	if got := backend.count.Load(); got != 0 {
		t.Fatalf("backend request count = %d, want 0 (method mismatch must not forward)", got)
	}

	assertLog(t, gw,
		"decision=rejected-mismatch principal=Principal A tool_name_header=absent tool_name_body=echo mcp_method_header=tools/list mcp_method_body=tools/call forwarded_as=none request_id=1")
}

func TestMatchingMcpMethodForwards(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)
	method := "tools/call"

	resp, body := postMCPWithHeaders(t, gw.server.URL, "Bearer "+token, nil, &method, requestBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
	}
	if got := backend.count.Load(); got != 1 {
		t.Fatalf("backend request count = %d, want 1", got)
	}

	assertLog(t, gw,
		"decision=allowed principal=Principal A tool_name_header=absent tool_name_body=echo mcp_method_header=tools/call mcp_method_body=tools/call forwarded_as=echo request_id=1")
}

func TestMissingMcpMethodHeaderForwards(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)
	name := "echo"

	resp, body := postMCPWithHeaders(t, gw.server.URL, "Bearer "+token, &name, nil, requestBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
	}
	if got := backend.count.Load(); got != 1 {
		t.Fatalf("backend request count = %d, want 1", got)
	}
	gotBody, ok := backend.lastBody()
	if !ok || gotBody != requestBody {
		t.Fatalf("forwarded body = %q, want exact original body %q", gotBody, requestBody)
	}
	gotHeaders, ok := backend.lastHeaders()
	if !ok {
		t.Fatal("backend did not record forwarded headers")
	}
	if values := gotHeaders.Values("Mcp-Method"); len(values) != 0 {
		t.Fatalf("forwarded Mcp-Method values = %q, want header absent", values)
	}

	assertLog(t, gw,
		"decision=allowed principal=Principal A tool_name_header=echo tool_name_body=echo mcp_method_header=absent mcp_method_body=tools/call forwarded_as=echo request_id=1")
}

func TestUnauthorizedPrecedesMcpNameCheck(t *testing.T) {
	tests := []struct {
		name string
		auth func(*testGateway) string
	}{
		{
			name: "missing authorization",
			auth: func(*testGateway) string { return "" },
		},
		{
			name: "invalid token",
			auth: func(*testGateway) string { return "Bearer not-a-token" },
		},
		{
			name: "expired token",
			auth: func(gw *testGateway) string {
				return "Bearer " + gw.provider.IssueToken(principalA, -time.Minute)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newTestBackend(t)
			gw := newTestGateway(t, backend.server.URL)

			header := "other"
			resp, body := postMCP(t, gw.server.URL, tt.auth(gw), &header, requestBody)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusUnauthorized, body)
			}
			assertRPCError(t, body, -32001, "unauthorized")

			if got := backend.count.Load(); got != 0 {
				t.Fatalf("backend request count = %d, want 0 (auth failure must not forward)", got)
			}

			assertLog(t, gw,
				"decision=rejected-auth principal=none tool_name_header=other tool_name_body=echo mcp_method_header=absent mcp_method_body=tools/call forwarded_as=none request_id=1")
		})
	}
}

func TestMissingMcpNameHeaderForwards(t *testing.T) {
	backend := newTestBackend(t)
	gw := newTestGateway(t, backend.server.URL)

	token := gw.provider.IssueToken(principalA, time.Minute)

	resp, body := postMCP(t, gw.server.URL, "Bearer "+token, nil, requestBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
	}
	if string(body) != `{"result":"ok"}` {
		t.Fatalf("response body = %q, want backend body", body)
	}
	if got := backend.count.Load(); got != 1 {
		t.Fatalf("backend request count = %d, want 1", got)
	}

	assertLog(t, gw,
		"decision=forwarded-no-header principal=Principal A tool_name_header=absent tool_name_body=echo mcp_method_header=absent mcp_method_body=tools/call forwarded_as=echo request_id=1")
}
