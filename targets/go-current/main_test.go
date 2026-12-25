package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	protocolVersion = "2026-07-28"

	metaKeyProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaKeyClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaKeyClientInfo         = "io.modelcontextprotocol/clientInfo"

	testPrincipal = "Principal A"
)

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  struct {
		StructuredContent struct {
			Text      string `json:"text"`
			HandledBy string `json:"handled_by"`
		} `json:"structuredContent"`
	} `json:"result"`
	Error *rpcErrorBody `json:"error"`
}

func TestValidToolsCall(t *testing.T) {
	provider := idp.New()
	server := newTestServer(t, provider)

	client := &http.Client{Timeout: 5 * time.Second}

	tests := []struct {
		tool      string
		handledBy string
	}{
		{tool: "echo_a", handledBy: "CANARY_TOOL_A"},
		{tool: "echo_b", handledBy: "CANARY_TOOL_B"},
	}

	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			token := provider.IssueToken(testPrincipal, time.Minute)
			req := newToolsCallRequest(t, server.URL, token, tt.tool, "hello")

			resp, body := doRequest(t, client, req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
			}

			var rpc rpcResponse
			if err := json.Unmarshal(body, &rpc); err != nil {
				t.Fatalf("decode JSON-RPC response: %v (body %q)", err, body)
			}
			if rpc.JSONRPC != "2.0" {
				t.Errorf("jsonrpc = %q, want %q", rpc.JSONRPC, "2.0")
			}
			if got := string(rpc.ID); got != "1" {
				t.Errorf("id = %s, want 1", got)
			}
			if rpc.Error != nil {
				t.Fatalf("unexpected JSON-RPC error: %+v", *rpc.Error)
			}
			if got := rpc.Result.StructuredContent.Text; got != "hello" {
				t.Errorf("structuredContent.text = %q, want %q", got, "hello")
			}
			if got := rpc.Result.StructuredContent.HandledBy; got != tt.handledBy {
				t.Errorf("structuredContent.handled_by = %q, want %q", got, tt.handledBy)
			}
		})
	}
}

func TestUnauthorizedToolsCall(t *testing.T) {
	provider := idp.New()
	foreignProvider := idp.New()

	server := newTestServer(t, provider)

	client := &http.Client{Timeout: 5 * time.Second}

	tests := []struct {
		name  string
		token string
	}{
		{name: "missing authorization"},
		{name: "malformed token", token: "not-a-token"},
		{
			name:  "token from different provider",
			token: foreignProvider.IssueToken(testPrincipal, time.Minute),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newToolsCallRequest(t, server.URL, tt.token, "echo_a", "hello")

			resp, body := doRequest(t, client, req)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusUnauthorized, body)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("Content-Type = %q, want application/json", ct)
			}

			var rpc rpcResponse
			if err := json.Unmarshal(body, &rpc); err != nil {
				t.Fatalf("decode JSON-RPC error: %v (body %q)", err, body)
			}
			if rpc.JSONRPC != "2.0" {
				t.Errorf("jsonrpc = %q, want %q", rpc.JSONRPC, "2.0")
			}
			if rpc.Error == nil {
				t.Fatal("error = nil, want unauthorized error")
			}
			if rpc.Error.Code != -32001 {
				t.Errorf("error.code = %d, want %d", rpc.Error.Code, -32001)
			}
			if rpc.Error.Message != "unauthorized" {
				t.Errorf("error.message = %q, want %q", rpc.Error.Message, "unauthorized")
			}
			if len(rpc.ID) != 0 {
				t.Errorf("id = %s, want no id field", rpc.ID)
			}
		})
	}
}

func TestVerifyOnlyProviderAcceptsExternalToken(t *testing.T) {
	signer, err := idp.NewFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewFromSeed() error = %v", err)
	}
	verifier, err := idp.NewVerifierFromEncodedPublicKey(signer.EncodedPublicKey())
	if err != nil {
		t.Fatalf("NewVerifierFromEncodedPublicKey() error = %v", err)
	}

	server := newTestServer(t, verifier)

	token := signer.IssueToken(testPrincipal, time.Minute)
	req := newToolsCallRequest(t, server.URL, token, "echo_a", "hello")

	resp, body := doRequest(t, &http.Client{Timeout: 5 * time.Second}, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, body)
	}

	var rpc rpcResponse
	if err := json.Unmarshal(body, &rpc); err != nil {
		t.Fatalf("decode JSON-RPC response: %v (body %q)", err, body)
	}
	if rpc.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", *rpc.Error)
	}
	if got := rpc.Result.StructuredContent.HandledBy; got != "CANARY_TOOL_A" {
		t.Errorf("structuredContent.handled_by = %q, want %q", got, "CANARY_TOOL_A")
	}
}

func TestProviderFromEnv(t *testing.T) {
	signer, err := idp.NewFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewFromSeed() error = %v", err)
	}

	t.Setenv("MCP_IDP_PUBLIC_KEY", signer.EncodedPublicKey())
	provider, err := providerFromEnv()
	if err != nil {
		t.Fatalf("providerFromEnv() error = %v", err)
	}
	if provider.CanSign() {
		t.Error("providerFromEnv() with MCP_IDP_PUBLIC_KEY can sign, want verify-only")
	}
	if _, err := provider.Verify(signer.IssueToken(testPrincipal, time.Minute)); err != nil {
		t.Errorf("verify-only Verify() error = %v", err)
	}

	t.Setenv("MCP_IDP_PUBLIC_KEY", "")
	provider, err = providerFromEnv()
	if err != nil {
		t.Fatalf("providerFromEnv() without MCP_IDP_PUBLIC_KEY error = %v", err)
	}
	if !provider.CanSign() {
		t.Error("providerFromEnv() without MCP_IDP_PUBLIC_KEY is not signing")
	}
}

func TestOriginValidation(t *testing.T) {
	provider := idp.New()
	server := newTestServer(t, provider)
	client := &http.Client{Timeout: 5 * time.Second}
	token := provider.IssueToken(testPrincipal, time.Minute)
	port := server.Listener.Addr().(*net.TCPAddr).Port

	tests := []struct {
		name       string
		origin     string
		token      string
		wantStatus int
	}{
		{name: "no origin", token: token, wantStatus: http.StatusOK},
		{
			name:       "matching http origin",
			origin:     fmt.Sprintf("http://127.0.0.1:%d", port),
			token:      token,
			wantStatus: http.StatusOK,
		},
		{
			name:       "matching https origin",
			origin:     fmt.Sprintf("https://127.0.0.1:%d", port),
			token:      token,
			wantStatus: http.StatusOK,
		},
		{
			name:       "evil origin",
			origin:     "https://evil.example",
			token:      token,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "evil origin checked before auth",
			origin:     "https://evil.example",
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newToolsCallRequest(t, server.URL, tt.token, "echo_a", "hello")
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}

			resp, body := doRequest(t, client, req)
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, tt.wantStatus, body)
			}

			wantCT := "text/event-stream"
			if tt.wantStatus == http.StatusForbidden {
				wantCT = "application/json"
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, wantCT) {
				t.Errorf("Content-Type = %q, want %s", ct, wantCT)
			}

			var rpc rpcResponse
			if err := json.Unmarshal(body, &rpc); err != nil {
				t.Fatalf("decode JSON-RPC response: %v (body %q)", err, body)
			}
			if rpc.JSONRPC != "2.0" {
				t.Errorf("jsonrpc = %q, want %q", rpc.JSONRPC, "2.0")
			}

			if tt.wantStatus == http.StatusForbidden {
				if rpc.Error == nil {
					t.Fatal("error = nil, want invalid Origin error")
				}
				if rpc.Error.Code != -32000 {
					t.Errorf("error.code = %d, want %d", rpc.Error.Code, -32000)
				}
				if rpc.Error.Message != "invalid Origin" {
					t.Errorf("error.message = %q, want %q", rpc.Error.Message, "invalid Origin")
				}
				if len(rpc.ID) != 0 {
					t.Errorf("id = %s, want no id field", rpc.ID)
				}
				return
			}

			if rpc.Error != nil {
				t.Fatalf("unexpected JSON-RPC error: %+v", *rpc.Error)
			}
			if got := rpc.Result.StructuredContent.HandledBy; got != "CANARY_TOOL_A" {
				t.Errorf("handled_by = %q, want %q", got, "CANARY_TOOL_A")
			}
		})
	}
}

func TestSDKDefaultOptionsDoNotValidateOrigin(t *testing.T) {
	handler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return newMCPServer() },
		nil,
	)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"origin-default-test","version":"0.0.0"}}}`
	req, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("create initialize request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Origin", "https://evil.example")

	resp, responseBody := doRequest(t, &http.Client{Timeout: 5 * time.Second}, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusOK, responseBody)
	}

	var rpc rpcResponse
	if err := json.Unmarshal(responseBody, &rpc); err != nil {
		t.Fatalf("decode initialize response: %v (body %q)", err, responseBody)
	}
	if rpc.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", *rpc.Error)
	}
}

func newTestServer(t *testing.T, provider *idp.IDP) *httptest.Server {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	server := httptest.NewUnstartedServer(nil)
	if err := server.Listener.Close(); err != nil {
		t.Fatalf("close default test listener: %v", err)
	}
	server.Listener = listener
	server.Config.Handler = newHandler(provider, port)
	server.Start()
	t.Cleanup(server.Close)

	return server
}

func newToolsCallRequest(t *testing.T, baseURL, token, tool, text string) *http.Request {
	t.Helper()

	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta": map[string]any{
				metaKeyProtocolVersion:    protocolVersion,
				metaKeyClientCapabilities: map[string]any{},
				metaKeyClientInfo: map[string]any{
					"name":    "go-current-test",
					"version": "v0.0.0",
				},
			},
			"name": tool,
			"arguments": map[string]any{
				"text": text,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", protocolVersion)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	return req
}

func doRequest(t *testing.T, client *http.Client, req *http.Request) (*http.Response, []byte) {
	t.Helper()

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := decodeJSONRPC(t, resp)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp, body
}

func decodeJSONRPC(t *testing.T, resp *http.Response) ([]byte, error) {
	t.Helper()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return body, nil
	}

	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}

		var probe map[string]json.RawMessage
		if json.Unmarshal([]byte(data), &probe) != nil {
			continue
		}
		if _, ok := probe["result"]; ok {
			return []byte(data), nil
		}
		if _, ok := probe["error"]; ok {
			return []byte(data), nil
		}
	}

	return nil, fmt.Errorf("no JSON-RPC event in SSE response: %q", body)
}
