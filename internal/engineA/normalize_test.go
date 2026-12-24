package enginea

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
)

// Fixture capture note (2026-12-24):
//
// Both fixtures are verbatim HTTP response bodies captured with curl against
// the pinned reference targets for the same logical tools/call echo_a/"hello"
// request (genjsonrpc.BaseRequest()), authenticated with a shared Ed25519 key:
//
//	curl -sS -X POST http://127.0.0.1:<port>/mcp \
//	  -H 'Content-Type: application/json' \
//	  -H 'Accept: application/json, text/event-stream' \
//	  -H "Authorization: Bearer $TOKEN" \
//	  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_a","arguments":{"text":"hello"}}}'
//
// go-current-echo-a.sse is the text/event-stream body from targets/go-current
// (go-sdk v1.8.0); python-current-echo-a.json is the application/json body from
// targets/python-current (mcp 2.3.0). They are saved byte-for-byte as received,
// including the SSE "event: message" framing and Python's pretty-printed JSON
// embedded in content[0].text. See calibration note for the Day 3 framing gap.
func TestNormalizedCapturedResponsesMatch(t *testing.T) {
	goBody, err := os.ReadFile(filepath.Join("testdata", "go-current-echo-a.sse"))
	if err != nil {
		t.Fatalf("read Go SSE fixture: %v", err)
	}
	pythonBody, err := os.ReadFile(filepath.Join("testdata", "python-current-echo-a.json"))
	if err != nil {
		t.Fatalf("read Python JSON fixture: %v", err)
	}

	goPayload, err := ExtractResultPayload(goBody, "text/event-stream")
	if err != nil {
		t.Fatalf("ExtractResultPayload(go-current SSE): %v", err)
	}
	pythonPayload, err := ExtractResultPayload(pythonBody, "application/json")
	if err != nil {
		t.Fatalf("ExtractResultPayload(python-current JSON): %v", err)
	}

	goNormalized := StripVolatileFields(goPayload)
	pythonNormalized := StripVolatileFields(pythonPayload)
	if !bytes.Equal(goNormalized, pythonNormalized) {
		t.Fatalf("normalized payloads differ:\ngo:     %s\npython: %s", goNormalized, pythonNormalized)
	}

	const want = `{"content":[{"text":"{\"handled_by\":\"principal_a_path\",\"text\":\"hello\"}","type":"text"}],"structuredContent":{"handled_by":"principal_a_path","text":"hello"}}`
	if string(goNormalized) != want {
		t.Errorf("normalized payload = %s, want %s", goNormalized, want)
	}
}

func TestExtractResultPayload(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		want        string
		wantErr     bool
	}{
		{
			name:        "single SSE frame",
			contentType: "text/event-stream; charset=utf-8",
			body:        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
			want:        `{"content":[]}`,
		},
		{
			name:        "multi-line SSE data joined",
			contentType: "text/event-stream",
			body:        "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n",
			want:        `{}`,
		},
		{
			name:        "multi-frame SSE responses sorted",
			contentType: "text/event-stream",
			body: "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"b\":1}}\n\n" +
				"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":2}}\n\n",
			want: `[{"a":2},{"b":1}]`,
		},
		{
			name:        "application/json keys sorted",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","result":{"b":1,"a":2},"id":1}`,
			want:        `{"a":2,"b":1}`,
		},
		{
			name:        "error field extracted",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`,
			want:        `{"code":-32600,"message":"invalid request"}`,
		},
		{
			name:        "batch responses sorted",
			contentType: "application/json",
			body:        `[{"jsonrpc":"2.0","id":2,"result":{"b":2}},{"jsonrpc":"2.0","id":1,"result":{"a":1}}]`,
			want:        `[{"a":1},{"b":2}]`,
		},
		{
			name:        "false isError omitted",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[]}}`,
			want:        `{"content":[]}`,
		},
		{
			name:        "true isError retained",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[]}}`,
			want:        `{"content":[],"isError":true}`,
		},
		{
			name:        "numeric precision preserved",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":9007199254740993,"result":{"n":9007199254740993}}`,
			want:        `{"n":9007199254740993}`,
		},
		{
			name:        "malformed JSON",
			contentType: "application/json",
			body:        "  plain text response\n",
			wantErr:     true,
		},
		{
			name:        "empty body",
			contentType: "application/json",
			wantErr:     true,
		},
		{
			name:        "SSE with no data frames",
			contentType: "text/event-stream",
			body:        ": keepalive\n\n",
			wantErr:     true,
		},
		{
			name:        "envelope with neither result nor error",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1}`,
			wantErr:     true,
		},
		{
			name:        "envelope with both result and error",
			contentType: "application/json",
			body:        `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1}}`,
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractResultPayload([]byte(tt.body), tt.contentType)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ExtractResultPayload() = %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExtractResultPayload(): %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("ExtractResultPayload() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStripVolatileFields(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "top-level and nested _meta removed",
			payload: `{"_meta":{"serverInfo":{"name":"go"}},"content":[],"nested":{"_meta":{"serverInfo":{"name":"py"}},"keep":1}}`,
			want:    `{"content":[],"nested":{"keep":1}}`,
		},
		{
			name:    "serverInfo removed at any depth",
			payload: `{"serverInfo":{"name":"go"},"result":{"serverInfo":{"name":"py"},"keep":true}}`,
			want:    `{"result":{"keep":true}}`,
		},
		{
			name:    "volatile fields inside embedded text JSON removed",
			payload: `{"content":[{"type":"text","text":"{\"_meta\":{\"serverInfo\":\"go\"},\"text\":\"hello\",\"serverInfo\":\"py\"}"}]}`,
			want:    `{"content":[{"text":"{\"text\":\"hello\"}","type":"text"}]}`,
		},
		{
			name:    "non-volatile fields kept",
			payload: `{"content":[{"type":"text","text":"plain"}],"isError":true,"structuredContent":{"text":"hello"}}`,
			want:    `{"content":[{"text":"plain","type":"text"}],"isError":true,"structuredContent":{"text":"hello"}}`,
		},
		{
			name:    "invalid JSON unchanged",
			payload: " raw body\n",
			want:    " raw body\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := StripVolatileFields([]byte(tt.payload))
			if string(got) != tt.want {
				t.Errorf("StripVolatileFields() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunCaseExtractionFailureIsVisible(t *testing.T) {
	provider := idp.New()
	const raw = "unparseable server response"
	fake := newFakeTarget(t, provider, func([]byte) (int, string, string) {
		return http.StatusOK, "application/json", raw
	})
	runner := &Runner{Targets: map[string]string{"broken": fake.URL}, IDP: provider}

	observation := runner.RunCase(genjsonrpc.TestCase{Bytes: genjsonrpc.BaseRequest()})["broken"]
	if !observation.ExtractionFailed {
		t.Error("ExtractionFailed = false, want true for an unparseable body")
	}
	if observation.ExecutionResult != raw {
		t.Errorf("ExecutionResult = %q, want raw body %q", observation.ExecutionResult, raw)
	}
}
