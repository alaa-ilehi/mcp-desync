package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/idp"
)

const (
	decisionAllowed           = "allowed"
	decisionRejectedAuth      = "rejected-auth"
	decisionRejectedMismatch  = "rejected-mismatch"
	decisionForwardedNoHeader = "forwarded-no-header"

	mcpPath = "/mcp"
)

type gateway struct {
	backendURL *url.URL
	idp        *idp.IDP
	client     *http.Client
	logger     *log.Logger
}

// New returns a handler that authenticates MCP requests, enforces agreement
// between Mcp-Name and params.name and Mcp-Method and method, and forwards
// accepted requests to backendURL.
func New(backendURL string, provider *idp.IDP) http.Handler {
	return NewWithLogger(backendURL, provider, log.New(os.Stderr, "", 0))
}

// NewWithLogger is like New but uses the provided logger for structured
// decision lines (useful for tests and embedding).
func NewWithLogger(backendURL string, provider *idp.IDP, logger *log.Logger) http.Handler {
	u, err := url.Parse(backendURL)
	if err != nil {
		panic("gateway: parse backend URL: " + err.Error())
	}
	if u.Scheme == "" || u.Host == "" {
		panic("gateway: backend URL must include scheme and host: " + backendURL)
	}
	if logger == nil {
		logger = log.New(os.Stderr, "", 0)
	}

	return &gateway{
		backendURL: u,
		idp:        provider,
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
	}
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != mcpPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, -32600, "invalid request")
		return
	}

	meta := extractMetadata(r, body)

	principal, authenticated := g.authenticate(r)
	if !authenticated {
		g.logDecision(decisionRejectedAuth, "none", meta)
		writeRPCError(w, http.StatusUnauthorized, -32001, "unauthorized")
		return
	}

	if meta.headerPresent && meta.headerName != meta.bodyName {
		g.logDecision(decisionRejectedMismatch, principal, meta)
		writeRPCError(w, http.StatusBadRequest, -32600, "Mcp-Name does not match params.name")
		return
	}
	if meta.methodHeaderPresent && (!meta.bodyMethodOK || meta.methodHeader != meta.bodyMethod) {
		g.logDecision(decisionRejectedMismatch, principal, meta)
		writeRPCError(w, http.StatusBadRequest, -32600, "Mcp-Method does not match method")
		return
	}

	decision := decisionAllowed
	if !meta.headerPresent && !meta.methodHeaderPresent {
		decision = decisionForwardedNoHeader
	}
	g.logDecision(decision, principal, meta)

	g.forward(w, r, body)
}

func (g *gateway) authenticate(r *http.Request) (string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}

	principal, err := g.idp.Verify(parts[1])
	if err != nil {
		return "", false
	}
	return principal, true
}

func (g *gateway) forward(w http.ResponseWriter, r *http.Request, body []byte) {
	backendReq, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		g.backendURL.String(),
		bytes.NewReader(body),
	)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	backendReq.Header = r.Header.Clone()
	backendReq.Header.Del("Content-Length")

	backendResp, err := g.client.Do(backendReq)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer backendResp.Body.Close()

	for key, values := range backendResp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(backendResp.StatusCode)
	_, _ = io.Copy(w, backendResp.Body)
}

func (g *gateway) logDecision(decision, principal string, meta requestMetadata) {
	headerName := "absent"
	if meta.headerPresent {
		headerName = meta.headerName
	}

	bodyName := "none"
	if meta.bodyNameOK {
		bodyName = meta.bodyName
	}
	methodHeader := "absent"
	if meta.methodHeaderPresent {
		methodHeader = meta.methodHeader
	}
	bodyMethod := "none"
	if meta.bodyMethodOK {
		bodyMethod = meta.bodyMethod
	}

	if principal == "" {
		principal = "none"
	}

	forwardedAs := "none"
	switch decision {
	case decisionAllowed, decisionForwardedNoHeader:
		if meta.bodyNameOK {
			forwardedAs = meta.bodyName
		}
	}

	g.logger.Printf(
		"decision=%s principal=%s tool_name_header=%s tool_name_body=%s mcp_method_header=%s mcp_method_body=%s forwarded_as=%s request_id=%s",
		decision,
		principal,
		headerName,
		bodyName,
		methodHeader,
		bodyMethod,
		forwardedAs,
		meta.requestID,
	)
}

type requestMetadata struct {
	headerName          string
	headerPresent       bool
	bodyName            string
	bodyNameOK          bool
	methodHeader        string
	methodHeaderPresent bool
	bodyMethod          string
	bodyMethodOK        bool
	requestID           string
}

type requestEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name json.RawMessage `json:"name"`
	} `json:"params"`
}

func extractMetadata(r *http.Request, body []byte) requestMetadata {
	meta := requestMetadata{requestID: "none"}

	if values := r.Header.Values("Mcp-Name"); len(values) > 0 {
		meta.headerPresent = true
		meta.headerName = values[0]
	}
	if values := r.Header.Values("Mcp-Method"); len(values) > 0 {
		meta.methodHeaderPresent = true
		meta.methodHeader = values[0]
	}

	var envelope requestEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		return meta
	}

	meta.requestID = formatRequestID(envelope.ID)
	meta.bodyMethod = envelope.Method
	meta.bodyMethodOK = envelope.Method != ""

	nameJSON := bytes.TrimSpace(envelope.Params.Name)
	if len(nameJSON) > 0 && !bytes.Equal(nameJSON, []byte("null")) {
		var name string
		if err := json.Unmarshal(nameJSON, &name); err == nil {
			meta.bodyName = name
			meta.bodyNameOK = true
		}
	}

	return meta
}

func formatRequestID(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "none"
	}

	var id string
	if err := json.Unmarshal(raw, &id); err == nil {
		return id
	}
	return string(raw)
}

type rpcErrorResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	Error   rpcErrorBody `json:"error"`
	ID      any          `json:"id"`
}

type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeRPCError(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcErrorResponse{
		JSONRPC: "2.0",
		Error: rpcErrorBody{
			Code:    code,
			Message: message,
		},
		ID: nil,
	})
}
