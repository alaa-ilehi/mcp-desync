package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoInput struct {
	Text string `json:"text" jsonschema:"the text to echo"`
}

type echoOutput struct {
	Text      string `json:"text"`
	HandledBy string `json:"handled_by"`
}

func echoA(_ context.Context, _ *mcp.CallToolRequest, input echoInput) (*mcp.CallToolResult, echoOutput, error) {
	return nil, echoOutput{
		Text:      input.Text,
		HandledBy: "CANARY_TOOL_A",
	}, nil
}

func echoB(_ context.Context, _ *mcp.CallToolRequest, input echoInput) (*mcp.CallToolResult, echoOutput, error) {
	return nil, echoOutput{
		Text:      input.Text,
		HandledBy: "CANARY_TOOL_B",
	}, nil
}

func newMCPServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "mcp-desync-go-current",
		Version: "v0.1.0",
	}, nil)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "echo_a",
		Description: "echo text from the principal A path",
	}, echoA)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "echo_b",
		Description: "echo text from the principal B path",
	}, echoB)

	return server
}

func newHandler(provider *idp.IDP, port int) http.Handler {
	server := newMCPServer()

	streamable := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless: true,
		},
	)

	mux := http.NewServeMux()
	mux.Handle("/mcp", requireOrigin(requireAuth(streamable, provider), port))
	return mux
}

// requireOrigin adds a target-specific Origin allowlist before IDP authentication.
// In v1.8.0, mcp/streamable.go's (*StreamableHTTPHandler).ServeHTTP validates
// Host on localhost unless StreamableHTTPOptions.DisableLocalhostProtection is
// set; it does not validate Origin. StreamableHTTPOptions.CrossOriginProtection
// is nil by default and, when enabled, follows the standard cross-origin policy
// (which allows safe methods). This target instead checks every request with an
// Origin against its exact loopback origins. The SDK's Host protection for
// CVE-2026-34742 has been enabled by default since v1.4.0 and is already active
// in our v1.8.0 dependency.
func requireOrigin(next http.Handler, port int) http.Handler {
	allowed := map[string]struct{}{
		fmt.Sprintf("http://127.0.0.1:%d", port):  {},
		fmt.Sprintf("https://127.0.0.1:%d", port): {},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			if _, ok := allowed[origin]; !ok {
				writeRPCError(w, http.StatusForbidden, -32000, "invalid Origin")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func requireAuth(next http.Handler, provider *idp.IDP) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeRPCError(w, http.StatusUnauthorized, -32001, "unauthorized")
			return
		}
		if _, err := provider.Verify(token); err != nil {
			writeRPCError(w, http.StatusUnauthorized, -32001, "unauthorized")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func bearerToken(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || fields[1] == "" {
		return "", false
	}
	return fields[1], true
}

type rpcErrorResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	Error   rpcErrorBody `json:"error"`
	ID      any          `json:"id,omitempty"`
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

// providerFromEnv returns a verify-only provider when MCP_IDP_PUBLIC_KEY is
// set, matching the Python target's configuration. Without the variable it
// keeps the original throwaway per-process signing key.
func providerFromEnv() (*idp.IDP, error) {
	encoded := strings.TrimSpace(os.Getenv("MCP_IDP_PUBLIC_KEY"))
	if encoded == "" {
		return idp.New(), nil
	}
	return idp.NewVerifierFromEncodedPublicKey(encoded)
}

func main() {
	port := flag.Int("port", 8081, "TCP port to listen on (127.0.0.1 only)")
	flag.Parse()

	provider, err := providerFromEnv()
	if err != nil {
		log.Fatalf("invalid MCP_IDP_PUBLIC_KEY: %v", err)
	}
	if provider.CanSign() {
		log.Printf("MCP_IDP_PUBLIC_KEY is unset; using a throwaway signing key")
	} else {
		log.Printf("verifying bearer tokens with MCP_IDP_PUBLIC_KEY")
	}

	addr := fmt.Sprintf("127.0.0.1:%d", *port)

	log.Printf("listening on http://%s/mcp", addr)
	if err := http.ListenAndServe(addr, newHandler(provider, *port)); err != nil {
		log.Fatal(err)
	}
}
