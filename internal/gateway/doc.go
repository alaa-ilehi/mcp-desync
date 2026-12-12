// Package gateway implements a minimal reference MCP security gateway that
// enforces agreement between the Mcp-Name header and params.name in the
// JSON-RPC body, so that server/gateway desyncs can be detected.
package gateway
