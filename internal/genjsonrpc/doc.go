// Package genjsonrpc implements Engine A, the JSON-RPC message generator that
// produces valid, boundary-case, and adversarial MCP messages.
//
// Generation starts from a canonical tools/call request and applies six
// mutation strategies: duplicate object keys, ASCII and Unicode case variants,
// request-ID precision changes, JSON-RPC batches, and malformed JSON. Every
// generated case carries a stable label so downstream findings remain
// traceable. The case and Unicode strategies also include exact byte-for-byte
// reproductions of the CVE-2026-27896 calibration fixture.
package genjsonrpc
