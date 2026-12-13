// Package enginea wires the Engine A JSON-RPC mutation generator to the
// reference MCP targets.
//
// Engine A is deliberately scoped to body-only JSON-RPC parsing. Runner sends
// each generated case as an HTTP POST with a valid Principal A bearer token but
// omits MCP-Protocol-Version, Mcp-Method, and Mcp-Name. Sending those headers
// would either reject mutated bodies before parsing or derive from the
// unmutated request and mask the parser differences Engine A exists to find.
// Header/body interplay, including header-mirroring attacks, is Engine B's
// scope.
//
// Each target yields one oracle.Observation. RunAll compares every target pair
// and records the highest disagreement tier. ExecutionResult is normalized
// before comparison so SDK serialization noise does not mask parser
// differences: SSE framing and event boundaries are stripped, JSON object keys
// are sorted, a false isError default is omitted, volatile _meta.serverInfo
// entries are removed, JSON-RPC batch responses are ordered by content, and
// JSON embedded in tool text content is canonicalized. Bodies that are not
// valid JSON are kept as trimmed raw text so malformed responses stay visible.
package enginea
