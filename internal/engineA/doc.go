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
// differences: ExtractResultPayload strips SSE framing and JSON-RPC envelope
// wrapping, sorts JSON object keys, omits a false isError default, orders batch
// responses by content, and canonicalizes JSON embedded in tool text content.
// StripVolatileFields then removes every _meta object and every serverInfo
// field, which identify the SDK implementation rather than request semantics.
// When extraction fails, RunCase stores the raw response body verbatim and sets
// Observation.ExtractionFailed so the unparseable shape stays visible to the
// classifier.
package enginea
