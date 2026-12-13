# mcp-desync

`mcp-desync` is a differential conformance and desync-detection harness for the Model Context Protocol (MCP). It drives two independent fuzzing engines — one generating JSON-RPC messages and one mutating protocol sequences — against pinned, self-hosted reference MCP servers built from the Go and Python SDKs, plus a reference gateway, then compares their interpretations of each request through a canonical request tuple and a four-tier disagreement classifier to surface request-smuggling-shaped bugs. This is a research and testing tool: it only targets the reference servers and gateway that ship with this repository and run locally under the operator's control, and it must never be pointed at third-party production MCP servers, nor be used to scan systems the operator does not own.

## Running Engine A

Engine A mutates JSON-RPC request bodies and compares how the pinned Go and
Python targets parse them. It is deliberately scoped to body-only parsing: it
sends a valid Principal A bearer token but omits `MCP-Protocol-Version`,
`Mcp-Method`, and `Mcp-Name`, so header/body interplay is left to Engine B.

Engine A signs tokens with a throwaway Ed25519 key and both targets verify with
the matching public key. Generate a pair and apply it to the current shell:

```sh
eval "$(go run ./cmd/mcp-desync keygen)"
```

Start both reference targets in separate terminals:

```sh
(cd targets/go-current && GOWORK=off MCP_IDP_PUBLIC_KEY="$MCP_IDP_PUBLIC_KEY" go run . -port 8081)
(cd targets/python-current && MCP_IDP_PUBLIC_KEY="$MCP_IDP_PUBLIC_KEY" .venv/bin/python server.py --port 8082)
```

Then run the suite from the repository root:

```sh
go run ./cmd/mcp-desync enginea
```

`enginea` probes both targets before running any cases. If a target is not
responding or rejects the key, it prints the exact startup commands instead of
running the suite.

Before comparison, Engine A normalizes each response body: SSE event framing is
stripped, JSON keys are sorted, a false `isError` default is omitted, volatile
`_meta.serverInfo` entries are removed, JSON-RPC batch responses are ordered by
content, and JSON embedded in tool text content is canonicalized. Responses
that are not valid JSON are compared as trimmed raw text. This keeps
SSE-vs-JSON and SDK serialization differences out of the findings while
preserving differences in methods, tools, arguments, IDs, authorization
outcomes, and structured tool output.

Tests:

```sh
go test ./internal/engineA/...
go test -tags=integration ./internal/engineA/...   # starts both real targets
```

