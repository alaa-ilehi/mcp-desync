# targets

This directory holds pinned reference MCP server builds used as test targets.
Each target is built from the official Go or Python MCP SDK and run locally
under the harness's control.

- `go-current/`: Go SDK target, Streamable HTTP on `127.0.0.1:8081`.
- `python-current/`: Python SDK target, Streamable HTTP on `127.0.0.1:8082`.
  Uses a uv-managed CPython 3.14.11 environment; see its README for setup.

Both expose the same `echo_a` and `echo_b` tools behind an Ed25519 bearer-token
gate. Third-party production servers are out of scope. See the top-level README
for the project's ethics boundary.
