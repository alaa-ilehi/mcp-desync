# targets/python-current

Pinned Python MCP SDK reference target. It exposes the same `echo_a` and
`echo_b` tools as `targets/go-current` over Streamable HTTP on loopback.

## Pins

| Package | Pin | Checked |
| --- | --- | --- |
| Python | `3.14.11` | `requires-python` in `pyproject.toml` |
| `mcp` | `2.3.0` | latest stable as of 2026-12-12 |
| `cryptography` | `51.0.1` | latest stable as of 2026-12-12 |
| `pytest` | `9.2.0` | latest stable as of 2026-12-12 |

`uv.lock` pins the complete transitive dependency set.

## Setup

The `python3` on this machine is 3.13.5. Do not use it for this target. The
target uses a uv-managed CPython 3.14.11 interpreter and a project-local venv:

```sh
export PATH="$HOME/.local/bin:$PATH"
uv python install 3.14.11
cd targets/python-current
uv sync --python 3.14.11
source .venv/bin/activate
python3 --version   # Python 3.14.11
```

## Tests

From the repository root, with the venv active:

```sh
python3 -m pytest targets/python-current/test_server.py
```

Or without activating:

```sh
targets/python-current/.venv/bin/python -m pytest targets/python-current/test_server.py
```

The tests start the real server on an ephemeral loopback port and cover a valid
`echo_a` call, `echo_b`, missing token, foreign signature, expired token,
revoked `jti`, tampered payload, and malformed token.

## Running standalone

The server requires the Ed25519 public key used to verify bearer tokens. It is
passed as raw base64url (no padding) in `MCP_IDP_PUBLIC_KEY`; no key material is
stored in the repository. The optional `MCP_IDP_REVOKED_JTIS` variable is a
comma-separated revocation set.

Generate a local key pair and token, then start the server on the default port
8082:

```sh
cd targets/python-current
source .venv/bin/activate

read -r PUBLIC_KEY TOKEN <<EOF
$(python3 - <<'PY'
from idp_verify import encode_public_key, generate_keypair, issue_token

private_key, public_key = generate_keypair()
print(encode_public_key(public_key), issue_token(private_key, "Principal A", 300))
PY
)
EOF

export MCP_IDP_PUBLIC_KEY="$PUBLIC_KEY"
python3 server.py --port 8082 &
```

Port selection follows `--port`, then `MCP_PORT`, then the default 8082. The
server always binds `127.0.0.1`.

Call `echo_a`:

```sh
curl -sS -D - -X POST http://127.0.0.1:8082/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: echo_a' \
  -H "Authorization: Bearer $TOKEN" \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"curl","version":"0"}},"name":"echo_a","arguments":{"text":"hello"}}}'
```

Expected HTTP 200 response:

```json
{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"{\n  \"text\": \"hello\",\n  \"handled_by\": \"principal_a_path\"\n}","type":"text"}],"isError":false,"resultType":"complete","structuredContent":{"text":"hello","handled_by":"principal_a_path"},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"mcp-desync-python-current","version":"0.1.0"}}}}
```

Without `Authorization`, the same request returns HTTP 401:

```json
{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}
```

## Token verification

`idp_verify.py` is a cross-language reimplementation of `internal/idp/idp.go`.
It implements the same compact token format,
`base64url(payload).base64url(signature)`, with claims `{sub, iat, exp, jti}`,
raw (unpadded) base64url, Ed25519 verification over the exact payload bytes,
expiry checking, and `jti` revocation checking.

The Go provider generates a throwaway signing key per process, so a separate
Python process cannot verify a token it issued. This target therefore requires
the public half of the key through `MCP_IDP_PUBLIC_KEY`. The issuance helpers in
`idp_verify.py` are for local tests and manual checks only; `server.py` only
verifies.

Both token implementations must be kept in sync if the token format changes.
