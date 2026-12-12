"""Pinned Python MCP SDK reference target for mcp-desync.

The MCP protocol handling is entirely provided by the official Python SDK's
documented MCPServer quickstart API. The only custom HTTP layer is the bearer
token gate, which mirrors targets/go-current: POST /mcp is rejected with a
JSON-RPC -32001 error unless it carries a valid token.
"""

from __future__ import annotations

import argparse
import os

import uvicorn
from pydantic import BaseModel
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from mcp.server.mcpserver import MCPServer

from idp_verify import TokenError, TokenVerifier

HOST = "127.0.0.1"
MCP_PATH = "/mcp"
DEFAULT_PORT = 8082


class EchoOutput(BaseModel):
    text: str
    handled_by: str


server = MCPServer("mcp-desync-python-current", version="0.1.0")


@server.tool(structured_output=True)
def echo_a(text: str) -> EchoOutput:
    """Echo text from the principal A path."""
    return EchoOutput(text=text, handled_by="principal_a_path")


@server.tool(structured_output=True)
def echo_b(text: str) -> EchoOutput:
    """Echo text from the principal B path."""
    return EchoOutput(text=text, handled_by="principal_b_path")


def _bearer_token(header: str | None) -> str | None:
    """Parse an Authorization header the same way the Go target does."""
    if not header:
        return None
    fields = header.split()
    if len(fields) != 2 or fields[0].lower() != "bearer" or not fields[1]:
        return None
    return fields[1]


async def _unauthorized(scope: Scope, receive: Receive, send: Send) -> None:
    response = JSONResponse(
        {
            "jsonrpc": "2.0",
            "error": {"code": -32001, "message": "unauthorized"},
            "id": None,
        },
        status_code=401,
    )
    await response(scope, receive, send)


class RequireBearerToken:
    """ASGI middleware that gates POST /mcp on the idp token."""

    def __init__(self, app: ASGIApp, verifier: TokenVerifier) -> None:
        self.app = app
        self.verifier = verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST" or scope.get("path") != MCP_PATH:
            await self.app(scope, receive, send)
            return

        token = _bearer_token(Headers(scope=scope).get("authorization"))
        if token is None:
            await _unauthorized(scope, receive, send)
            return

        try:
            self.verifier.verify(token)
        except TokenError:
            await _unauthorized(scope, receive, send)
            return

        await self.app(scope, receive, send)


def create_app(verifier: TokenVerifier) -> ASGIApp:
    """Build the SDK's Streamable HTTP app and wrap it with the auth gate."""
    streamable_app = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        json_response=True,
        stateless_http=True,
        host=HOST,
    )
    return RequireBearerToken(streamable_app, verifier)


def _public_key_from_env() -> str:
    value = os.environ.get("MCP_IDP_PUBLIC_KEY", "").strip()
    if not value:
        raise SystemExit(
            "MCP_IDP_PUBLIC_KEY is required: set it to a raw base64url-encoded "
            "32-byte Ed25519 public key"
        )
    return value


def _revoked_from_env() -> set[str]:
    raw = os.environ.get("MCP_IDP_REVOKED_JTIS", "")
    return {item.strip() for item in raw.split(",") if item.strip()}


def _default_port() -> int:
    value = os.environ.get("MCP_PORT", str(DEFAULT_PORT))
    try:
        return int(value)
    except ValueError as exc:
        raise SystemExit(f"MCP_PORT is not an integer: {value!r}") from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Python MCP reference target")
    parser.add_argument(
        "--port",
        type=int,
        default=_default_port(),
        help=f"TCP port to listen on (127.0.0.1 only); default {DEFAULT_PORT} or $MCP_PORT",
    )
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    return args


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    try:
        verifier = TokenVerifier.from_encoded_public_key(
            _public_key_from_env(),
            _revoked_from_env(),
        )
    except (TokenError, ValueError) as exc:
        raise SystemExit(f"invalid MCP_IDP_PUBLIC_KEY: {exc}") from exc

    app = create_app(verifier)
    print(f"listening on http://{HOST}:{args.port}{MCP_PATH}", flush=True)
    uvicorn.run(app, host=HOST, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
