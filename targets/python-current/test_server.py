from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

TARGET_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TARGET_DIR))

from idp_verify import (  # noqa: E402
    ExpiredToken,
    InvalidTokenSignature,
    MalformedToken,
    RevokedToken,
    TokenVerifier,
    encode_public_key,
    generate_keypair,
    issue_token,
)

PROTOCOL_VERSION = "2026-07-28"
MCP_PATH = "/mcp"


@dataclass
class RunningServer:
    process: subprocess.Popen[str]
    port: int
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_server(process: subprocess.Popen[str], port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(
                f"server exited before accepting connections\nstdout:\n{stdout}\nstderr:\n{stderr}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on 127.0.0.1:{port} within {timeout}s")


def _stop_server(process: subprocess.Popen[str]) -> tuple[str, str]:
    if process.poll() is None:
        process.terminate()
    try:
        return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()


@pytest.fixture(scope="module")
def running_server() -> RunningServer:
    private_key, public_key = generate_keypair()
    port = _free_port()

    env = os.environ.copy()
    env["MCP_IDP_PUBLIC_KEY"] = encode_public_key(public_key)

    process = subprocess.Popen(
        [sys.executable, str(TARGET_DIR / "server.py"), "--port", str(port)],
        cwd=TARGET_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_server(process, port)
    except RuntimeError:
        stdout, stderr = _stop_server(process)
        raise RuntimeError(
            f"server failed to start\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ) from None

    try:
        yield RunningServer(
            process=process,
            port=port,
            private_key=private_key,
            public_key=public_key,
        )
    finally:
        _stop_server(process)


def _decode_jsonrpc(content_type: str, body: bytes) -> object:
    if content_type.startswith("application/json"):
        return json.loads(body)

    if content_type.startswith("text/event-stream"):
        for line in body.decode("utf-8").splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            data = line[len("data:") :].strip()
            if not data:
                continue
            message = json.loads(data)
            if isinstance(message, dict) and ("result" in message or "error" in message):
                return message
        raise AssertionError(f"no JSON-RPC event in SSE response: {body!r}")

    raise AssertionError(f"unexpected Content-Type {content_type!r}: {body!r}")


def tools_call(
    port: int,
    tool: str,
    token: str | None,
    *,
    text: str = "hello",
) -> tuple[int, str, object]:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": "python-current-test",
                    "version": "0.0.0",
                },
            },
            "name": tool,
            "arguments": {"text": text},
        },
    }

    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{MCP_PATH}",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "Mcp-Method": "tools/call",
            "Mcp-Name": tool,
        },
    )
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return (
                response.status,
                response.headers.get("Content-Type", ""),
                _decode_jsonrpc(response.headers.get("Content-Type", ""), response.read()),
            )
    except urllib.error.HTTPError as exc:
        content_type = exc.headers.get("Content-Type", "")
        return exc.code, content_type, _decode_jsonrpc(content_type, exc.read())


def test_valid_token_echo_a(running_server: RunningServer) -> None:
    token = issue_token(running_server.private_key, "Principal A", ttl_seconds=60)
    status, content_type, payload = tools_call(running_server.port, "echo_a", token)

    assert status == 200
    assert content_type.startswith("application/json")
    assert isinstance(payload, dict)
    assert payload["jsonrpc"] == "2.0"
    assert payload["id"] == 1
    assert "error" not in payload
    assert payload["result"]["isError"] is False
    assert payload["result"]["structuredContent"] == {
        "text": "hello",
        "handled_by": "principal_a_path",
    }


def test_valid_token_echo_b(running_server: RunningServer) -> None:
    token = issue_token(running_server.private_key, "Principal B", ttl_seconds=60)
    status, _, payload = tools_call(running_server.port, "echo_b", token)

    assert status == 200
    assert isinstance(payload, dict)
    assert payload["result"]["structuredContent"] == {
        "text": "hello",
        "handled_by": "principal_b_path",
    }


def test_missing_token_is_rejected(running_server: RunningServer) -> None:
    status, content_type, payload = tools_call(running_server.port, "echo_a", None)

    assert status == 401
    assert content_type.startswith("application/json")
    assert payload == {
        "jsonrpc": "2.0",
        "error": {"code": -32001, "message": "unauthorized"},
        "id": None,
    }


def test_foreign_signature_is_rejected(running_server: RunningServer) -> None:
    foreign_private_key, _ = generate_keypair()
    token = issue_token(foreign_private_key, "Principal A", ttl_seconds=60)

    status, _, payload = tools_call(running_server.port, "echo_a", token)

    assert status == 401
    assert isinstance(payload, dict)
    assert payload["error"]["code"] == -32001


def test_expired_token_is_rejected(running_server: RunningServer) -> None:
    token = issue_token(running_server.private_key, "Principal A", ttl_seconds=-1)
    with pytest.raises(ExpiredToken):
        TokenVerifier(running_server.public_key).verify(token)


def test_revoked_token_is_rejected(running_server: RunningServer) -> None:
    token = issue_token(
        running_server.private_key,
        "Principal A",
        ttl_seconds=60,
        token_id="revoked-jti",
    )
    verifier = TokenVerifier(running_server.public_key, revoked_jtis={"revoked-jti"})
    with pytest.raises(RevokedToken):
        verifier.verify(token)


def test_tampered_token_is_rejected(running_server: RunningServer) -> None:
    token = issue_token(running_server.private_key, "Principal A", ttl_seconds=60)
    payload_segment, signature_segment = token.split(".")
    replacement = "A" if payload_segment[0] != "A" else "B"
    tampered = replacement + payload_segment[1:] + "." + signature_segment

    with pytest.raises(InvalidTokenSignature):
        TokenVerifier(running_server.public_key).verify(tampered)


def test_malformed_token_is_rejected(running_server: RunningServer) -> None:
    with pytest.raises(MalformedToken):
        TokenVerifier(running_server.public_key).verify("not-a-token")
