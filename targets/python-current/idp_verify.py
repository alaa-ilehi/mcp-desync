"""Verification side of the in-memory identity provider used by the Go target.

IMPORTANT: This is a cross-language reimplementation of
``internal/idp/idp.go``. It deliberately implements the same compact token
format:

    base64url(payload).base64url(ed25519_signature)

where the signature covers the exact JSON payload bytes. The claims are
``{"sub": string, "iat": int, "exp": int, "jti": string}``. Both
implementations must be kept in sync if the token format ever changes.

The Go provider creates a fresh signing key per process, so a separate Python
process cannot verify a token issued by it. For this fixture, the server takes
the raw Ed25519 public key through ``MCP_IDP_PUBLIC_KEY`` (base64url, no
padding). ``generate_keypair`` and ``issue_token`` below exist for tests and
manual local checks; the server itself only verifies.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
import uuid
from collections.abc import Collection
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "Claims",
    "ExpiredToken",
    "InvalidTokenSignature",
    "MalformedToken",
    "RevokedToken",
    "TokenError",
    "TokenVerifier",
    "decode_public_key",
    "encode_public_key",
    "generate_keypair",
    "issue_token",
]

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SIGNATURE_SIZE = 64


class TokenError(Exception):
    """Base class for all token verification failures."""


class MalformedToken(TokenError):
    """The token is not a valid two-segment base64url payload/signature pair."""


class InvalidTokenSignature(TokenError):
    """The signature does not verify against the configured public key."""


class ExpiredToken(TokenError):
    """The token's expiry time has passed."""


class RevokedToken(TokenError):
    """The token's jti is in the revocation set."""


@dataclass(frozen=True)
class Claims:
    subject: str
    issued_at: int
    expires_at: int
    token_id: str


def _b64url_decode(segment: str) -> bytes:
    """Decode raw (unpadded) base64url, rejecting padded or alien input.

    Go uses base64.RawURLEncoding, which has no padding and no standard base64
    alphabet. Matching that strictly avoids accepting a wider token grammar in
    the Python target than the Go target accepts.
    """
    if not segment or _B64URL_RE.fullmatch(segment) is None:
        raise MalformedToken("malformed token segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedToken("malformed token segment") from exc
    # Re-encode to reject non-canonical trailing bits as well.
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise MalformedToken("malformed token segment")
    return decoded


def decode_public_key(encoded: str) -> Ed25519PublicKey:
    """Build an Ed25519 public key from a raw base64url-encoded 32-byte key."""
    raw = _b64url_decode(encoded)
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def encode_public_key(public_key: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as raw base64url without padding."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _parse_claims(payload: bytes) -> Claims:
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedToken("malformed token payload JSON") from exc

    if not isinstance(value, dict):
        raise MalformedToken("token payload is not a JSON object")

    subject = value.get("sub")
    issued_at = value.get("iat")
    expires_at = value.get("exp")
    token_id = value.get("jti")

    # bool is an int subclass in Python, but not a valid JSON number for Go's
    # int64 fields, so reject it explicitly.
    if not isinstance(subject, str):
        raise MalformedToken("token payload sub is not a string")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise MalformedToken("token payload iat is not an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise MalformedToken("token payload exp is not an integer")
    if not isinstance(token_id, str):
        raise MalformedToken("token payload jti is not a string")

    return Claims(
        subject=subject,
        issued_at=issued_at,
        expires_at=expires_at,
        token_id=token_id,
    )


class TokenVerifier:
    """Verify tokens and check expiry and revocation.

    Verification order matches internal/idp: decode both segments, check the
    Ed25519 signature, parse claims, reject expired tokens, then check jti
    revocation.
    """

    def __init__(
        self,
        public_key: Ed25519PublicKey,
        revoked_jtis: Collection[str] = (),
    ) -> None:
        self._public_key = public_key
        self._revoked = set(revoked_jtis)
        self._lock = threading.Lock()

    @classmethod
    def from_encoded_public_key(
        cls,
        encoded: str,
        revoked_jtis: Collection[str] = (),
    ) -> "TokenVerifier":
        return cls(decode_public_key(encoded), revoked_jtis)

    def verify(self, token: str) -> Claims:
        parts = token.split(".")
        if len(parts) != 2:
            raise MalformedToken("malformed token")

        payload = _b64url_decode(parts[0])
        signature = _b64url_decode(parts[1])
        if len(signature) != _SIGNATURE_SIZE:
            raise InvalidTokenSignature("invalid signature")

        try:
            self._public_key.verify(signature, payload)
        except InvalidSignature as exc:
            raise InvalidTokenSignature("invalid signature") from exc

        claims = _parse_claims(payload)
        if time.time() >= claims.expires_at:
            raise ExpiredToken("expired token")

        with self._lock:
            revoked = claims.token_id in self._revoked
        if revoked:
            raise RevokedToken("revoked token")

        return claims

    def revoke(self, token_id: str) -> None:
        """Add a jti to the in-memory revocation set."""
        with self._lock:
            self._revoked.add(token_id)


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a key pair for local fixtures and tests (not used by server)."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def issue_token(
    private_key: Ed25519PrivateKey,
    subject: str,
    ttl_seconds: int = 300,
    *,
    token_id: str | None = None,
    now: float | None = None,
) -> str:
    """Mint a token in the Go provider's format (local fixtures/tests only)."""
    issued_at = int(time.time() if now is None else now)
    claims = {
        "sub": subject,
        "iat": issued_at,
        "exp": issued_at + int(ttl_seconds),
        "jti": token_id or str(uuid.uuid4()),
    }
    payload = json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signature = private_key.sign(payload)
    return (
        base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
        + "."
        + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    )
