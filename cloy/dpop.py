"""DPoP-style proof helpers for credential-bound gateway proxy requests.

Generates ES256 (EC P-256) proof JWTs that bind a request to the agent's
registered workload key. Server-side verification lives in
``identity.zerotrust.oauth.dpopProof`` against the lease's enrolled ``dpop_jkt``
thumbprint; proofs are bound to tenant, workload, lease, method, URL, and
the presented gateway credential, and are single-use (shared replay store).

The private key never leaves the client — only the public JWK is sent at
agent registration via ``metadata.workload.dpop_jwk``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def canonicalize_htu(uri: str) -> str:
    """Normalize the absolute request URI per the DPoP htu comparison rules.

    Mirrors ``identity.zerotrust.oauth.dpopProof.canonicalDpopHtu`` — proofs and the
    gateway must canonicalize identically or verification fails closed.
    """
    parts = urlsplit(str(uri or ""))
    scheme = parts.scheme.lower()
    if (
        scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
    ):
        raise ValueError("htu must be an absolute HTTP(S) URI")
    host = parts.hostname.lower()
    port = parts.port
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port and not (scheme == "https" and port == 443) and not (
        scheme == "http" and port == 80
    ):
        host = f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, host, path, "", ""))


class DpopKey:
    """In-memory P-256 keypair used to sign DPoP proofs.

    ``public_jwk`` is safe to send at agent registration; the private key
    material must never appear in logs, headers, or request bodies.
    """

    def __init__(self, private_key: "ec.EllipticCurvePrivateKey") -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("DPoP requires an EC P-256 private key")
        self._private = private_key
        numbers = private_key.public_key().public_numbers()
        self._public_jwk: Dict[str, str] = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url_encode(numbers.x.to_bytes(32, "big")),
            "y": _b64url_encode(numbers.y.to_bytes(32, "big")),
        }
        canonical = {"crv": "P-256", "kty": "EC", "x": self._public_jwk["x"], "y": self._public_jwk["y"]}
        self._thumbprint = _b64url_encode(
            hashlib.sha256(
                json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("ascii")
            ).digest()
        )

    @classmethod
    def generate(cls) -> "DpopKey":
        """Generate a fresh P-256 keypair."""
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_private_key_pem(cls, pem: bytes) -> "DpopKey":
        """Reload a keypair persisted by the caller's secure storage."""
        key = load_pem_private_key(bytes(pem), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("DPoP requires an EC private key")
        return cls(key)

    def private_key_pem(self) -> bytes:
        """Export PKCS8 PEM for the caller's secure storage (never logged)."""
        return self._private.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )

    @property
    def public_jwk(self) -> Dict[str, str]:
        """Public JWK for ``metadata.workload.dpop_jwk`` at registration."""
        return dict(self._public_jwk)

    @property
    def thumbprint(self) -> str:
        """RFC 7638-style JWK thumbprint — must match the lease's ``dpop_jkt``."""
        return self._thumbprint

    def sign(self, signing_input: bytes) -> bytes:
        """Return the raw 64-byte ES256 signature for a JWS signing input."""
        der = self._private.sign(signing_input, ec.ECDSA(SHA256()))
        r, s = utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def create_dpop_proof(
    key: DpopKey,
    *,
    method: str,
    url: str,
    gateway_token: str = "",
    workload_id: str = "",
    lease_id: str = "",
    jti: Optional[str] = None,
    iat: Optional[int] = None,
) -> str:
    """Build a compact ES256 DPoP proof JWT bound to one request.

    Args:
        key: Workload's enrolled DPoP keypair.
        method: HTTP method of the request (bound as ``htm``).
        url: Absolute URL of the request (bound as ``htu``; query/fragment dropped).
        gateway_token: Gateway credential presented on the request (bound as ``ath``).
        workload_id: Trusted workload fingerprint (bound as ``workload_id``).
        lease_id: Credential lease handle (bound as ``lease`` claim hash).
        jti: Optional proof id override (default: fresh random — proofs are
            single-use; never reuse a jti).
        iat: Optional issued-at epoch (default: now).

    Returns:
        Compact JWS string for the ``DPoP`` header.
    """
    if not isinstance(key, DpopKey):
        raise TypeError("key must be a DpopKey")
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.public_jwk}
    claims: Dict[str, Any] = {
        "jti": str(jti or secrets.token_urlsafe(24)),
        "iat": int(time.time()) if iat is None else int(iat),
        "htm": str(method or "").upper(),
        "htu": canonicalize_htu(url),
        "ath": _b64url_encode(hashlib.sha256(str(gateway_token).encode("utf-8")).digest()),
        "workload_id": str(workload_id or ""),
        "lease": (
            _b64url_encode(hashlib.sha256(str(lease_id).encode("utf-8")).digest())
            if lease_id
            else ""
        ),
    }
    signing_input = (
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode("ascii"))
        + "."
        + _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    ).encode("ascii")
    signature = key.sign(signing_input)
    return signing_input.decode("ascii") + "." + _b64url_encode(signature)


def verify_self_consistency(key: DpopKey, proof: str) -> bool:
    """Local sanity check — verifies the proof signature under this key.

    Dev-time helper only; the gateway remains the enforcement point.
    """
    try:
        parts = str(proof or "").split(".")
        if len(parts) != 3:
            return False
        signature = base64.urlsafe_b64decode(parts[2] + "=" * ((4 - len(parts[2]) % 4) % 4))
        if len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        key._private.public_key().verify(
            utils.encode_dss_signature(r, s),
            f"{parts[0]}.{parts[1]}".encode("ascii"),
            ec.ECDSA(SHA256()),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


__all__ = [
    "DpopKey",
    "canonicalize_htu",
    "create_dpop_proof",
    "verify_self_consistency",
]
