"""Credentials and signed audit records for the local rehearsal."""

import base64
import hashlib
import json
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

STATE = Path(".break-glass")
INCIDENT_TTL = 300
AUDIENCE = "break-glass-ops-local"


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def did(key: Ed25519PublicKey) -> str:
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(key.public_bytes_raw())}
    return "did:jwk:" + b64(canonical(jwk))


def initialize(directory: Path) -> None:
    directory.mkdir(mode=0o700)
    operator = Ed25519PrivateKey.generate()
    audit = Ed25519PrivateKey.generate()
    (directory / "operator.key").write_bytes(operator.private_bytes_raw())
    (directory / "audit.key").write_bytes(audit.private_bytes_raw())
    (directory / "identities.json").write_bytes(canonical({
        "operator_key": b64(operator.public_key().public_bytes_raw()),
        "audit_key": b64(audit.public_key().public_bytes_raw()),
        "triage": did(Ed25519PrivateKey.generate().public_key()),
        "oncall": did(Ed25519PrivateKey.generate().public_key()),
    }))


def identities(directory: Path) -> dict:
    return json.loads((directory / "identities.json").read_bytes())


def issue(directory: Path, role: str, *, incident: str | None = None, clock=time.time) -> str:
    if role not in {"triage", "oncall"} or (role == "oncall" and not incident):
        raise ValueError("On-call credentials require an incident reference")
    operator = Ed25519PrivateKey.from_private_bytes((directory / "operator.key").read_bytes())
    now = int(clock())
    claims = canonical({
        "aud": AUDIENCE,
        "iss": did(operator.public_key()),
        "sub": identities(directory)[role],
        "scope": "incident-responder" if role == "oncall" else "read-only",
        "incident": incident,
        "iat": now,
        "exp": now + (INCIDENT_TTL if role == "oncall" else 3600),
        "jti": secrets.token_hex(16),
    })
    return b64(claims) + "." + b64(operator.sign(b"credential:" + claims))


def authenticate(header: str, config: dict, now: float) -> dict | None:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or len(token) > 4096:
        return None
    try:
        payload, signature = token.split(".")
        claims_bytes = unb64(payload)
        operator = Ed25519PublicKey.from_public_bytes(unb64(config["operator_key"]))
        operator.verify(unb64(signature), b"credential:" + claims_bytes)
        claims = json.loads(claims_bytes)
        if claims["aud"] != AUDIENCE or claims["iss"] != did(operator):
            return None
        if not claims["iat"] <= now < claims["exp"]:
            return None
        if claims["scope"] == "read-only" and claims["sub"] == config["triage"]:
            return claims
        if (claims["scope"] == "incident-responder" and claims["sub"] == config["oncall"]
                and claims["incident"] and claims["exp"] - claims["iat"] <= INCIDENT_TTL):
            return claims
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return None
    return None


class Audit:
    def __init__(self, directory: Path):
        self.path = directory / "audit.jsonl"
        self.signer = Ed25519PrivateKey.from_private_bytes((directory / "audit.key").read_bytes())
        self.public = Ed25519PublicKey.from_public_bytes(unb64(identities(directory)["audit_key"]))
        if self.signer.public_key().public_bytes_raw() != self.public.public_bytes_raw():
            raise ValueError("Audit signer does not match the configured verification key")
        self.previous, self.count = verify_audit(directory)

    def record(self, **fields) -> None:
        event = {"sequence": self.count + 1, "previous": self.previous, **fields}
        signature = self.signer.sign(b"audit:" + canonical(event))
        line = canonical({"event": event, "signature": b64(signature)})
        with self.path.open("ab") as audit_log:
            audit_log.write(line + b"\n")
        self.previous = hashlib.sha256(line).hexdigest()
        self.count += 1


def verify_audit(directory: Path) -> tuple[str | None, int]:
    public = Ed25519PublicKey.from_public_bytes(unb64(identities(directory)["audit_key"]))
    path = directory / "audit.jsonl"
    previous = None
    count = 0
    if path.exists():
        with path.open("rb") as audit_log:
            for count, line in enumerate(audit_log, 1):
                record = json.loads(line)
                event = record["event"]
                public.verify(unb64(record["signature"]), b"audit:" + canonical(event))
                if event["sequence"] != count or event["previous"] != previous:
                    raise ValueError(f"Broken audit chain at record {count}")
                previous = hashlib.sha256(line.rstrip(b"\n")).hexdigest()
    return previous, count
