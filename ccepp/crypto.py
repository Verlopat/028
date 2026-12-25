"""Domain-separated canonical commitments and Ed25519 operations.

Only synthetic demonstration keys may be derived deterministically. Never import
these keys into a public blockchain or use them to sign production evidence.
"""
from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = {
    "evidence": b"CCEPP-EVIDENCE-v1\x00",
    "passport": b"CCEPP-PASSPORT-v1\x00",
    "relay": b"CCEPP-RELAY-v1\x00",
    "committee": b"CCEPP-COMMITTEE-v1\x00",
    "artifact": b"CCEPP-ARTIFACT-v1\x00",
    "source": b"CCEPP-SOURCE-v1\x00",
    "report_id": b"CCEPP-REPORT-ID-v1\x00",
    "synthetic_key": b"CCEPP-SYNTHETIC-KEY-v1\x00",
}


def _normalize(value):
    if isinstance(value, Mapping):
        result = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("JSON object keys must be strings")
            normalized = unicodedata.normalize("NFC", k)
            if normalized in result:
                raise ValueError("duplicate key after Unicode normalization")
            result[normalized] = _normalize(v)
        return result
    if isinstance(value, list):
        return [_normalize(i) for i in value]
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise TypeError(f"unsupported canonical value {type(value).__name__}")


def canonical(value) -> bytes:
    """Deterministic subset of JSON; rejects non-finite floats."""
    return json.dumps(_normalize(value), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def parse_json(raw: str | bytes):
    def no_dupes(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError(f"duplicate JSON key {k!r}")
            result[k] = v
        return result
    return json.loads(raw, object_pairs_hook=no_dupes,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def hash_bytes(kind: str, data: bytes) -> bytes:
    return hashlib.sha256(DOMAIN[kind] + data).digest()


def hash_obj(kind: str, obj) -> str:
    return "0x" + hash_bytes(kind, canonical(obj)).hex()


def demo_key(seed: int, role: str, index: int = 0) -> Ed25519PrivateKey:
    material = hash_bytes("synthetic_key", canonical([seed, role, index]))
    return Ed25519PrivateKey.from_private_bytes(material)


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw).hex()


def key_id(public: str) -> str:
    return "0x" + hashlib.sha256(bytes.fromhex(public)).hexdigest()


def sign_obj(key: Ed25519PrivateKey, kind: str, obj) -> str:
    return "0x" + key.sign(hash_bytes(kind, canonical(obj))).hex()


def verify_obj(public: str, kind: str, obj, signature: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public.removeprefix("0x"))).verify(
            bytes.fromhex(signature.removeprefix("0x")), hash_bytes(kind, canonical(obj)))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def compact_bytes(obj) -> int:
    return len(canonical(obj))

def source_locator(source: dict) -> str:
    """Hash only immutable event coordinates, excluding the asserted digest.

    A conflicting digest for the same event must not bypass replay protection.
    """
    fields = ("chain_id", "contract", "source_issuer", "tx_hash",
              "block_hash", "block_number", "transaction_index", "event_index")
    return hash_obj("source", {k: source[k] for k in fields})
