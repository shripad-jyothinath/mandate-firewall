"""Signed receipts for every decision, allow or deny.

A receipt is a small canonical body plus an Ed25519 signature from the
firewall. It is evidence that this gate saw this object and made this call at
this time. It is not a proof that the payment settled.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from mandate_spec import PrivateKeyFile, PublicKeyFile
from mandate_spec.codec import b64decode, b64encode, canonical_bytes


def payment_hash(payment: dict) -> str:
    digest = hashlib.sha256(canonical_bytes(payment)).hexdigest()
    return f"sha256:{digest}"


def make_receipt(
    key: PrivateKeyFile,
    *,
    at: datetime,
    mandate_id: str,
    subject: str,
    session_id: str,
    allow: bool,
    codes: list[str],
    payment: dict,
    sequence: int,
) -> dict[str, Any]:
    body = {
        "receiptId": f"rcpt_{uuid.uuid4().hex[:20]}",
        "issuedAt": at.isoformat(),
        "mandateId": mandate_id,
        "subject": subject,
        "sessionId": session_id,
        "decision": "allow" if allow else "deny",
        "codes": sorted(codes),
        "paymentHash": payment_hash(payment),
        "sequence": sequence,
    }
    private = Ed25519PrivateKey.from_private_bytes(b64decode(key.private_key))
    signature = private.sign(canonical_bytes(body))
    return {
        **body,
        "signature": {
            "alg": "Ed25519",
            "keyId": key.key_id,
            "value": b64encode(signature),
        },
    }


def verify_receipt(receipt: dict, key: PublicKeyFile) -> None:
    signature = receipt.get("signature")
    if not isinstance(signature, dict):
        raise ValueError("receipt has no signature")
    if signature.get("keyId") != key.key_id:
        raise ValueError("receipt was signed by a different key")
    body = {k: v for k, v in receipt.items() if k != "signature"}
    public = Ed25519PublicKey.from_public_bytes(b64decode(key.public_key))
    try:
        public.verify(b64decode(signature["value"]), canonical_bytes(body))
    except InvalidSignature as exc:
        raise ValueError("receipt signature does not verify") from exc
