"""Firewall state: registered mandates, sessions, audit log, idempotency."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from authority_closure import Effect, PaymentObject, nonces_for, total_exposure
from mandate_spec import (
    MandateError,
    PublicKeyFile,
    SignedMandate,
    check,
    check_narrowing,
    generate_keypair,
    verify_mandate,
)


class FirewallError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class Session:
    objects: list[PaymentObject] = field(default_factory=list)
    spent: int = 0
    nonces: set[str] = field(default_factory=set)

    @property
    def uses(self) -> int:
        return len(self.objects)

    def record(self, obj: PaymentObject, effects: list[Effect]) -> None:
        self.objects.append(obj)
        self.spent += total_exposure(effects)
        self.nonces.update(nonces_for(obj))


def _verified(signed_raw: dict, issuer_public_raw: dict) -> tuple[SignedMandate, PublicKeyFile]:
    try:
        signed = SignedMandate.from_dict(signed_raw)
        public = PublicKeyFile.from_dict(issuer_public_raw)
        verify_mandate(signed, public)
    except (MandateError, KeyError, TypeError, ValueError) as exc:
        code = getattr(exc, "code", "mandate.malformed")
        detail = getattr(exc, "detail", str(exc))
        raise FirewallError(code, detail) from exc

    if signed.mandate.issuer != public.key_id:
        raise FirewallError(
            "mandate.issuer",
            f"mandate says issuer {signed.mandate.issuer}, key is {public.key_id}",
        )
    return signed, public


@dataclass
class FirewallState:
    clock: Callable[[], datetime] = field(
        default_factory=lambda: lambda: datetime.now(timezone.utc)
    )
    mandates: dict[str, SignedMandate] = field(default_factory=dict)
    keys: dict[str, PublicKeyFile] = field(default_factory=dict)
    sessions: dict[str, Session] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)
    idempotency: dict[str, Any] = field(default_factory=dict)
    firewall_key: Any = field(default_factory=generate_keypair)
    lock: threading.RLock = field(
        default_factory=threading.RLock, repr=False, compare=False
    )

    def reset(self) -> None:
        with self.lock:
            self.mandates.clear()
            self.keys.clear()
            self.sessions.clear()
            self.audit.clear()
            self.idempotency.clear()

    def session(self, session_id: str) -> Session:
        with self.lock:
            if session_id not in self.sessions:
                self.sessions[session_id] = Session()
            return self.sessions[session_id]

    def register(self, signed_raw: dict, issuer_public_raw: dict) -> SignedMandate:
        """Verify a mandate and, if it is delegated, its immediate parent.

        Every parent was itself checked when it was registered, so one hop is
        enough as long as registration is the only way in. The capstone does
        not accept mandates that skipped registration.
        """
        with self.lock:
            signed, public = _verified(signed_raw, issuer_public_raw)
            mandate = signed.mandate

            if mandate.mandate_id in self.mandates:
                return self.mandates[mandate.mandate_id]

            errors = [issue for issue in check(mandate) if issue.severity == "error"]
            if errors:
                raise FirewallError(errors[0].code, errors[0].detail)

            if mandate.delegation is not None:
                parent = self.mandates.get(mandate.delegation.parent_id)
                if parent is None:
                    raise FirewallError(
                        "chain.unknown_parent",
                        f"parent {mandate.delegation.parent_id} is not registered",
                    )
                issues = check_narrowing(parent.mandate, mandate)
                if issues:
                    raise FirewallError(issues[0].code, issues[0].detail)

            self.mandates[mandate.mandate_id] = signed
            self.keys[public.key_id] = public
            return signed

    def get_or_register(self, signed_raw: dict, issuer_public_raw: dict) -> SignedMandate:
        try:
            mandate_id = signed_raw["mandate"]["mandateId"]
        except (KeyError, TypeError) as exc:
            raise FirewallError("mandate.malformed", "missing mandate.mandateId") from exc

        with self.lock:
            if mandate_id in self.mandates:
                # A known mandate still has to arrive with a valid signature.
                # The stored body is what the firewall trusts, not this copy.
                _verified(signed_raw, issuer_public_raw)
                return self.mandates[mandate_id]

            return self.register(signed_raw, issuer_public_raw)

    def audit_entry(
        self,
        *,
        at: datetime,
        session_id: str,
        mandate_id: str,
        subject: str,
        allow: bool,
        codes: list[str],
        receipt_id: str,
    ) -> None:
        self.audit.append(
            {
                "sequence": len(self.audit) + 1,
                "at": at.isoformat(),
                "sessionId": session_id,
                "mandateId": mandate_id,
                "subject": subject,
                "decision": "allow" if allow else "deny",
                "codes": codes,
                "receiptId": receipt_id,
            }
        )
