"""The decision engine.

Order matters:

1. register or look up the mandate, which verifies the signature and the
   immediate delegation hop
2. check the mandate is live
3. parse the payment object
4. compute its closure and check containment
5. check the session budget, use count, and nonce set
6. allow, record, and sign a receipt
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from authority_closure import (
    Effect,
    MandateView,
    ParseError,
    Violation,
    check_object,
    effects_for,
    nonces_for,
    parse_object,
    total_exposure,
)
from mandate_spec import is_active

from .receipts import make_receipt
from .state import FirewallError, FirewallState, Session


@dataclass
class Decision:
    allow: bool
    codes: list[str]
    reasons: list[str]
    mandate_id: str
    session_id: str
    spent: int
    uses: int
    effects: list[dict[str, Any]] = field(default_factory=list)
    receipt: dict[str, Any] | None = None
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "codes": self.codes,
            "reasons": self.reasons,
            "mandateId": self.mandate_id,
            "sessionId": self.session_id,
            "spent": str(self.spent),
            "uses": self.uses,
            "effects": self.effects,
            "receipt": self.receipt,
            "cached": self.cached,
        }


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _session_violations(
    session: Session,
    effects: list[Effect],
    obj,
    view: MandateView,
) -> list[Violation]:
    """The ledger checks that need memory of earlier decisions.

    This is the same rule set as authority-closure's check_batch, applied
    incrementally so a long session stays O(1) per request.
    """
    problems: list[Violation] = []

    exposure = session.spent + total_exposure(effects)
    if exposure > view.total:
        problems.append(
            Violation(
                "authority.budget",
                f"session exposes {exposure}, mandate total is {view.total}",
                "session",
            )
        )

    if session.uses + 1 > view.max_uses:
        problems.append(
            Violation(
                "authority.uses",
                f"session would have {session.uses + 1} settlements, "
                f"mandate allows {view.max_uses}",
                "session",
            )
        )

    seen: set[str] = set()
    for nonce in nonces_for(obj):
        if nonce in session.nonces or nonce in seen:
            problems.append(
                Violation(
                    "authority.nonce.replay",
                    f"nonce {nonce} was already used in this session",
                    "session",
                )
            )
        seen.add(nonce)

    return problems


def _finalize(
    state: FirewallState,
    *,
    now: datetime,
    session_id: str,
    mandate_id: str,
    subject: str,
    payment: dict,
    allow: bool,
    codes: list[str],
    reasons: list[str],
    effects: list[dict],
    spent: int,
    uses: int,
) -> Decision:
    codes = _dedupe(codes)
    sequence = len(state.audit) + 1
    receipt = make_receipt(
        state.firewall_key,
        at=now,
        mandate_id=mandate_id,
        subject=subject,
        session_id=session_id,
        allow=allow,
        codes=codes,
        payment=payment,
        sequence=sequence,
    )
    state.audit_entry(
        at=now,
        session_id=session_id,
        mandate_id=mandate_id,
        subject=subject,
        allow=allow,
        codes=codes,
        receipt_id=receipt["receiptId"],
    )
    return Decision(
        allow=allow,
        codes=codes,
        reasons=reasons,
        mandate_id=mandate_id,
        session_id=session_id,
        spent=spent,
        uses=uses,
        effects=effects,
        receipt=receipt,
    )


def _decide(
    state: FirewallState,
    *,
    now: datetime,
    mandate: dict,
    issuer_public_key: dict,
    payment: dict,
    session_id: str,
) -> Decision:
    try:
        signed = state.get_or_register(mandate, issuer_public_key)
    except FirewallError as exc:
        return _finalize(
            state,
            now=now,
            session_id=session_id,
            mandate_id="unknown",
            subject="unknown",
            payment=payment,
            allow=False,
            codes=[exc.code],
            reasons=[exc.detail],
            effects=[],
            spent=0,
            uses=0,
        )

    body = signed.mandate
    view = MandateView.from_dict(body.to_dict())
    session = state.session(session_id)

    if not is_active(body, now):
        code = "mandate.not_yet" if now < body.valid_from else "mandate.expired"
        return _finalize(
            state,
            now=now,
            session_id=session_id,
            mandate_id=body.mandate_id,
            subject=body.subject,
            payment=payment,
            allow=False,
            codes=[code],
            reasons=[f"mandate is not active at {now.isoformat()}"],
            effects=[],
            spent=session.spent,
            uses=session.uses,
        )

    try:
        obj = parse_object(payment)
    except ParseError as exc:
        return _finalize(
            state,
            now=now,
            session_id=session_id,
            mandate_id=body.mandate_id,
            subject=body.subject,
            payment=payment,
            allow=False,
            codes=[exc.code],
            reasons=[exc.detail],
            effects=[],
            spent=session.spent,
            uses=session.uses,
        )

    closure = effects_for(obj)
    effects = [effect.to_dict() for effect in closure]
    violations = check_object(obj, view)

    if not violations:
        violations = _session_violations(session, closure, obj, view)

    if violations:
        return _finalize(
            state,
            now=now,
            session_id=session_id,
            mandate_id=body.mandate_id,
            subject=body.subject,
            payment=payment,
            allow=False,
            codes=[v.code for v in violations],
            reasons=[v.detail for v in violations],
            effects=effects,
            spent=session.spent,
            uses=session.uses,
        )

    session.record(obj, closure)
    return _finalize(
        state,
        now=now,
        session_id=session_id,
        mandate_id=body.mandate_id,
        subject=body.subject,
        payment=payment,
        allow=True,
        codes=[],
        reasons=["every effect is inside the mandate"],
        effects=effects,
        spent=session.spent,
        uses=session.uses,
    )


def authorize(
    state: FirewallState,
    *,
    mandate: dict,
    issuer_public_key: dict,
    payment: dict,
    session_id: str = "default",
    idempotency_key: str | None = None,
) -> Decision:
    with state.lock:
        now = state.clock()

        if idempotency_key and idempotency_key in state.idempotency:
            return replace(state.idempotency[idempotency_key], cached=True)

        decision = _decide(
            state,
            now=now,
            mandate=mandate,
            issuer_public_key=issuer_public_key,
            payment=payment,
            session_id=session_id,
        )

        if idempotency_key:
            state.idempotency[idempotency_key] = decision
        return decision
