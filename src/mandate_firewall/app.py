"""FastAPI app and the demo dashboard."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from . import scenarios
from .engine import authorize as run_authorize
from .models import AuthorizeRequest, RegisterRequest, RegisterResponse, SessionResponse
from .state import FirewallError, FirewallState

STATIC = Path(__file__).parent / "static"


def create_app(state: FirewallState | None = None, *, demo_mode: bool = True) -> FastAPI:
    firewall = state or FirewallState()

    app = FastAPI(
        title="Mandate Firewall",
        version="0.1.0",
        description="Pre-signature authorization for AI-agent payments.",
    )
    app.state.firewall = firewall

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/health")
    def health() -> dict:
        return {"ok": True, "mandates": len(firewall.mandates), "audit": len(firewall.audit)}

    @app.post("/v1/authorize")
    def authorize(request: AuthorizeRequest) -> dict:
        decision = run_authorize(
            firewall,
            mandate=request.mandate,
            issuer_public_key=request.issuerPublicKey,
            payment=request.payment,
            session_id=request.sessionId,
            idempotency_key=request.idempotencyKey,
        )
        return decision.to_dict()

    @app.post("/v1/mandates", response_model=RegisterResponse)
    def register(request: RegisterRequest) -> RegisterResponse:
        try:
            signed = firewall.register(request.mandate, request.issuerPublicKey)
        except FirewallError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": exc.code, "detail": exc.detail},
            ) from exc
        body = signed.mandate
        return RegisterResponse(
            mandateId=body.mandate_id,
            subject=body.subject,
            depth=body.delegation.depth if body.delegation else 0,
            purpose=body.purpose,
        )

    @app.get("/v1/audit")
    def audit(limit: int = 50) -> list[dict]:
        return list(reversed(firewall.audit[-max(1, min(limit, 500)) :]))

    @app.get("/v1/sessions/{session_id}", response_model=SessionResponse)
    def session(session_id: str) -> SessionResponse:
        current = firewall.sessions.get(session_id)
        return SessionResponse(
            sessionId=session_id,
            spent=str(current.spent if current else 0),
            uses=current.uses if current else 0,
            objects=len(current.objects) if current else 0,
        )

    @app.get("/v1/scenarios")
    def list_scenarios() -> list[dict]:
        if not demo_mode:
            raise HTTPException(status_code=404)
        return [
            {"name": item.name, "description": item.description}
            for item in scenarios.SCENARIOS.values()
        ]

    @app.post("/v1/scenarios/{name}")
    def run_scenario(name: str) -> dict:
        if not demo_mode:
            raise HTTPException(status_code=404)
        try:
            return scenarios.run_scenario(firewall, name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="unknown scenario") from exc

    @app.post("/v1/reset")
    def reset() -> dict:
        if not demo_mode:
            raise HTTPException(status_code=404)
        firewall.reset()
        return {"ok": True}

    return app
