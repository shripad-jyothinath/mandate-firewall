"""Request models for the HTTP API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AuthorizeRequest(BaseModel):
    mandate: dict[str, Any]
    payment: dict[str, Any]
    issuerPublicKey: dict[str, Any]
    sessionId: str = Field(default="default", min_length=1, max_length=120)
    idempotencyKey: str | None = Field(default=None, max_length=200)


class RegisterRequest(BaseModel):
    mandate: dict[str, Any]
    issuerPublicKey: dict[str, Any]


class RegisterResponse(BaseModel):
    mandateId: str
    subject: str
    depth: int
    purpose: str


class SessionResponse(BaseModel):
    sessionId: str
    spent: str
    uses: int
    objects: int
