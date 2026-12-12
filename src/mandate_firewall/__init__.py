"""Mandate Firewall: a pre-signature gate for AI-agent payments."""

from .app import create_app
from .engine import Decision, authorize
from .receipts import verify_receipt
from .state import FirewallError, FirewallState

__all__ = [
    "Decision",
    "FirewallError",
    "FirewallState",
    "authorize",
    "create_app",
    "verify_receipt",
]

__version__ = "0.1.0"
