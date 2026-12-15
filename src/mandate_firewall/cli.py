"""CLI: serve the firewall, run the scenarios, verify a receipt."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mandate_spec import PublicKeyFile

from .receipts import verify_receipt
from .scenarios import SCENARIOS, run_all
from .state import FirewallState

EXPECTED = {
    "safe-payment": True,
    "over-limit": False,
    "wrong-payee": False,
    "permit2-destination": False,
    "unlimited-approval": False,
    "x402-mismatch": False,
    "replay": False,
    "budget": False,
    "delegation": True,
    "forged-child": False,
}


def _demo() -> int:
    state = FirewallState()
    results = run_all(state)
    width = max(len(item["name"]) for item in results) + 2
    print(f"{'scenario'.ljust(width)} {'decision':<8} codes")
    failures = 0
    for item in results:
        expected = EXPECTED.get(item["name"], False)
        ok = item["allow"] == expected
        failures += 0 if ok else 1
        codes = ", ".join(item["codes"]) or "-"
        print(
            f"{item['name'].ljust(width)} "
            f"{'ALLOW' if item['allow'] else 'DENY':<8} {codes}"
        )
    print(f"\n{len(results) - failures}/{len(results)} scenarios behaved as expected")
    return 0 if failures == 0 else 1


def _serve(host: str, port: int) -> int:
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(), host=host, port=port)
    return 0


def _verify(path: str, public_path: str) -> int:
    receipt = json.loads(Path(path).read_text())
    public = PublicKeyFile.from_dict(json.loads(Path(public_path).read_text()))
    try:
        verify_receipt(receipt, public)
    except ValueError as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1
    print(f"valid: {receipt['receiptId']}")
    print(f"decision: {receipt['decision']}")
    print(f"mandate: {receipt['mandateId']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mandate-firewall", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the API and dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8403)

    sub.add_parser("demo", help="run every scenario in-process")

    sub.add_parser("scenarios", help="list scenario names")

    verify = sub.add_parser("verify-receipt", help="check a signed receipt")
    verify.add_argument("receipt")
    verify.add_argument("--public-key", required=True)

    args = parser.parse_args(argv)

    if args.command == "serve":
        return _serve(args.host, args.port)
    if args.command == "demo":
        return _demo()
    if args.command == "scenarios":
        for name, item in SCENARIOS.items():
            print(f"{name}: {item.description}")
        return 0
    if args.command == "verify-receipt":
        return _verify(args.receipt, args.public_key)
    return 2


if __name__ == "__main__":
    sys.exit(main())
