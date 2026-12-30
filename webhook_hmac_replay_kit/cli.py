"""CLI entry point for webhook-hmac-replay-kit (sign, verify, bench)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .bench import run_benchmark
from .schemes import SUPPORTED_SCHEMES, sign_webhook, verify_webhook


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webhook-hmac-replay-kit",
        description="Constant-time HMAC webhook signer, verifier, and bounded O(1) replay guard for Stripe, GitHub, Slack, and Shopify.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp_s = sub.add_parser("sign", help="Generate spec-compliant HMAC webhook headers for a raw payload file")
    sp_s.add_argument("--scheme", required=True, choices=list(SUPPORTED_SCHEMES))
    sp_s.add_argument("--body-file", required=True, type=Path, help="Raw HTTP body file")
    sp_s.add_argument("--key", required=True, help="Signing key material")
    sp_s.add_argument("--timestamp", type=int, default=None, help="Optional Unix timestamp (Stripe/Slack)")
    sp_s.add_argument("--delivery-id", default=None, help="Optional delivery/webhook ID (GitHub/Shopify)")

    sp_v = sub.add_parser("verify", help="Verify raw payload bytes + JSON headers file (exits 0 OK, 2 rejected)")
    sp_v.add_argument("--scheme", required=True, choices=list(SUPPORTED_SCHEMES))
    sp_v.add_argument("--body-file", required=True, type=Path, help="Raw HTTP body file")
    sp_v.add_argument("--headers-json", required=True, type=Path, help="JSON object of HTTP headers")
    sp_v.add_argument("--key", action="append", required=True, help="Signing key (repeatable for key rotation)")
    sp_v.add_argument("--now", type=int, default=None, help="Optional Unix timestamp for deterministic skew check")
    sp_v.add_argument("--tolerance", type=int, default=300, help="Timestamp skew tolerance in seconds (default: 300)")

    sp_b = sub.add_parser("bench", help="Run 10,000-verification throughput, 8-attack matrix, and bounded cache benchmark")
    sp_b.add_argument("--verifications", type=int, default=10000)
    sp_b.add_argument("--cache-cap", type=int, default=10000)
    sp_b.add_argument("--cache-inserts", type=int, default=15000)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "sign":
            raw_body = args.body_file.read_bytes()
            hdrs = sign_webhook(
                args.scheme,
                raw_body,
                args.key,
                timestamp=args.timestamp,
                delivery_id=args.delivery_id,
            )
            print(json.dumps(hdrs, indent=2))
            return 0

        if args.command == "verify":
            raw_body = args.body_file.read_bytes()
            hdrs = json.loads(args.headers_json.read_text(encoding="utf-8"))
            res = verify_webhook(
                args.scheme,
                raw_body,
                hdrs,
                args.key,
                now=args.now,
                tolerance_sec=args.tolerance,
            )
            print(json.dumps(res.to_dict(), indent=2))
            return 0 if res.ok else 2

        if args.command == "bench":
            rep = run_benchmark(
                verifications=args.verifications,
                cache_cap=args.cache_cap,
                cache_inserts=args.cache_inserts,
            )
            print(json.dumps(rep, indent=2))
            return 0

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0
