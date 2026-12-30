"""Live reproducible throughput, attack-matrix, and bounded-cache benchmark for webhook-hmac-replay-kit."""

from __future__ import annotations

import json
import platform
import time
from typing import Any, Dict, List

from .replay import ReplayNonceStore
from .schemes import SUPPORTED_SCHEMES, sign_webhook, verify_webhook


def run_benchmark(*, verifications: int = 10000, cache_cap: int = 10000, cache_inserts: int = 15000) -> Dict[str, Any]:
    now_ts = 1798624800  # 2026-12-30T10:00:00Z
    active_key = "demo-webhook-signing-material-active-v2"
    old_key = "demo-webhook-signing-material-legacy-v1"
    keys = [active_key, old_key]

    # 1. Pre-sign 10,000 unique webhook deliveries across all 4 production schemes
    per_scheme = verifications // len(SUPPORTED_SCHEMES)
    prepared = []
    for s_idx, scheme in enumerate(SUPPORTED_SCHEMES):
        for i in range(per_scheme):
            body = json.dumps(
                {"id": f"evt_{s_idx}_{i:05d}", "type": "invoice.paid", "amount_cents": 4900 + i},
                separators=(",", ":"),
            ).encode("utf-8")
            hdrs = sign_webhook(scheme, body, active_key, timestamp=now_ts, delivery_id=f"deliv-{s_idx}-{i:05d}")
            prepared.append((scheme, body, hdrs))

    store = ReplayNonceStore(max_entries=cache_cap, ttl_sec=600.0)
    t0 = time.perf_counter()
    ok_count = 0
    for scheme, body, hdrs in prepared:
        res = verify_webhook(scheme, body, hdrs, keys, now=now_ts, tolerance_sec=300, replay_store=store)
        if res.ok:
            ok_count += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    verifs_per_sec = round((len(prepared) / elapsed_ms) * 1000.0, 1) if elapsed_ms > 0 else 0.0

    # 2. Planted attack matrix (8 distinct attack vectors + 1 key-rotation grace pass)
    base_body = b'{"event":"payment.succeeded","amount":19900,"currency":"usd"}'
    stripe_hdrs = sign_webhook("stripe", base_body, active_key, timestamp=now_ts)
    github_hdrs = sign_webhook("github", base_body, active_key, delivery_id="gh-evt-001")
    slack_hdrs = sign_webhook("slack", base_body, active_key, timestamp=now_ts)
    shopify_hdrs = sign_webhook("shopify", base_body, active_key, delivery_id="shop-evt-001")

    atk_store = ReplayNonceStore(max_entries=1024, ttl_sec=600.0)
    # Seed legitimate delivery once so replay attack can be tested
    seed_ok = verify_webhook("stripe", base_body, stripe_hdrs, keys, now=now_ts, tolerance_sec=300, replay_store=atk_store).ok

    tampered_body = bytearray(base_body)
    tampered_body[10] ^= 0x01
    reserialized_body = json.dumps(json.loads(base_body.decode("utf-8"))).encode("utf-8")  # adds spaces after : and ,

    attack_cases = [
        (
            "tampered_1byte_body",
            verify_webhook("stripe", bytes(tampered_body), stripe_hdrs, keys, now=now_ts),
            "SIGNATURE_MISMATCH",
        ),
        (
            "reserialized_whitespace_json",
            verify_webhook("github", reserialized_body, github_hdrs, keys, now=now_ts),
            "JSON_RESERIALIZATION_MISMATCH",
        ),
        (
            "expired_gt_300s_timestamp",
            verify_webhook(
                "stripe",
                base_body,
                sign_webhook("stripe", base_body, active_key, timestamp=now_ts - 301),
                keys,
                now=now_ts,
                tolerance_sec=300,
            ),
            "TIMESTAMP_EXPIRED",
        ),
        (
            "future_skewed_gt_300s_timestamp",
            verify_webhook(
                "slack",
                base_body,
                sign_webhook("slack", base_body, active_key, timestamp=now_ts + 305),
                keys,
                now=now_ts,
                tolerance_sec=300,
            ),
            "TIMESTAMP_FUTURE_SKEW",
        ),
        (
            "duplicate_replay_nonce",
            verify_webhook("stripe", base_body, stripe_hdrs, keys, now=now_ts + 5, tolerance_sec=300, replay_store=atk_store),
            "REPLAY_DETECTED",
        ),
        (
            "wrong_scheme_prefix_github",
            verify_webhook("github", base_body, {"X-Hub-Signature-256": "sha1=" + "a" * 64}, keys, now=now_ts),
            "INVALID_SCHEME_PREFIX",
        ),
        (
            "wrong_scheme_prefix_slack",
            verify_webhook(
                "slack",
                base_body,
                {"X-Slack-Request-Timestamp": str(now_ts), "X-Slack-Signature": "v1=" + "a" * 64},
                keys,
                now=now_ts,
            ),
            "INVALID_SCHEME_PREFIX",
        ),
        (
            "invalid_base64_shopify",
            verify_webhook("shopify", base_body, {"X-Shopify-Hmac-Sha256": "!!!not-base64!!!"}, keys, now=now_ts),
            "MALFORMED_SIGNATURE",
        ),
    ]
    caught = sum(1 for _, r, exp_code in attack_cases if (not r.ok) and r.code == exp_code)

    # Key-rotation grace pass: webhook signed with legacy key still verifies against [active_key, old_key]
    rot_hdrs = sign_webhook("stripe", base_body, old_key, timestamp=now_ts)
    rot_res = verify_webhook("stripe", base_body, rot_hdrs, keys, now=now_ts, tolerance_sec=300)
    shopify_ok = verify_webhook("shopify", base_body, shopify_hdrs, keys, now=now_ts).ok
    slack_ok = verify_webhook("slack", base_body, slack_hdrs, keys, now=now_ts).ok

    # 3. Bounded O(1) replay cache cap verification: insert 15,000 unique nonces into 10,000-entry store
    cap_store = ReplayNonceStore(max_entries=cache_cap, ttl_sec=600.0)
    t_cap0 = time.perf_counter()
    for i in range(cache_inserts):
        cap_store.check_and_record(f"nonce-{i:06d}", now=float(now_ts))
    cap_ms = (time.perf_counter() - t_cap0) * 1000.0
    cap_stats = cap_store.stats()

    return {
        "python_version": platform.python_version(),
        "schemes_supported": list(SUPPORTED_SCHEMES),
        "throughput_benchmark": {
            "verifications_total": len(prepared),
            "verifications_passed": ok_count,
            "elapsed_ms": round(elapsed_ms, 3),
            "verifications_per_sec": verifs_per_sec,
            "replay_store_entries": len(store),
        },
        "attack_detection_matrix": {
            "seed_legitimate_passed": seed_ok and shopify_ok and slack_ok,
            "attacks_caught": caught,
            "attacks_total": len(attack_cases),
            "catch_rate_pct": round((caught / len(attack_cases)) * 100.0, 2),
            "key_rotation_grace_passed": rot_res.ok and rot_res.matched_key_index == 1,
            "cases": {name: {"rejected": not r.ok, "code": r.code, "json_hint": r.json_reserialization_hint} for name, r, _ in attack_cases},
        },
        "bounded_cache_benchmark": {
            "unique_inserts": cache_inserts,
            "max_entries_cap": cache_cap,
            "final_entries": cap_stats.current_entries,
            "cap_evictions": cap_stats.cap_evictions,
            "cap_enforced": cap_stats.current_entries == cache_cap and cap_stats.cap_evictions == (cache_inserts - cache_cap),
            "elapsed_ms": round(cap_ms, 3),
        },
    }
