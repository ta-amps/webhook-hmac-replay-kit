"""Comprehensive unittest suite for webhook-hmac-replay-kit."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from webhook_hmac_replay_kit.bench import run_benchmark
from webhook_hmac_replay_kit.cli import main as cli_main
from webhook_hmac_replay_kit.replay import ReplayNonceStore
from webhook_hmac_replay_kit.schemes import SUPPORTED_SCHEMES, sign_webhook, verify_webhook


class TestWebhookHMACReplayKit(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1798624800  # 2026-12-30T10:00:00Z
        self.k_new = "unit-test-signing-material-primary"
        self.k_old = "unit-test-signing-material-previous"
        self.body = b'{"id":"evt_42","type":"charge.succeeded","amount":2500}'

    def test_all_four_schemes_roundtrip_and_case_insensitive_headers(self) -> None:
        store = ReplayNonceStore(max_entries=100, ttl_sec=600.0)
        for scheme in SUPPORTED_SCHEMES:
            hdrs = sign_webhook(scheme, self.body, self.k_new, timestamp=self.now, delivery_id=f"d-{scheme}")
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            res = verify_webhook(scheme, self.body, lower_hdrs, self.k_new, now=self.now, replay_store=store)
            self.assertTrue(res.ok, msg=f"{scheme} failed: {res}")
            self.assertEqual(res.matched_key_index, 0)

            # Replaying the exact same verified request is blocked
            rep = verify_webhook(scheme, self.body, lower_hdrs, self.k_new, now=self.now + 10, replay_store=store)
            self.assertFalse(rep.ok)
            self.assertEqual(rep.code, "REPLAY_DETECTED")

    def test_stripe_multi_signature_and_key_rotation(self) -> None:
        # Both multi-v1 header AND server key rotation list [k_new, k_old]
        hdrs_multi = sign_webhook("stripe", self.body, self.k_old, timestamp=self.now, extra_keys=[self.k_new])
        res = verify_webhook("stripe", self.body, hdrs_multi, [self.k_new], now=self.now)
        self.assertTrue(res.ok)

        hdrs_old_only = sign_webhook("stripe", self.body, self.k_old, timestamp=self.now)
        res_rot = verify_webhook("stripe", self.body, hdrs_old_only, [self.k_new, self.k_old], now=self.now)
        self.assertTrue(res_rot.ok)
        self.assertEqual(res_rot.matched_key_index, 1)

    def test_tampered_body_and_json_reserialization_pitfall_detection(self) -> None:
        hdrs = sign_webhook("github", self.body, self.k_new)
        # 1-byte tamper
        bad = bytearray(self.body)
        bad[-2] ^= 0x01
        r_tamper = verify_webhook("github", bytes(bad), hdrs, self.k_new)
        self.assertFalse(r_tamper.ok)
        self.assertEqual(r_tamper.code, "SIGNATURE_MISMATCH")
        self.assertFalse(r_tamper.json_reserialization_hint)

        # JSON re-serialized with whitespace (classic FastAPI/Flask pitfall) -> strictly rejected WITH diagnostic hint
        pretty = json.dumps(json.loads(self.body.decode("utf-8"))).encode("utf-8")
        r_json = verify_webhook("github", pretty, hdrs, self.k_new)
        self.assertFalse(r_json.ok)
        self.assertEqual(r_json.code, "JSON_RESERIALIZATION_MISMATCH")
        self.assertTrue(r_json.json_reserialization_hint)

    def test_timestamp_expired_and_future_skew_rejected(self) -> None:
        for scheme in ("stripe", "slack"):
            old_hdrs = sign_webhook(scheme, self.body, self.k_new, timestamp=self.now - 301)
            r_old = verify_webhook(scheme, self.body, old_hdrs, self.k_new, now=self.now, tolerance_sec=300)
            self.assertFalse(r_old.ok)
            self.assertEqual(r_old.code, "TIMESTAMP_EXPIRED")

            fut_hdrs = sign_webhook(scheme, self.body, self.k_new, timestamp=self.now + 301)
            r_fut = verify_webhook(scheme, self.body, fut_hdrs, self.k_new, now=self.now, tolerance_sec=300)
            self.assertFalse(r_fut.ok)
            self.assertEqual(r_fut.code, "TIMESTAMP_FUTURE_SKEW")

    def test_wrong_prefixes_and_malformed_headers_rejected(self) -> None:
        self.assertEqual(
            verify_webhook("github", self.body, {"X-Hub-Signature-256": "sha1=" + "0" * 64}, self.k_new).code,
            "INVALID_SCHEME_PREFIX",
        )
        self.assertEqual(
            verify_webhook(
                "slack", self.body, {"X-Slack-Request-Timestamp": str(self.now), "X-Slack-Signature": "v1=" + "0" * 64}, self.k_new, now=self.now
            ).code,
            "INVALID_SCHEME_PREFIX",
        )
        self.assertEqual(
            verify_webhook("shopify", self.body, {"X-Shopify-Hmac-Sha256": "not-valid-b64!!!"}, self.k_new).code,
            "MALFORMED_SIGNATURE",
        )
        self.assertEqual(
            verify_webhook("stripe", self.body, {"Stripe-Signature": "v1=deadbeef"}, self.k_new, now=self.now).code,
            "MALFORMED_HEADER",
        )

    def test_bounded_replay_store_ttl_cap_and_thread_safety(self) -> None:
        store = ReplayNonceStore(max_entries=100, ttl_sec=60.0)
        for i in range(250):
            self.assertTrue(store.check_and_record(f"n-{i}", now=1000.0))
        st = store.stats()
        self.assertEqual(st.current_entries, 100)
        self.assertEqual(st.cap_evictions, 150)

        # TTL expiration allows reuse after ttl_sec
        self.assertFalse(store.check_and_record("n-249", now=1030.0))
        self.assertTrue(store.check_and_record("n-249", now=1061.0))

        # Concurrent threads racing on the exact same nonce -> exactly ONE wins!
        race_store = ReplayNonceStore(max_entries=500, ttl_sec=300.0)
        wins = []
        lock = threading.Lock()

        def worker() -> None:
            ok = race_store.check_and_record("contested-nonce", now=2000.0)
            with lock:
                wins.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for w in wins if w), 1)
        self.assertEqual(race_store.stats().replayed_count, 15)

    def test_cli_sign_verify_and_bench(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            body_p = Path(td) / "body.json"
            hdrs_p = Path(td) / "headers.json"
            body_p.write_bytes(self.body)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_s = cli_main(["sign", "--scheme", "stripe", "--body-file", str(body_p), "--key", self.k_new, "--timestamp", str(self.now)])
            self.assertEqual(rc_s, 0)
            hdrs_p.write_text(buf.getvalue(), encoding="utf-8")

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_v = cli_main(
                    ["verify", "--scheme", "stripe", "--body-file", str(body_p), "--headers-json", str(hdrs_p), "--key", self.k_new, "--now", str(self.now)]
                )
            self.assertEqual(rc_v, 0)
            self.assertTrue(json.loads(buf2.getvalue())["ok"])

            # Wrong key exits 2
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_bad = cli_main(
                    ["verify", "--scheme", "stripe", "--body-file", str(body_p), "--headers-json", str(hdrs_p), "--key", "wrong-signing-key", "--now", str(self.now)]
                )
            self.assertEqual(rc_bad, 2)

            rep = run_benchmark(verifications=400, cache_cap=100, cache_inserts=150)
            self.assertEqual(rep["attack_detection_matrix"]["catch_rate_pct"], 100.0)
            self.assertTrue(rep["bounded_cache_benchmark"]["cap_enforced"])


if __name__ == "__main__":
    unittest.main()
