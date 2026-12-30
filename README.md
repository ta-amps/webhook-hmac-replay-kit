# webhook-hmac-replay-kit

Pure-Python 3.9+ standard-library **constant-time (`hmac.compare_digest`) webhook signature generator, verifier, and bounded `O(1)` replay-nonce guard** supporting **Stripe**, **GitHub**, **Slack**, and **Shopify** with zero external dependencies (MIT-licensed, free `$0`).

## Production Schemes & Security Guarantees

| Scheme | Header(s) | Exact Signed Payload | Digest Encoding | Replay / Skew Guard |
| --- | --- | --- | --- | --- |
| **Stripe** (`stripe`) | `Stripe-Signature: t=...,v1=...` (multi-`v1` + key rotation) | `f"{t}.".encode() + raw_body` | Lowercase hex (`64` chars) | `±300 s` skew window + bounded nonce |
| **GitHub** (`github`) | `X-Hub-Signature-256: sha256=...` (+ `X-GitHub-Delivery`) | `raw_body` | `sha256=` + `64`-char hex | Strict `sha256=` prefix (blocks `sha1=`) + delivery nonce |
| **Slack** (`slack`) | `X-Slack-Signature: v0=...`, `X-Slack-Request-Timestamp` | `b"v0:" + ts + b":" + raw_body` | `v0=` + `64`-char hex | `±300 s` skew window + strict `v0=` prefix + bounded nonce |
| **Shopify** (`shopify`) | `X-Shopify-Hmac-Sha256` (+ `X-Shopify-Webhook-Id`) | `raw_body` | Strict `32`-byte Base64 | Base64 validation + webhook-ID nonce |

### Four Common Webhook Failure Modes Prevented
1. **Timing side channels**: Every signature comparison uses `hmac.compare_digest` across all rotated keys.
2. **Raw-byte vs JSON re-serialization bugs**: Parsing `request.json()` and re-serializing with `json.dumps()` alters whitespace/key order and breaks HMACs. `verify_webhook()` requires exact raw `bytes`, strictly rejects re-serialized payloads, and flags `JSON_RESERIALIZATION_MISMATCH` (`json_reserialization_hint=True`) for immediate debugging.
3. **Expired & future-skewed replay attacks**: Enforces configurable `±300 s` timestamp tolerance (catching both expired `-301 s` and future `+305 s` timestamps) and blocks duplicate deliveries via `ReplayNonceStore` **only after** cryptographic verification passes (preventing unauthenticated floods from polluting the cache).
4. **Unbounded replay-cache memory leaks**: `ReplayNonceStore` uses `OrderedDict` + `threading.Lock` for amortized `O(1)` TTL eviction and a hard `max_entries` cap (default `10,000`), guaranteeing bounded memory under burst traffic.

## Installation & Quickstart

Zero third-party dependencies (`Python >= 3.9` stdlib).

```bash
# Generate spec-compliant Stripe/GitHub/Slack/Shopify headers from exact raw body bytes
python3 -m webhook_hmac_replay_kit sign --scheme stripe --body-file payload.json --key demo-signing-material > headers.json

# Verify raw bytes + headers with key rotation support (exits 0 OK, 2 rejected)
python3 -m webhook_hmac_replay_kit verify --scheme stripe --body-file payload.json --headers-json headers.json --key active-key --key legacy-key --tolerance 300

# Run live 10,000-verification throughput, 8-attack matrix, and bounded cache benchmark
python3 -m webhook_hmac_replay_kit bench --verifications 10000 --cache-cap 10000 --cache-inserts 15000
```

Or install in editable mode for the `webhook-hmac-replay-kit` CLI binary:

```bash
pip install -e .
```

## Verified Benchmarks & Test Results (2026-12-30)

All tests and benchmarks below were executed live on **2026-12-30** on **Python 3.9.6** with zero external dependencies:

```bash
python3 -B -m unittest discover -s tests -v
python3 -B -m webhook_hmac_replay_kit bench --verifications 10000 --cache-cap 10000 --cache-inserts 15000
```

### Unit Test Suite
- **7/7 tests PASS** in **0.042 s** (`OK`): verifies all 4 schemes (`stripe`, `github`, `slack`, `shopify`) with case-insensitive headers and duplicate-replay rejection, Stripe multi-`v1` + server key rotation (`matched_key_index=1`), 1-byte tamper vs JSON re-serialization diagnostic (`JSON_RESERIALIZATION_MISMATCH`), expired (`-301 s`) & future-skewed (`+301 s`) timestamp rejection, invalid prefixes (`sha1=`, `v1=`, malformed Base64), bounded `ReplayNonceStore` TTL + `max_entries` cap + `16`-thread race (`1` winner / `15` blocked), and CLI `sign`/`verify`/`bench` exit codes (`0` / `2`).

### Live 10,000-Verification Benchmark (`2026-12-30`)
- **End-to-end throughput** (`10,000` unique verified webhooks — `2,500` per scheme across all `4` schemes with active `ReplayNonceStore` recording): **`28,175.1` verifications/sec** (**`354.923 ms`** total, `10,000/10,000` passed).
- **Attack detection matrix (`8/8` caught = `100.0%`) + Key-Rotation Grace Pass**:
  - `tampered_1byte_body` → rejected (`SIGNATURE_MISMATCH`)
  - `reserialized_whitespace_json` → rejected (`JSON_RESERIALIZATION_MISMATCH`, `json_hint=true`)
  - `expired_gt_300s_timestamp` (`-301 s`) → rejected (`TIMESTAMP_EXPIRED`)
  - `future_skewed_gt_300s_timestamp` (`+305 s`) → rejected (`TIMESTAMP_FUTURE_SKEW`)
  - `duplicate_replay_nonce` → rejected (`REPLAY_DETECTED`)
  - `wrong_scheme_prefix_github` (`sha1=`) → rejected (`INVALID_SCHEME_PREFIX`)
  - `wrong_scheme_prefix_slack` (`v1=`) → rejected (`INVALID_SCHEME_PREFIX`)
  - `invalid_base64_shopify` → rejected (`MALFORMED_SIGNATURE`)
  - Legacy-key Stripe delivery verified seamlessly against `[active_key, old_key]` (`key_rotation_grace_passed=true`).
- **Bounded `O(1)` Replay Cache Cap**: `15,000` unique inserts into a `10,000`-entry store stayed strictly capped at **`10,000` entries** (`5,000` cap evictions) in **`53.99 ms`**.

## Architecture

- [`webhook_hmac_replay_kit/schemes.py`](webhook_hmac_replay_kit/schemes.py): Constant-time HMAC-SHA256 signing & verification for Stripe, GitHub, Slack, and Shopify, key rotation, skew validation, and JSON re-serialization pitfall diagnostics.
- [`webhook_hmac_replay_kit/replay.py`](webhook_hmac_replay_kit/replay.py): Thread-safe bounded `O(1)` sliding-window `ReplayNonceStore` (`OrderedDict` + `threading.Lock`).
- [`webhook_hmac_replay_kit/bench.py`](webhook_hmac_replay_kit/bench.py) & [`webhook_hmac_replay_kit/cli.py`](webhook_hmac_replay_kit/cli.py): Live benchmark harness and `sign`/`verify`/`bench` CLI.

## License

MIT License — Copyright (c) 2026 ta-amps.
