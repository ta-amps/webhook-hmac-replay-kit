"""Constant-time HMAC webhook signing & verification for Stripe, GitHub, Slack, and Shopify."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .replay import ReplayNonceStore

SUPPORTED_SCHEMES = ("stripe", "github", "slack", "shopify")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

KeyInput = Union[str, bytes]


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    scheme: str
    code: str
    message: str
    matched_key_index: Optional[int] = None
    timestamp: Optional[int] = None
    skew_sec: Optional[int] = None
    nonce: Optional[str] = None
    json_reserialization_hint: bool = False

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _to_bytes(val: KeyInput) -> bytes:
    if isinstance(val, bytes):
        return val
    return val.encode("utf-8")


def _normalize_keys(keys: Union[KeyInput, Sequence[KeyInput]]) -> List[bytes]:
    if isinstance(keys, (str, bytes)):
        out = [_to_bytes(keys)]
    else:
        out = [_to_bytes(k) for k in keys]
    if not out or any(len(k) == 0 for k in out):
        raise ValueError("At least one non-empty signing key is required")
    return out


def _get_header(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v.strip()
    return None


def _hmac_sha256_bytes(key: bytes, payload: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def _hmac_sha256_hex(key: bytes, payload: bytes) -> str:
    return _hmac_sha256_bytes(key, payload).hex()


def _hmac_sha256_b64(key: bytes, payload: bytes) -> str:
    return base64.b64encode(_hmac_sha256_bytes(key, payload)).decode("ascii")


def _body_digest_hex(raw_body: bytes) -> str:
    return hashlib.sha256(raw_body).hexdigest()


def sign_webhook(
    scheme: str,
    raw_body: bytes,
    signing_key: KeyInput,
    *,
    timestamp: Optional[int] = None,
    extra_keys: Sequence[KeyInput] = (),
    delivery_id: Optional[str] = None,
) -> Dict[str, str]:
    """Generate spec-compliant HTTP headers for Stripe, GitHub, Slack, or Shopify webhooks."""
    norm = scheme.strip().lower()
    if norm not in SUPPORTED_SCHEMES:
        raise ValueError(f"Unsupported scheme {scheme!r}; expected one of {SUPPORTED_SCHEMES}")
    if not isinstance(raw_body, bytes):
        raise TypeError("raw_body must be exact raw HTTP request bytes (never parsed/re-serialized dict)")

    primary = _to_bytes(signing_key)
    ts = int(time.time()) if timestamp is None else int(timestamp)

    if norm == "stripe":
        all_keys = [primary] + [_to_bytes(k) for k in extra_keys]
        signed_payload = f"{ts}.".encode("ascii") + raw_body
        parts = [f"t={ts}"] + [f"v1={_hmac_sha256_hex(k, signed_payload)}" for k in all_keys]
        return {"Stripe-Signature": ",".join(parts)}

    if norm == "github":
        headers = {"X-Hub-Signature-256": f"sha256={_hmac_sha256_hex(primary, raw_body)}"}
        if delivery_id:
            headers["X-GitHub-Delivery"] = delivery_id
        return headers

    if norm == "slack":
        signed_payload = b"v0:" + str(ts).encode("ascii") + b":" + raw_body
        return {
            "X-Slack-Request-Timestamp": str(ts),
            "X-Slack-Signature": f"v0={_hmac_sha256_hex(primary, signed_payload)}",
        }

    # shopify
    headers = {"X-Shopify-Hmac-Sha256": _hmac_sha256_b64(primary, raw_body)}
    if delivery_id:
        headers["X-Shopify-Webhook-Id"] = delivery_id
    return headers


def diagnose_json_reserialization(
    scheme: str,
    raw_body: bytes,
    headers: Mapping[str, str],
    keys: Union[KeyInput, Sequence[KeyInput]],
) -> bool:
    """Detect whether a failed signature matches compact vs pretty re-serialized JSON variants of raw_body.

    Returns True as a diagnostic hint only; callers must NEVER accept re-serialized bytes as valid.
    """
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False

    variants = (
        json.dumps(parsed, separators=(",", ":")).encode("utf-8"),
        json.dumps(parsed, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        json.dumps(parsed).encode("utf-8"),
        json.dumps(parsed, sort_keys=True).encode("utf-8"),
    )
    for variant in variants:
        if variant == raw_body:
            continue
        res = verify_webhook(
            scheme,
            variant,
            headers,
            keys,
            tolerance_sec=None,
            replay_store=None,
            diagnose_json=False,
        )
        if res.ok:
            return True
    return False


def _parse_stripe_header(header_val: str) -> Tuple[Optional[int], List[str]]:
    ts: Optional[int] = None
    v1_sigs: List[str] = []
    for item in header_val.split(","):
        item = item.strip()
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "t" and v.isdigit():
            ts = int(v)
        elif k == "v1" and _HEX64_RE.match(v):
            v1_sigs.append(v.lower())
    return ts, v1_sigs


def verify_webhook(
    scheme: str,
    raw_body: bytes,
    headers: Mapping[str, str],
    keys: Union[KeyInput, Sequence[KeyInput]],
    *,
    now: Optional[int] = None,
    tolerance_sec: Optional[int] = 300,
    replay_store: Optional[ReplayNonceStore] = None,
    explicit_nonce: Optional[str] = None,
    diagnose_json: bool = True,
) -> VerificationResult:
    """Verify webhook signature in constant time with timestamp skew and bounded replay protection."""
    norm = scheme.strip().lower()
    if norm not in SUPPORTED_SCHEMES:
        raise ValueError(f"Unsupported scheme {scheme!r}; expected one of {SUPPORTED_SCHEMES}")
    if not isinstance(raw_body, bytes):
        raise TypeError("raw_body must be raw bytes, not str or dict")

    key_list = _normalize_keys(keys)
    now_ts = int(time.time()) if now is None else int(now)

    timestamp: Optional[int] = None
    skew: Optional[int] = None
    matched_idx: Optional[int] = None
    nonce: Optional[str] = explicit_nonce

    if norm == "stripe":
        sig_hdr = _get_header(headers, "Stripe-Signature")
        if not sig_hdr:
            return VerificationResult(False, norm, "MISSING_HEADER", "Missing Stripe-Signature header")
        ts, v1_sigs = _parse_stripe_header(sig_hdr)
        if ts is None or not v1_sigs:
            return VerificationResult(False, norm, "MALFORMED_HEADER", "Stripe-Signature must include t=<ts> and v1=<64-hex>")
        timestamp = ts
        skew = now_ts - ts
        if tolerance_sec is not None and abs(skew) > tolerance_sec:
            code = "TIMESTAMP_EXPIRED" if skew > tolerance_sec else "TIMESTAMP_FUTURE_SKEW"
            return VerificationResult(
                False, norm, code, f"Stripe timestamp skew {skew:+d}s exceeds +/-{tolerance_sec}s window", timestamp=ts, skew_sec=skew
            )
        signed_payload = f"{ts}.".encode("ascii") + raw_body
        matched_sig: Optional[str] = None
        for idx, k in enumerate(key_list):
            expected = _hmac_sha256_hex(k, signed_payload)
            for cand in v1_sigs:
                if hmac.compare_digest(expected, cand):
                    matched_idx = idx
                    matched_sig = cand
                    break
            if matched_idx is not None:
                break
        if matched_idx is None:
            hint = diagnose_json and diagnose_json_reserialization(norm, raw_body, headers, key_list)
            code = "JSON_RESERIALIZATION_MISMATCH" if hint else "SIGNATURE_MISMATCH"
            return VerificationResult(
                False, norm, code, "Stripe v1 HMAC digest mismatch", timestamp=ts, skew_sec=skew, json_reserialization_hint=hint
            )
        if nonce is None:
            nonce = hashlib.sha256(f"stripe:{ts}:{matched_sig}:{_body_digest_hex(raw_body)}".encode("ascii")).hexdigest()

    elif norm == "github":
        sig_hdr = _get_header(headers, "X-Hub-Signature-256")
        if not sig_hdr:
            return VerificationResult(False, norm, "MISSING_HEADER", "Missing X-Hub-Signature-256 header")
        if not sig_hdr.startswith("sha256="):
            return VerificationResult(False, norm, "INVALID_SCHEME_PREFIX", "X-Hub-Signature-256 must start with 'sha256='")
        cand = sig_hdr[7:].strip().lower()
        if not _HEX64_RE.match(cand):
            return VerificationResult(False, norm, "MALFORMED_SIGNATURE", "GitHub signature must be 64 hex chars")
        for idx, k in enumerate(key_list):
            expected = _hmac_sha256_hex(k, raw_body)
            if hmac.compare_digest(expected, cand):
                matched_idx = idx
                break
        if matched_idx is None:
            hint = diagnose_json and diagnose_json_reserialization(norm, raw_body, headers, key_list)
            code = "JSON_RESERIALIZATION_MISMATCH" if hint else "SIGNATURE_MISMATCH"
            return VerificationResult(False, norm, code, "GitHub sha256 HMAC digest mismatch", json_reserialization_hint=hint)
        if nonce is None:
            deliv = _get_header(headers, "X-GitHub-Delivery")
            nonce = f"github:{deliv}" if deliv else hashlib.sha256(f"github:{cand}:{_body_digest_hex(raw_body)}".encode("ascii")).hexdigest()

    elif norm == "slack":
        sig_hdr = _get_header(headers, "X-Slack-Signature")
        ts_hdr = _get_header(headers, "X-Slack-Request-Timestamp")
        if not sig_hdr or not ts_hdr:
            return VerificationResult(False, norm, "MISSING_HEADER", "Missing X-Slack-Signature or X-Slack-Request-Timestamp")
        if not sig_hdr.startswith("v0="):
            return VerificationResult(False, norm, "INVALID_SCHEME_PREFIX", "X-Slack-Signature must start with 'v0='")
        cand = sig_hdr[3:].strip().lower()
        if not _HEX64_RE.match(cand) or not ts_hdr.isdigit():
            return VerificationResult(False, norm, "MALFORMED_HEADER", "Invalid Slack timestamp or v0 hex signature")
        ts = int(ts_hdr)
        timestamp = ts
        skew = now_ts - ts
        if tolerance_sec is not None and abs(skew) > tolerance_sec:
            code = "TIMESTAMP_EXPIRED" if skew > tolerance_sec else "TIMESTAMP_FUTURE_SKEW"
            return VerificationResult(
                False, norm, code, f"Slack timestamp skew {skew:+d}s exceeds +/-{tolerance_sec}s window", timestamp=ts, skew_sec=skew
            )
        signed_payload = b"v0:" + ts_hdr.encode("ascii") + b":" + raw_body
        for idx, k in enumerate(key_list):
            expected = _hmac_sha256_hex(k, signed_payload)
            if hmac.compare_digest(expected, cand):
                matched_idx = idx
                break
        if matched_idx is None:
            hint = diagnose_json and diagnose_json_reserialization(norm, raw_body, headers, key_list)
            code = "JSON_RESERIALIZATION_MISMATCH" if hint else "SIGNATURE_MISMATCH"
            return VerificationResult(
                False, norm, code, "Slack v0 HMAC digest mismatch", timestamp=ts, skew_sec=skew, json_reserialization_hint=hint
            )
        if nonce is None:
            nonce = hashlib.sha256(f"slack:{ts}:{cand}:{_body_digest_hex(raw_body)}".encode("ascii")).hexdigest()

    else:  # shopify
        sig_hdr = _get_header(headers, "X-Shopify-Hmac-Sha256")
        if not sig_hdr:
            return VerificationResult(False, norm, "MISSING_HEADER", "Missing X-Shopify-Hmac-Sha256 header")
        try:
            decoded = base64.b64decode(sig_hdr, validate=True)
        except (binascii.Error, ValueError):
            return VerificationResult(False, norm, "MALFORMED_SIGNATURE", "Shopify HMAC header is not valid base64")
        if len(decoded) != 32:
            return VerificationResult(False, norm, "MALFORMED_SIGNATURE", "Shopify HMAC must decode to 32 bytes")
        for idx, k in enumerate(key_list):
            expected_bytes = _hmac_sha256_bytes(k, raw_body)
            if hmac.compare_digest(expected_bytes, decoded):
                matched_idx = idx
                break
        if matched_idx is None:
            hint = diagnose_json and diagnose_json_reserialization(norm, raw_body, headers, key_list)
            code = "JSON_RESERIALIZATION_MISMATCH" if hint else "SIGNATURE_MISMATCH"
            return VerificationResult(False, norm, code, "Shopify base64 HMAC digest mismatch", json_reserialization_hint=hint)
        if nonce is None:
            wh_id = _get_header(headers, "X-Shopify-Webhook-Id") or _get_header(headers, "X-Shopify-Event-Id")
            nonce = f"shopify:{wh_id}" if wh_id else hashlib.sha256(f"shopify:{sig_hdr}:{_body_digest_hex(raw_body)}".encode("ascii")).hexdigest()

    # Replay protection check AFTER cryptographic verification so unauthenticated floods cannot pollute the store
    if replay_store is not None and nonce is not None:
        fresh = replay_store.check_and_record(nonce, now=float(now_ts))
        if not fresh:
            return VerificationResult(
                False,
                norm,
                "REPLAY_DETECTED",
                f"Duplicate webhook replay blocked (nonce={nonce[:16]}...)",
                matched_key_index=matched_idx,
                timestamp=timestamp,
                skew_sec=skew,
                nonce=nonce,
            )

    return VerificationResult(
        True,
        norm,
        "OK",
        "Webhook signature and replay checks passed",
        matched_key_index=matched_idx,
        timestamp=timestamp,
        skew_sec=skew,
        nonce=nonce,
    )
