"""webhook-hmac-replay-kit: Constant-time webhook HMAC verification & bounded O(1) replay protection."""

from .bench import run_benchmark
from .replay import ReplayNonceStore, ReplayStats
from .schemes import (
    SUPPORTED_SCHEMES,
    VerificationResult,
    diagnose_json_reserialization,
    sign_webhook,
    verify_webhook,
)

__all__ = [
    "ReplayNonceStore",
    "ReplayStats",
    "SUPPORTED_SCHEMES",
    "VerificationResult",
    "diagnose_json_reserialization",
    "run_benchmark",
    "sign_webhook",
    "verify_webhook",
]

__version__ = "0.1.0"
