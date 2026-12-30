"""Thread-safe bounded O(1) sliding-window replay-nonce store with TTL and hard max-entries eviction."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class ReplayStats:
    current_entries: int
    max_entries: int
    ttl_sec: float
    accepted_count: int
    replayed_count: int
    ttl_evictions: int
    cap_evictions: int

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


class ReplayNonceStore:
    """Bounded O(1) replay-nonce cache backed by OrderedDict + threading.Lock.

    Entries expire monotonically in insertion order (fixed ttl_sec), so expired head entries
    are pruned in amortized O(1) time and memory is strictly capped at <= max_entries.
    """

    def __init__(self, *, max_entries: int = 10000, ttl_sec: float = 600.0) -> None:
        if max_entries <= 0:
            raise ValueError(f"max_entries must be >= 1, got {max_entries}")
        if ttl_sec <= 0:
            raise ValueError(f"ttl_sec must be > 0, got {ttl_sec}")
        self.max_entries = int(max_entries)
        self.ttl_sec = float(ttl_sec)
        self._entries: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()
        self._accepted = 0
        self._replayed = 0
        self._ttl_evictions = 0
        self._cap_evictions = 0

    def _evict_expired_locked(self, now: float) -> None:
        while self._entries:
            _, exp = next(iter(self._entries.items()))
            if exp <= now:
                self._entries.popitem(last=False)
                self._ttl_evictions += 1
            else:
                break

    def check_and_record(self, nonce: str, *, now: Optional[float] = None) -> bool:
        """Return True if nonce is fresh and newly recorded; False if duplicate replay within ttl_sec."""
        if not nonce:
            raise ValueError("nonce must be a non-empty string")
        ts = time.time() if now is None else float(now)

        with self._lock:
            self._evict_expired_locked(ts)
            exp_existing = self._entries.get(nonce)
            if exp_existing is not None:
                if exp_existing > ts:
                    self._replayed += 1
                    return False
                del self._entries[nonce]
                self._ttl_evictions += 1

            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
                self._cap_evictions += 1

            self._entries[nonce] = ts + self.ttl_sec
            self._accepted += 1
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def stats(self) -> ReplayStats:
        with self._lock:
            return ReplayStats(
                current_entries=len(self._entries),
                max_entries=self.max_entries,
                ttl_sec=self.ttl_sec,
                accepted_count=self._accepted,
                replayed_count=self._replayed,
                ttl_evictions=self._ttl_evictions,
                cap_evictions=self._cap_evictions,
            )
