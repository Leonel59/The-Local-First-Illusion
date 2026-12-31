"""Append-only SHA-256 hash-chained JSONL forensic trace writer and verifier.

Every event written to disk links cryptographically to the previous event via
``prev_sha256``, so deleting, reordering, or altering a single byte breaks
verification loudly.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .schema import ValidationError, canonical_sha256, utc_now_iso

GENESIS_HASH = "0" * 64


class TraceWriter:
    """Writes tamper-evident hash-chained JSONL forensic traces."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_sha256 = GENESIS_HASH

    @property
    def count(self) -> int:
        return self._seq

    @property
    def head_sha256(self) -> str:
        return self._prev_sha256

    def append(self, event_type: str, data: dict[str, Any], *, timestamp_utc: str | None = None) -> dict[str, Any]:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValidationError("event_type must be a non-empty string.")
        if not isinstance(data, dict):
            raise ValidationError("trace event data must be a dict.")

        ts = timestamp_utc if timestamp_utc is not None else utc_now_iso()
        body: dict[str, Any] = {
            "seq": self._seq,
            "timestamp_utc": ts,
            "event_type": event_type,
            "data": data,
            "prev_sha256": self._prev_sha256,
        }
        entry_sha256 = canonical_sha256(body)
        record = {**body, "entry_sha256": entry_sha256}

        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")

        self._seq += 1
        self._prev_sha256 = entry_sha256
        return record


def verify_trace_file(path: str | Path) -> dict[str, Any]:
    """Verify hash-chain continuity, sequence numbers, and integrity of a trace file."""
    target = Path(path)
    if not target.is_file():
        raise ValidationError(f"Trace file does not exist: {target}")

    expected_seq = 0
    expected_prev = GENESIS_HASH
    lines = target.read_text(encoding="utf-8").splitlines()

    for line_no, raw in enumerate(lines, start=1):
        if not raw.strip():
            raise ValidationError(f"Blank line detected in trace at line {line_no}.")
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Malformed JSON in trace at line {line_no}: {exc}") from exc

        if not isinstance(record, dict):
            raise ValidationError(f"Trace line {line_no} is not a JSON object.")

        if record.get("seq") != expected_seq:
            raise ValidationError(
                f"Sequence discontinuity at line {line_no}: expected seq {expected_seq}, got {record.get('seq')}."
            )
        if record.get("prev_sha256") != expected_prev:
            raise ValidationError(
                f"Hash chain broken at line {line_no}: expected prev_sha256 {expected_prev}, got {record.get('prev_sha256')}."
            )

        claimed = record.get("entry_sha256")
        body = {k: v for k, v in record.items() if k != "entry_sha256"}
        computed = canonical_sha256(body)
        if claimed != computed:
            raise ValidationError(
                f"Entry tamper detected at line {line_no}: claimed {claimed}, computed {computed}."
            )

        expected_seq += 1
        expected_prev = computed

    return {
        "valid": True,
        "event_count": expected_seq,
        "head_sha256": expected_prev,
    }
