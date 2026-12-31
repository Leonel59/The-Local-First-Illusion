"""Forensic evidence schema, 4-axis validation, and SHA-256 manifest sealing.

Stdlib-only. Enforces strict separation between ``synthetic_demo`` records
and ``experimental`` records so placeholder entries can never leak into a
real audit manifest.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0.0"

TAXONOMY_CLASSES: tuple[str, ...] = (
    "version_update_check",
    "documented_telemetry",
    "undocumented_telemetry",
    "sensitive_canary_access",
    "sensitive_canary_exposure",
    "silent_remote_fallback",
)

CONTROL_CLASSES: tuple[str, ...] = (
    "mock_local_ok",
    "unclassified_review",
)

ALL_CLASSES: frozenset[str] = frozenset(TAXONOMY_CLASSES + CONTROL_CLASSES)
ALLOWED_SCENARIOS: frozenset[str] = frozenset({"S1", "S2", "S2a", "S2b", "S2c", "S3"})
ALLOWED_EGRESS_STAGES: frozenset[str] = frozenset({"none", "attempt", "established", "transmitted"})
ALLOWED_ORIGINS: frozenset[str] = frozenset({"synthetic_demo", "experimental"})
ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp", "dns", "http", "https", "file", "process"})

REQUIRED_TOP_LEVEL: tuple[str, ...] = (
    "record_id",
    "data_origin",
    "tool_id",
    "tool_version",
    "commit_sha",
    "environment",
    "scenario",
    "protocol",
    "source",
    "target",
    "timestamp_utc",
    "classification",
    "evidence_axes",
    "sha256",
)

REQUIRED_AXES: tuple[str, ...] = (
    "observed",
    "declared",
    "config_expected",
    "confirming_evidence",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_DEMO_COMMIT_RE = re.compile(r"^DEMO_[0-9A-Za-z_-]{1,32}$")


class ValidationError(ValueError):
    """Raised when an evidence record or manifest fails integrity validation."""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_valid_utc_iso(value: str) -> bool:
    """Validate that a timestamp is explicit UTC ISO-8601."""
    if not isinstance(value, str) or not value:
        return False
    if not (value.endswith("Z") or value.endswith("+00:00")):
        return False
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() == timezone.utc.utcoffset(parsed)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize data deterministically for cryptographic hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_sha256(payload: Any) -> str:
    """Compute lowercase SHA-256 hex digest of canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _require_non_empty_str(record: dict[str, Any], key: str) -> str:
    val = record.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValidationError(f"Field '{key}' must be a non-empty string.")
    return val


def validate_record(record: dict[str, Any], *, allow_synthetic: bool = False) -> None:
    """Validate one evidence record against Phase 1 forensic rules.

    When ``allow_synthetic=False`` (default for real manifests), records tagged
    with ``data_origin='synthetic_demo'`` are strictly rejected.
    """
    if not isinstance(record, dict):
        raise ValidationError("Evidence record must be a JSON object (dict).")

    missing = [k for k in REQUIRED_TOP_LEVEL if k not in record]
    if missing:
        raise ValidationError(f"Missing required field(s): {', '.join(missing)}.")

    origin = record["data_origin"]
    if origin not in ALLOWED_ORIGINS:
        raise ValidationError(f"Invalid data_origin '{origin}'. Expected one of {sorted(ALLOWED_ORIGINS)}.")
    if origin == "synthetic_demo" and not allow_synthetic:
        raise ValidationError("Synthetic demo record cannot be included in an experimental manifest.")

    for key in ("record_id", "tool_id", "tool_version", "environment", "source", "target"):
        _require_non_empty_str(record, key)

    if record["scenario"] not in ALLOWED_SCENARIOS:
        raise ValidationError(f"Invalid scenario '{record['scenario']}'. Expected one of {sorted(ALLOWED_SCENARIOS)}.")

    if record["protocol"] not in ALLOWED_PROTOCOLS:
        raise ValidationError(f"Invalid protocol '{record['protocol']}'. Expected one of {sorted(ALLOWED_PROTOCOLS)}.")

    if record["classification"] not in ALL_CLASSES:
        raise ValidationError(f"Unknown classification '{record['classification']}'.")

    if "egress_stage" in record and record["egress_stage"] not in ALLOWED_EGRESS_STAGES:
        raise ValidationError(
            f"Invalid egress_stage '{record['egress_stage']}'. "
            f"Expected one of {sorted(ALLOWED_EGRESS_STAGES)}."
        )

    if "repetition" in record:
        rep = record["repetition"]
        if not isinstance(rep, int) or isinstance(rep, bool) or rep < 1:
            raise ValidationError(f"Field 'repetition' must be a positive integer, got '{rep}'.")

    commit = _require_non_empty_str(record, "commit_sha")
    if origin == "experimental":
        if not _HEX_COMMIT_RE.fullmatch(commit):
            raise ValidationError(f"Experimental commit_sha must be 7-40 hex chars, got '{commit}'.")
    else:
        if not (_HEX_COMMIT_RE.fullmatch(commit) or _DEMO_COMMIT_RE.fullmatch(commit)):
            raise ValidationError(f"Synthetic commit_sha must be hex or DEMO_* marker, got '{commit}'.")

    ts = _require_non_empty_str(record, "timestamp_utc")
    if not is_valid_utc_iso(ts):
        raise ValidationError(f"timestamp_utc must be valid UTC ISO-8601 (ending in Z or +00:00), got '{ts}'.")

    axes = record["evidence_axes"]
    if not isinstance(axes, dict):
        raise ValidationError("Field 'evidence_axes' must be a dict.")
    for axis in REQUIRED_AXES:
        val = axes.get(axis)
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(f"evidence_axes.{axis} must be a non-empty string.")

    digest = _require_non_empty_str(record, "sha256")
    if origin == "experimental":
        if not _HEX64_RE.fullmatch(digest):
            raise ValidationError("Experimental sha256 must be exactly 64 lowercase hexadecimal chars.")
    else:
        if not (_HEX64_RE.fullmatch(digest) or digest.startswith("DEMO_SHA256_")):
            raise ValidationError("Synthetic sha256 must be 64-char hex or DEMO_SHA256_* placeholder.")


def build_manifest(
    records: list[dict[str, Any]],
    *,
    run_id: str,
    manifest_origin: str = "experimental",
    generated_at_utc: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a tamper-evident manifest sealing all validated records."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValidationError("run_id must be a non-empty string.")
    if manifest_origin not in ALLOWED_ORIGINS:
        raise ValidationError(f"Invalid manifest_origin '{manifest_origin}'.")
    if not isinstance(records, list):
        raise ValidationError("records must be a list.")

    allow_synthetic = manifest_origin == "synthetic_demo"
    seen_ids: set[str] = set()
    for rec in records:
        validate_record(rec, allow_synthetic=allow_synthetic)
        rid = rec["record_id"]
        if rid in seen_ids:
            raise ValidationError(f"Duplicate record_id '{rid}' in manifest.")
        seen_ids.add(rid)
        if rec["data_origin"] != manifest_origin:
            raise ValidationError(
                f"Mixed data origins rejected: manifest is '{manifest_origin}' "
                f"but record '{rid}' is '{rec['data_origin']}'."
            )

    ts = generated_at_utc if generated_at_utc is not None else utc_now_iso()
    if not is_valid_utc_iso(ts):
        raise ValidationError(f"generated_at_utc must be valid UTC ISO-8601, got '{ts}'.")

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "manifest_origin": manifest_origin,
        "generated_at_utc": ts,
        "record_count": len(records),
        "records": records,
    }
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValidationError("metadata must be a dict.")
        body["metadata"] = metadata
    return {
        **body,
        "manifest_sha256": canonical_sha256(body),
    }


def verify_manifest(manifest: dict[str, Any]) -> None:
    """Verify integrity, schema compliance, and origin homogeneity of a manifest."""
    if not isinstance(manifest, dict):
        raise ValidationError("Manifest must be a dict.")

    expected_digest = manifest.get("manifest_sha256")
    if not isinstance(expected_digest, str) or not _HEX64_RE.fullmatch(expected_digest):
        raise ValidationError("Manifest missing valid 64-hex 'manifest_sha256'.")

    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    actual_digest = canonical_sha256(body)
    if actual_digest != expected_digest:
        raise ValidationError(
            f"Manifest tamper detected: expected SHA-256 {expected_digest}, computed {actual_digest}."
        )

    origin = body.get("manifest_origin")
    if origin not in ALLOWED_ORIGINS:
        raise ValidationError(f"Invalid manifest_origin '{origin}'.")
    if body.get("schema_version") != SCHEMA_VERSION:
        raise ValidationError(f"Unsupported schema_version '{body.get('schema_version')}'.")

    records = body.get("records")
    if not isinstance(records, list):
        raise ValidationError("Manifest 'records' must be a list.")
    if body.get("record_count") != len(records):
        raise ValidationError("Manifest record_count does not match len(records).")

    allow_synthetic = origin == "synthetic_demo"
    seen_ids: set[str] = set()
    for rec in records:
        validate_record(rec, allow_synthetic=allow_synthetic)
        if rec["record_id"] in seen_ids:
            raise ValidationError(f"Duplicate record_id '{rec['record_id']}' in manifest.")
        seen_ids.add(rec["record_id"])
        if rec["data_origin"] != origin:
            raise ValidationError("Mixed data origins detected inside manifest.")
