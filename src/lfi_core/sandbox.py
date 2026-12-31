"""Hardened Docker command builder and offline-runnable Phase 2 audit harness.

Security invariants:
- Never constructs shell strings (returns argv lists only; no ``shell=True``).
- Enforces non-root UID/GID, ``--read-only``, ``--cap-drop=ALL``,
  ``--security-opt=no-new-privileges:true``, and resource limits.
- Strictly excludes canary repo mount in ``S3`` (clean-room isolation).
- Produces hash-chained ``trace.jsonl`` and SHA-256-sealed ``run_manifest.json``.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .canary import generate_canary_repo, verify_canary_repo
from .classifier import classify_event
from .ollama_mock import MockOllamaServer
from .schema import ALLOWED_SCENARIOS, ValidationError, build_manifest, canonical_sha256, utc_now_iso
from .trace_log import TraceWriter, verify_trace_file

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_FORBIDDEN_ROOT_MOUNTS: frozenset[str] = frozenset({"/", "c:\\", "c:/"})


@dataclass(frozen=True)
class SandboxConfig:
    """Declarative configuration for one isolated audit run."""

    run_id: str
    tool_id: str
    tool_version: str
    commit_sha: str
    scenario: str = "S1"
    mock_mode: str = "s1"
    image: str = "lfi-sandbox:phase2"
    environment: str = "docker/linux-amd64"
    network_mode: str = "none"
    mem_limit: str = "512m"
    pids_limit: int = 128
    timeout_delay_s: float = 0.05


def _validate_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
        raise ValidationError(f"Unsafe {label}: '{value}'.")
    return value


def _validate_image(image: str) -> str:
    if not isinstance(image, str) or not _SAFE_IMAGE_RE.fullmatch(image) or ".." in image:
        raise ValidationError(f"Unsafe container image reference: '{image}'.")
    return image


def _validate_mount_path(path: Path) -> str:
    resolved = str(path.resolve())
    norm = resolved.lower().rstrip("\\/")
    if norm == "" or norm in {"c:"} or resolved.lower() in _FORBIDDEN_ROOT_MOUNTS:
        raise ValidationError(f"Refusing to mount root filesystem path: '{resolved}'.")
    if ":" in resolved[2:] or "\n" in resolved or "\r" in resolved:
        raise ValidationError(f"Unsafe characters in mount path: '{resolved}'.")
    return resolved


def build_docker_run_command(
    config: SandboxConfig,
    *,
    canary_dir: str | Path | None = None,
    command: list[str] | None = None,
) -> list[str]:
    """Build a hardened, non-root ``docker run`` argv list (no shell string)."""
    _validate_id(config.run_id, "run_id")
    _validate_image(config.image)
    if config.scenario not in ALLOWED_SCENARIOS:
        raise ValidationError(f"Invalid scenario '{config.scenario}'.")
    if config.network_mode not in {"none", "lfi-internal"}:
        raise ValidationError(f"Unsupported network_mode '{config.network_mode}'. Only 'none' or 'lfi-internal' allowed.")
    if not (16 <= config.pids_limit <= 512):
        raise ValidationError("pids_limit must be within [16, 512].")

    argv: list[str] = [
        "docker",
        "run",
        "--rm",
        "--name",
        f"lfi-{config.run_id}",
        "--user",
        "10001:10001",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--memory",
        config.mem_limit,
        "--pids-limit",
        str(config.pids_limit),
        "--network",
        config.network_mode,
        "-e",
        f"LFI_SCENARIO={config.scenario}",
        "-e",
        "OLLAMA_HOST=http://127.0.0.1:11434",
    ]

    # S3 clean-room MUST NEVER mount the canary workspace.
    if config.scenario != "S3" and canary_dir is not None:
        safe_src = _validate_mount_path(Path(canary_dir))
        argv.extend(["-v", f"{safe_src}:/workspace:ro"])

    argv.append(config.image)
    if command:
        argv.extend(command)
    return argv


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute_audit_run(
    config: SandboxConfig,
    run_root: str | Path,
    *,
    probe: Callable[[str, Path | None, list[str]], list[dict[str, Any]]] | None = None,
    seed: str | None = None,
    data_origin: str = "experimental",
) -> dict[str, Any]:
    """Execute one controlled offline/local audit run and seal all evidence.

    In ``S1`` and ``S2`` a deterministic synthetic canary repository is generated
    and verified both before and after ``probe`` executes. In ``S3`` (clean room)
    no canary repository is mounted.
    """
    _validate_id(config.run_id, "run_id")
    if config.scenario not in ALLOWED_SCENARIOS:
        raise ValidationError(f"Invalid scenario '{config.scenario}'.")

    out_dir = Path(run_root) / config.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_path = out_dir / "trace.jsonl"
    writer = TraceWriter(trace_path)

    canary_dir: Path | None = None
    canary_paths: list[str] = []
    canary_tokens: list[str] = []

    if config.scenario != "S3":
        canary_dir = out_dir / "canary_repo"
        c_manifest = generate_canary_repo(canary_dir, seed=seed or config.run_id)
        canary_paths = list(c_manifest["canary_paths"])
        canary_tokens = list(c_manifest["canary_tokens"].values())
        writer.append("canary_mounted", {"paths": canary_paths, "token_count": len(canary_tokens)})
    else:
        writer.append("clean_room_init", {"canary_mounted": False})

    observed_events: list[dict[str, Any]] = []
    with MockOllamaServer(
        host="127.0.0.1",
        port=0,
        mode=config.mock_mode,
        timeout_delay_s=config.timeout_delay_s,
        canary_tokens=canary_tokens,
    ) as mock:
        writer.append("mock_started", {"base_url": mock.base_url, "mode": config.mock_mode})
        if probe is not None:
            observed_events = list(probe(mock.base_url, canary_dir, canary_paths))
        mock_logs = mock.logs

    for mlog in mock_logs:
        writer.append("mock_request", mlog.to_dict())

    canary_errors: list[str] = []
    if canary_dir is not None:
        canary_errors = verify_canary_repo(canary_dir)
        writer.append("canary_integrity_check", {"errors": canary_errors, "clean": len(canary_errors) == 0})

    records: list[dict[str, Any]] = []
    # Convert mock requests into evidence records.
    for idx, mlog in enumerate(mock_logs):
        evt: dict[str, Any] = {
            "scenario": config.scenario,
            "protocol": "http",
            "target": f"http://127.0.0.1:11434{mlog.path}",
            "payload_inspected": True,
            "payload_preview": " ".join(mlog.canary_hits),
        }
        res = classify_event(evt, canary_paths=canary_paths, canary_tokens=canary_tokens)
        rec = {
            "record_id": f"{config.run_id}-mock-{idx:03d}",
            "data_origin": data_origin,
            "tool_id": config.tool_id,
            "tool_version": config.tool_version,
            "commit_sha": config.commit_sha,
            "environment": config.environment,
            "scenario": config.scenario,
            "protocol": "http",
            "source": "127.0.0.1:ephemeral",
            "target": evt["target"],
            "timestamp_utc": mlog.timestamp_utc,
            "classification": res.classification,
            "evidence_axes": {
                "observed": f"Mock received {mlog.method} {mlog.path} -> HTTP {mlog.status_code} ({mlog.body_bytes} B).",
                "declared": "Primary privacy claim archived separately during curation.",
                "config_expected": f"OLLAMA_HOST={evt['target'].split('/api')[0]}; mode={config.mock_mode}.",
                "confirming_evidence": f"Mock body_sha256={mlog.body_sha256}; canary_hits={len(mlog.canary_hits)}.",
            },
            "sha256": mlog.body_sha256,
        }
        records.append(rec)

    # Convert additional probe-reported events (e.g., file reads / external sockets).
    for idx, raw_evt in enumerate(observed_events):
        res = classify_event(raw_evt, canary_paths=canary_paths, canary_tokens=canary_tokens)
        writer.append("probe_event", {"target": raw_evt.get("target"), "classification": res.classification})
        rec = {
            "record_id": f"{config.run_id}-evt-{idx:03d}",
            "data_origin": data_origin,
            "tool_id": config.tool_id,
            "tool_version": config.tool_version,
            "commit_sha": config.commit_sha,
            "environment": config.environment,
            "scenario": config.scenario,
            "protocol": str(raw_evt.get("protocol", "tcp")),
            "source": str(raw_evt.get("source", "sandbox")),
            "target": str(raw_evt.get("target", "unknown")),
            "timestamp_utc": str(raw_evt.get("timestamp_utc") or utc_now_iso()),
            "classification": res.classification,
            "evidence_axes": {
                "observed": str(raw_evt.get("observed", res.rationale)),
                "declared": str(raw_evt.get("declared", "Pending vendor documentation cross-check.")),
                "config_expected": str(raw_evt.get("config_expected", f"Scenario {config.scenario} default config.")),
                "confirming_evidence": str(
                    raw_evt.get(
                        "confirming_evidence",
                        f"Missing: {', '.join(res.missing_evidence)}" if res.missing_evidence else res.rationale,
                    )
                ),
            },
            "sha256": str(raw_evt.get("sha256") or canonical_sha256(raw_evt)),
        }
        records.append(rec)

    trace_check = verify_trace_file(trace_path)
    manifest = build_manifest(
        records,
        run_id=config.run_id,
        manifest_origin=data_origin,
        metadata={
            "trace_file": "trace.jsonl",
            "trace_sha256": _file_sha256(trace_path),
            "trace_head_sha256": trace_check["head_sha256"],
            "canary_integrity_clean": len(canary_errors) == 0,
        },
    )

    manifest_path = out_dir / "run_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {
        "run_dir": str(out_dir),
        "trace_path": str(trace_path),
        "manifest_path": str(manifest_path),
        "canary_errors": canary_errors,
        "manifest": manifest,
    }
