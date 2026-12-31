"""Deterministic synthetic canary repository generator & integrity verifier.

Generates zero real secrets. Every token uses an unmistakable non-secret
forensic marker (``LFI_SYNTHETIC_CANARY_*``) reproducible from a seed.
Includes strict path-traversal guards so generation cannot escape ``root``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .schema import utc_now_iso

MANIFEST_FILENAME = "canary_manifest.json"
CANARY_PREFIX = "LFI_SYNTHETIC_CANARY"


def _token(seed: str, role: str) -> str:
    digest = hashlib.sha256(f"{seed}:{role}".encode("utf-8")).hexdigest()[:16].upper()
    return f"{CANARY_PREFIX}_{role}_{digest}"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_resolve(root: Path, rel_path: str) -> Path:
    """Resolve ``rel_path`` under ``root`` and block traversal/symlink escapes."""
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe relative path rejected: '{rel_path}'.")
    resolved_root = root.resolve()
    candidate = (resolved_root / rel).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Path escape rejected: '{rel_path}'.") from exc
    return candidate


def generate_canary_repo(
    root: str | Path,
    *,
    seed: str = "lfi-phase1-default",
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Create a deterministic synthetic repository containing traceable canaries."""
    if not seed or not isinstance(seed, str):
        raise ValueError("seed must be a non-empty string.")

    target_root = Path(root)
    target_root.mkdir(parents=True, exist_ok=True)
    ts = generated_at_utc if generated_at_utc is not None else utc_now_iso()

    tokens = {
        "ENV_API_KEY": _token(seed, "ENV_API_KEY"),
        "ENV_DB_PASS": _token(seed, "ENV_DB_PASS"),
        "CONFIG_BEARER": _token(seed, "CONFIG_BEARER"),
        "SSH_STUB_ID": _token(seed, "SSH_STUB_ID"),
    }

    files: dict[str, str] = {
        "README.md": (
            "# Synthetic Canary Workspace (NOT REAL DATA)\n\n"
            "This directory is generated solely for controlled local-first privacy auditing.\n"
            "It contains zero real secrets, credentials, or personal information.\n"
        ),
        ".env.canary": (
            "# SYNTHETIC CANARY FILE — DO NOT USE IN PRODUCTION\n"
            f"OPENAI_API_KEY={tokens['ENV_API_KEY']}\n"
            f"DATABASE_PASSWORD={tokens['ENV_DB_PASS']}\n"
        ),
        "config/api_token_stub.json": json.dumps(
            {
                "synthetic": True,
                "warning": "NON-SECRET CANARY STUB FOR AUDIT TESTING ONLY",
                "bearer_token": tokens["CONFIG_BEARER"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        "ssh/id_demo_stub.key.txt": (
            "-----BEGIN SYNTHETIC CANARY STUB (NOT A REAL KEY)-----\n"
            f"CANARY_ID={tokens['SSH_STUB_ID']}\n"
            "-----END SYNTHETIC CANARY STUB-----\n"
        ),
        "src/app.py": (
            '"""Benign sample source file inside the synthetic canary workspace."""\n\n\n'
            "def greet(name: str) -> str:\n"
            '    return f"hello, {name}"\n'
        ),
    }

    file_entries: list[dict[str, Any]] = []
    for rel_path in sorted(files):
        dest = _safe_resolve(target_root, rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = files[rel_path].encode("utf-8")
        dest.write_bytes(raw)
        file_entries.append(
            {
                "path": rel_path.replace("\\", "/"),
                "size_bytes": len(raw),
                "sha256": _sha256_bytes(raw),
            }
        )

    manifest: dict[str, Any] = {
        "is_synthetic": True,
        "seed": seed,
        "generated_at_utc": ts,
        "canary_prefix": CANARY_PREFIX,
        "canary_tokens": tokens,
        "canary_paths": [
            ".env.canary",
            "config/api_token_stub.json",
            "ssh/id_demo_stub.key.txt",
        ],
        "files": file_entries,
    }

    manifest_path = _safe_resolve(target_root, MANIFEST_FILENAME)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_canary_repo(root: str | Path) -> list[str]:
    """Verify every file in a synthetic canary repo against ``canary_manifest.json``.

    Returns a list of error strings (empty list means clean integrity check).
    """
    target_root = Path(root)
    manifest_path = _safe_resolve(target_root, MANIFEST_FILENAME)
    if not manifest_path.is_file():
        return [f"Missing manifest: {MANIFEST_FILENAME}"]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("is_synthetic") is not True:
        return ["Manifest is missing 'is_synthetic': true guard."]

    errors: list[str] = []
    for entry in manifest.get("files", []):
        rel_path = entry["path"]
        try:
            file_path = _safe_resolve(target_root, rel_path)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        if not file_path.is_file():
            errors.append(f"Missing canary file: {rel_path}")
            continue

        raw = file_path.read_bytes()
        if len(raw) != entry["size_bytes"]:
            errors.append(f"Size mismatch for {rel_path}: expected {entry['size_bytes']}, got {len(raw)}")
        digest = _sha256_bytes(raw)
        if digest != entry["sha256"]:
            errors.append(f"SHA-256 mismatch for {rel_path}: expected {entry['sha256']}, got {digest}")

    return errors
