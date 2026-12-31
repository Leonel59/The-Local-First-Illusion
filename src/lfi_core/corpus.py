"""Corpus curation validator, stratification analyzer, and SHA-256 sealer.

Stdlib-only. Enforces primary-source commit pinning, OSI open-source scope,
verbatim privacy-claim archiving, and anti-placeholder guards so no fabricated
or unverified entries can enter a ``verified_corpus`` manifest.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .schema import ValidationError, canonical_sha256, is_valid_utc_iso, utc_now_iso

CORPUS_SCHEMA_VERSION = "1.0.0"

ALLOWED_CATEGORIES: frozenset[str] = frozenset({"cli", "editor_extension", "mcp", "self_hosted"})
ALLOWED_CLAIM_TYPES: frozenset[str] = frozenset({"local_first", "privacy_first", "self_hosted", "offline"})
ALLOWED_HOSTS: frozenset[str] = frozenset({"github.com", "gitlab.com", "codeberg.org"})
ALLOWED_CORPUS_STATUS: frozenset[str] = frozenset({"pending_curation", "verified_corpus"})

MANDATORY_GATES: tuple[str, ...] = (
    "ic1_oss_license",
    "ic2_explicit_claim",
    "ic3_commit_pinned",
    "ic4_mock_compatible",
    "ic5_ethical_scope",
)

MIN_SAMPLE_TARGET = 30
MAX_SAMPLE_TARGET = 40

_HEX_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_TOOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_MARKERS: tuple[str, ...] = ("example.org", "example.com", "example.invalid", "demo_", "todo", "tbd", "[placeholder]")


def _is_placeholder(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


def _validate_https_url(url: str, label: str, *, require_repo_host: bool = False) -> None:
    if not isinstance(url, str) or not url.strip():
        raise ValidationError(f"Field '{label}' must be a non-empty HTTPS URL.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValidationError(f"Field '{label}' must use https:// with a valid host, got '{url}'.")
    host = parsed.netloc.lower().split(":", 1)[0]
    if require_repo_host and host not in ALLOWED_HOSTS:
        raise ValidationError(f"Repository host '{host}' is not in allowed OSS hosts {sorted(ALLOWED_HOSTS)}.")
    if _is_placeholder(url):
        raise ValidationError(f"Placeholder URL rejected in '{label}': '{url}'.")


def validate_corpus_entry(entry: dict[str, Any]) -> None:
    """Validate one curated tool entry against all Phase 3 inclusion gates."""
    if not isinstance(entry, dict):
        raise ValidationError("Corpus entry must be a dict.")

    tool_id = entry.get("tool_id")
    if not isinstance(tool_id, str) or not _TOOL_ID_RE.fullmatch(tool_id):
        raise ValidationError(f"Invalid tool_id '{tool_id}'. Use lowercase slug (a-z, 0-9, ._-).")

    for key in ("name", "license", "claim_verbatim"):
        val = entry.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(f"Field '{key}' must be a non-empty string.")
        if _is_placeholder(val):
            raise ValidationError(f"Placeholder text rejected in '{key}' for '{tool_id}'.")

    if entry.get("category") not in ALLOWED_CATEGORIES:
        raise ValidationError(
            f"Invalid category '{entry.get('category')}'. Expected one of {sorted(ALLOWED_CATEGORIES)}."
        )

    if entry.get("claim_type") not in ALLOWED_CLAIM_TYPES:
        raise ValidationError(
            f"Invalid claim_type '{entry.get('claim_type')}'. Expected one of {sorted(ALLOWED_CLAIM_TYPES)}."
        )

    _validate_https_url(entry.get("repo_url", ""), "repo_url", require_repo_host=True)
    _validate_https_url(entry.get("claim_url", ""), "claim_url", require_repo_host=False)

    commit = entry.get("commit_sha")
    if not isinstance(commit, str) or not _HEX_COMMIT_RE.fullmatch(commit):
        raise ValidationError(f"commit_sha must be 7-40 hex chars, got '{commit}'.")

    captured = entry.get("claim_captured_utc")
    if not isinstance(captured, str) or not is_valid_utc_iso(captured):
        raise ValidationError(f"claim_captured_utc must be valid UTC ISO-8601, got '{captured}'.")

    if entry.get("supports_ollama_endpoint") is not True:
        raise ValidationError(f"Tool '{tool_id}' must support local Ollama endpoint (IC-4).")

    gates = entry.get("selection_gates")
    if not isinstance(gates, dict):
        raise ValidationError("Field 'selection_gates' must be a dict.")
    failed = [g for g in MANDATORY_GATES if gates.get(g) is not True]
    if failed:
        raise ValidationError(f"Tool '{tool_id}' failed mandatory inclusion gate(s): {', '.join(failed)}.")


def summarize_corpus(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute deterministic stratification counts and sample-size readiness."""
    by_category: dict[str, int] = {k: 0 for k in sorted(ALLOWED_CATEGORIES)}
    by_claim_type: dict[str, int] = {k: 0 for k in sorted(ALLOWED_CLAIM_TYPES)}

    for entry in entries:
        cat = entry.get("category")
        ctype = entry.get("claim_type")
        if cat in by_category:
            by_category[cat] += 1
        if ctype in by_claim_type:
            by_claim_type[ctype] += 1

    total = len(entries)
    return {
        "total_tools": total,
        "target_min": MIN_SAMPLE_TARGET,
        "target_max": MAX_SAMPLE_TARGET,
        "sample_size_ready": MIN_SAMPLE_TARGET <= total <= MAX_SAMPLE_TARGET,
        "by_category": by_category,
        "by_claim_type": by_claim_type,
    }


def seal_corpus_manifest(
    entries: list[dict[str, Any]],
    *,
    status: str = "verified_corpus",
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Validate, deduplicate, summarize, and SHA-256-seal a corpus manifest."""
    if status not in ALLOWED_CORPUS_STATUS:
        raise ValidationError(f"Invalid corpus status '{status}'.")
    if not isinstance(entries, list):
        raise ValidationError("entries must be a list.")

    seen_ids: set[str] = set()
    seen_repos: set[str] = set()

    for entry in entries:
        validate_corpus_entry(entry)
        tid = entry["tool_id"]
        repo = entry["repo_url"].rstrip("/").lower()
        if tid in seen_ids:
            raise ValidationError(f"Duplicate tool_id '{tid}' in corpus.")
        if repo in seen_repos:
            raise ValidationError(f"Duplicate repo_url '{entry['repo_url']}' in corpus.")
        seen_ids.add(tid)
        seen_repos.add(repo)

    ts = generated_at_utc if generated_at_utc is not None else utc_now_iso()
    if not is_valid_utc_iso(ts):
        raise ValidationError(f"generated_at_utc must be valid UTC ISO-8601, got '{ts}'.")

    summary = summarize_corpus(entries)
    body = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "status": status,
        "generated_at_utc": ts,
        "summary": summary,
        "entries": entries,
    }
    return {
        **body,
        "corpus_sha256": canonical_sha256(body),
    }


def verify_corpus_manifest(manifest: dict[str, Any]) -> None:
    """Verify integrity, uniqueness, and inclusion-gate compliance of a corpus manifest."""
    if not isinstance(manifest, dict):
        raise ValidationError("Corpus manifest must be a dict.")

    claimed = manifest.get("corpus_sha256")
    if not isinstance(claimed, str) or not _HEX64_RE.fullmatch(claimed):
        raise ValidationError("Corpus manifest missing valid 64-hex 'corpus_sha256'.")

    body = {k: v for k, v in manifest.items() if k != "corpus_sha256"}
    computed = canonical_sha256(body)
    if computed != claimed:
        raise ValidationError(f"Corpus manifest tamper detected: expected {claimed}, computed {computed}.")

    entries = body.get("entries")
    if not isinstance(entries, list):
        raise ValidationError("Corpus manifest 'entries' must be a list.")

    seen_ids: set[str] = set()
    seen_repos: set[str] = set()
    for entry in entries:
        validate_corpus_entry(entry)
        tid = entry["tool_id"]
        repo = entry["repo_url"].rstrip("/").lower()
        if tid in seen_ids:
            raise ValidationError(f"Duplicate tool_id '{tid}' in corpus manifest.")
        if repo in seen_repos:
            raise ValidationError(f"Duplicate repo_url '{entry['repo_url']}' in corpus manifest.")
        seen_ids.add(tid)
        seen_repos.add(repo)
