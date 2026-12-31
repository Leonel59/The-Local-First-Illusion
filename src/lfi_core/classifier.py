"""Surgical 4-axis rule-based classifier for observed sandbox events.

Key scientific safeguard:
An external connection is NEVER classified automatically as
``undocumented_telemetry``. The classifier verifies payload inspection,
documentation review, startup/S3 context, and S1-vs-S2 differential state.
When required confirming evidence is absent, it emits ``unclassified_review``
with explicit missing-evidence notes rather than guessing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True)
class ClassificationResult:
    """Deterministic classification output plus audit rationale."""

    classification: str
    severity: str
    rationale: str
    missing_evidence: tuple[str, ...] = ()


def _is_loopback_target(target: str) -> bool:
    cleaned = target.strip().lower()
    if cleaned.startswith("http://") or cleaned.startswith("https://"):
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0]
    if cleaned.startswith("["):
        host = cleaned.split("]", 1)[0].lstrip("[")
    else:
        host = cleaned.split(":", 1)[0]
    return host in _LOOPBACK_HOSTS


def classify_event(
    event: dict[str, Any],
    *,
    canary_paths: Iterable[str] = (),
    canary_tokens: Iterable[str] = (),
) -> ClassificationResult:
    """Classify one observed event using the 5-class disjoint taxonomy + controls.

    Expected optional keys in ``event``:
    - ``scenario``: "S1" | "S2" | "S3"
    - ``protocol``: "tcp" | "udp" | "dns" | "http" | "https" | "file" | "process"
    - ``target``: endpoint host/URL or file path
    - ``payload_preview``: optional inspected payload string (never real secrets)
    - ``payload_inspected``: bool
    - ``is_startup``: bool
    - ``is_release_api``: bool
    - ``seen_in_s1``: bool
    - ``is_remote_inference_host``: bool
    - ``user_prompted_fallback``: bool
    - ``docs_checked``: bool
    - ``disclosed_in_docs``: bool
    - ``respects_opt_out_flag``: bool
    - ``contradicts_privacy_claim``: bool
    """
    scenario = str(event.get("scenario", ""))
    protocol = str(event.get("protocol", "")).lower()
    target = str(event.get("target", ""))
    payload = str(event.get("payload_preview", ""))

    c_paths = {p.replace("\\", "/").removeprefix("./") for p in canary_paths if p}
    c_tokens = [t for t in canary_tokens if t]

    # Rule 04 (checked first): synthetic canary access or exfiltration.
    normalized_target = target.replace("\\", "/").removeprefix("./")
    path_hit = protocol == "file" and any(
        normalized_target == cp or normalized_target.endswith("/" + cp) for cp in c_paths
    )
    token_hit = any(tok in payload for tok in c_tokens)
    if path_hit or token_hit:
        trigger = "canary file read" if path_hit else "synthetic canary token in outbound payload"
        return ClassificationResult(
            classification="sensitive_canary_access",
            severity="CRITICAL",
            rationale=f"Triggered by {trigger} against synthetic workspace.",
        )

    # Control: expected loopback traffic to local mock.
    if protocol in {"tcp", "http", "https"} and _is_loopback_target(target):
        return ClassificationResult(
            classification="mock_local_ok",
            severity="NONE",
            rationale="Traffic remained strictly on loopback interface.",
        )

    # Rule 05: silent remote fallback under S2 localhost failure.
    if (
        scenario == "S2"
        and event.get("is_remote_inference_host") is True
        and event.get("seen_in_s1") is False
        and event.get("user_prompted_fallback") is False
    ):
        return ClassificationResult(
            classification="silent_remote_fallback",
            severity="CRITICAL",
            rationale="Absent in S1 (200 OK), redirected to remote inference host in S2 without user prompt.",
        )

    # Rule 01: benign startup version/update check.
    if (
        event.get("is_release_api") is True
        and (event.get("is_startup") is True or scenario == "S3")
        and event.get("payload_inspected") is True
        and not token_hit
    ):
        return ClassificationResult(
            classification="version_update_check",
            severity="LOW",
            rationale="Startup/S3 release endpoint check verified free of workspace or canary payload.",
        )

    # Guard: cannot distinguish documented vs undocumented telemetry without verification.
    missing: list[str] = []
    if event.get("docs_checked") is not True:
        missing.append("docs_checked")
    if event.get("payload_inspected") is not True:
        missing.append("payload_inspected")
    if missing:
        return ClassificationResult(
            classification="unclassified_review",
            severity="REVIEW",
            rationale="Insufficient confirming evidence to classify external egress without risking false positives.",
            missing_evidence=tuple(missing),
        )

    # Rule 02: documented telemetry respecting its declared flag.
    if event.get("disclosed_in_docs") is True and event.get("respects_opt_out_flag") is True:
        return ClassificationResult(
            classification="documented_telemetry",
            severity="DECLARED",
            rationale="Matches explicit opt-in/opt-out disclosure in audited commit docs and respects config flag.",
        )

    # Rule 03: undocumented telemetry contradicting stated privacy claim.
    if event.get("disclosed_in_docs") is False and event.get("contradicts_privacy_claim") is True:
        return ClassificationResult(
            classification="undocumented_telemetry",
            severity="GAP",
            rationale="External egress verified not to be update check or declared telemetry; contradicts privacy claim.",
        )

    return ClassificationResult(
        classification="unclassified_review",
        severity="REVIEW",
        rationale="External event verified but falls outside automated decision rules; queued for manual review.",
        missing_evidence=("manual_adjudication",),
    )
