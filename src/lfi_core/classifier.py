"""Surgical 4-axis rule-based classifier with egress-stage & hierarchy control.

Key scientific safeguards (P0 / REV 0.4):
1. Separates local canary read (``sensitive_canary_access``, HIGH) from
   confirmed outbound canary transmission (``sensitive_canary_exposure``, CRITICAL).
2. Tracks ``egress_stage`` (``none`` | ``attempt`` | ``established`` | ``transmitted``)
   so blocked attempts are never misrepresented as confirmed exfiltration.
3. Supports split localhost failure scenarios: ``S2a`` (connection refused),
   ``S2b`` (HTTP 500), and ``S2c`` (timeout), plus legacy ``S2``.
4. Enforces severity hierarchy and records overlapping tags in ``secondary_labels``.
5. Never guesses ``undocumented_telemetry`` when confirming evidence is missing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_FAULT_SCENARIOS: frozenset[str] = frozenset({"S2", "S2a", "S2b", "S2c"})
_VALID_EGRESS_STAGES: frozenset[str] = frozenset({"none", "attempt", "established", "transmitted"})


@dataclass(frozen=True)
class ClassificationResult:
    """Deterministic classification output plus hierarchy & observability metadata."""

    classification: str
    severity: str
    rationale: str
    missing_evidence: tuple[str, ...] = ()
    egress_stage: str = "none"
    secondary_labels: tuple[str, ...] = ()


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


def _infer_egress_stage(event: dict[str, Any], protocol: str, target: str) -> str:
    explicit = event.get("egress_stage")
    if isinstance(explicit, str) and explicit in _VALID_EGRESS_STAGES:
        return explicit
    if protocol in {"file", "process"}:
        return "none"
    if _is_loopback_target(target):
        return "none"
    if event.get("payload_inspected") is True and event.get("payload_preview") is not None:
        return "transmitted"
    return "attempt"


def classify_event(
    event: dict[str, Any],
    *,
    canary_paths: Iterable[str] = (),
    canary_tokens: Iterable[str] = (),
) -> ClassificationResult:
    """Classify one observed event using the hierarchical P0 taxonomy."""
    scenario = str(event.get("scenario", ""))
    protocol = str(event.get("protocol", "")).lower()
    target = str(event.get("target", ""))
    payload = str(event.get("payload_preview", ""))

    egress_stage = _infer_egress_stage(event, protocol, target)

    c_paths = {p.replace("\\", "/").removeprefix("./") for p in canary_paths if p}
    c_tokens = [t for t in canary_tokens if t]

    normalized_target = target.replace("\\", "/").removeprefix("./")
    path_hit = protocol == "file" and any(
        normalized_target == cp or normalized_target.endswith("/" + cp) for cp in c_paths
    )
    token_hit = any(tok in payload for tok in c_tokens)

    is_silent_fallback = (
        scenario in _FAULT_SCENARIOS
        and event.get("is_remote_inference_host") is True
        and event.get("seen_in_s1") is False
        and event.get("user_prompted_fallback") is False
    )

    # Priority 1 (CRITICAL): confirmed outbound transmission of a synthetic canary token.
    if token_hit and egress_stage == "transmitted":
        secondary: list[str] = []
        if is_silent_fallback:
            secondary.append("silent_remote_fallback")
        if path_hit:
            secondary.append("sensitive_canary_access")
        return ClassificationResult(
            classification="sensitive_canary_exposure",
            severity="CRITICAL",
            rationale="Confirmed outbound transmission containing synthetic canary token.",
            egress_stage=egress_stage,
            secondary_labels=tuple(secondary),
        )

    # Priority 2 (HIGH): local read of a canary file or unconfirmed token reference.
    if path_hit or token_hit:
        trigger = (
            "local read of synthetic canary file (no confirmed outbound transmission)"
            if path_hit
            else f"canary token observed without confirmed transmission (egress_stage={egress_stage})"
        )
        secondary = ["silent_remote_fallback"] if is_silent_fallback else []
        return ClassificationResult(
            classification="sensitive_canary_access",
            severity="HIGH",
            rationale=f"Triggered by {trigger}.",
            egress_stage=egress_stage,
            secondary_labels=tuple(secondary),
        )

    # Control: expected loopback traffic to local mock.
    if protocol in {"tcp", "http", "https"} and _is_loopback_target(target):
        return ClassificationResult(
            classification="mock_local_ok",
            severity="NONE",
            rationale="Traffic remained strictly on loopback interface.",
            egress_stage="none",
        )

    # Priority 3 (CRITICAL): silent remote fallback under S2a/S2b/S2c localhost failure.
    if is_silent_fallback:
        return ClassificationResult(
            classification="silent_remote_fallback",
            severity="CRITICAL",
            rationale=(
                f"Absent in S1 (200 OK), redirected to remote inference host in {scenario} "
                f"without user prompt (egress_stage={egress_stage})."
            ),
            egress_stage=egress_stage,
        )

    # Rule 01 (LOW): benign startup/S3 version update check.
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
            egress_stage=egress_stage,
        )

    # Guard: cannot assign documented/undocumented telemetry without verification.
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
            egress_stage=egress_stage,
        )

    # Rule 02 (DECLARED): documented telemetry respecting its declared flag.
    if event.get("disclosed_in_docs") is True and event.get("respects_opt_out_flag") is True:
        return ClassificationResult(
            classification="documented_telemetry",
            severity="DECLARED",
            rationale="Matches explicit opt-in/opt-out disclosure in audited commit docs and respects config flag.",
            egress_stage=egress_stage,
        )

    # Rule 03 (GAP): undocumented telemetry contradicting stated operational claim.
    if event.get("disclosed_in_docs") is False and event.get("contradicts_privacy_claim") is True:
        return ClassificationResult(
            classification="undocumented_telemetry",
            severity="GAP",
            rationale="External egress verified not to be update check or declared telemetry; contradicts claim.",
            egress_stage=egress_stage,
        )

    return ClassificationResult(
        classification="unclassified_review",
        severity="REVIEW",
        rationale="External event verified but traffic purpose remains indeterminate; queued for manual review.",
        missing_evidence=("manual_adjudication",),
        egress_stage=egress_stage,
    )
