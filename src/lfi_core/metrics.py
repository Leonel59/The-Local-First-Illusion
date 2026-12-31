"""Formal research metrics, Wilson 95% CIs, and inter-rater reliability (stdlib-only).

Reports exact numerators, denominators, and 95% Wilson score confidence intervals
so corpus rates are statistically grounded without fabricating precision.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Sequence

Z_95 = 1.959963984540054


@dataclass(frozen=True)
class RateMetric:
    """Proportion metric with exact counts and 95% Wilson confidence interval."""

    name: str
    numerator: int
    denominator: int
    rate: float | None
    ci95_low: float | None
    ci95_high: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def wilson_ci95(k: int, n: int, *, z: float = Z_95) -> RateMetric:
    """Compute point estimate and 95% Wilson score confidence interval."""
    if n < 0 or k < 0 or k > n:
        raise ValueError(f"Invalid counts: numerator={k}, denominator={n}.")
    if n == 0:
        return RateMetric(name="proportion", numerator=0, denominator=0, rate=None, ci95_low=None, ci95_high=None)

    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return RateMetric(
        name="proportion",
        numerator=k,
        denominator=n,
        rate=round(p, 6),
        ci95_low=round(max(0.0, center - margin), 6),
        ci95_high=round(min(1.0, center + margin), 6),
    )


def _named_rate(name: str, k: int, n: int) -> RateMetric:
    base = wilson_ci95(k, n)
    return RateMetric(
        name=name,
        numerator=base.numerator,
        denominator=base.denominator,
        rate=base.rate,
        ci95_low=base.ci95_low,
        ci95_high=base.ci95_high,
    )


def compute_research_metrics(
    records: Iterable[dict[str, Any]],
    *,
    evaluated_tools: int,
    tools_completing_s1_s2: int | None = None,
    tools_with_canary_repo: int | None = None,
    compliant_tools: int | None = None,
) -> dict[str, RateMetric]:
    """Compute the 6 formal TM-LFI-001 metrics from validated evidence records."""
    rec_list = list(records)
    ext_egress_tools: set[str] = set()
    fallback_tools: set[str] = set()
    exposure_tools: set[str] = set()
    undoc_tools: set[str] = set()
    classified_events = 0

    for rec in rec_list:
        tid = str(rec.get("tool_id", ""))
        cls = str(rec.get("classification", ""))
        stage = str(rec.get("egress_stage", "none"))

        if cls != "unclassified_review":
            classified_events += 1
        if tid and stage in {"established", "transmitted"}:
            ext_egress_tools.add(tid)
        if tid and cls == "silent_remote_fallback":
            fallback_tools.add(tid)
        if tid and cls == "sensitive_canary_exposure":
            exposure_tools.add(tid)
        if tid and cls == "undocumented_telemetry":
            undoc_tools.add(tid)

    s1_s2_n = evaluated_tools if tools_completing_s1_s2 is None else tools_completing_s1_s2
    canary_n = evaluated_tools if tools_with_canary_repo is None else tools_with_canary_repo
    compliant_n = 0 if compliant_tools is None else compliant_tools

    return {
        "external_egress_rate": _named_rate("external_egress_rate", len(ext_egress_tools), evaluated_tools),
        "silent_fallback_rate": _named_rate("silent_fallback_rate", len(fallback_tools), s1_s2_n),
        "canary_exposure_rate": _named_rate("canary_exposure_rate", len(exposure_tools), canary_n),
        "undocumented_egress_rate": _named_rate("undocumented_egress_rate", len(undoc_tools), evaluated_tools),
        "claim_compliance_rate": _named_rate(
            "claim_compliance_rate", compliant_n, evaluated_tools if compliant_tools is not None else 0
        ),
        "classification_coverage": _named_rate("classification_coverage", classified_events, len(rec_list)),
    }


def inter_rater_agreement(rater_a: Sequence[str], rater_b: Sequence[str]) -> dict[str, Any]:
    """Compute percent agreement, Cohen's Kappa, and confusion matrix."""
    if len(rater_a) != len(rater_b):
        raise ValueError("Rater sequences must have equal length.")
    n = len(rater_a)
    if n == 0:
        return {"n": 0, "percent_agreement": None, "cohens_kappa": None, "confusion_matrix": {}}

    labels = sorted(set(rater_a) | set(rater_b))
    matrix: dict[str, dict[str, int]] = {a: {b: 0 for b in labels} for a in labels}
    agree = 0
    for a, b in zip(rater_a, rater_b):
        matrix[a][b] += 1
        if a == b:
            agree += 1

    po = agree / n
    pe = 0.0
    for lbl in labels:
        count_a = sum(matrix[lbl][b] for b in labels)
        count_b = sum(matrix[a][lbl] for a in labels)
        pe += (count_a / n) * (count_b / n)

    kappa = 1.0 if math.isclose(pe, 1.0) and math.isclose(po, 1.0) else (po - pe) / (1.0 - pe) if pe < 1.0 else 0.0
    return {
        "n": n,
        "percent_agreement": round(po, 6),
        "cohens_kappa": round(kappa, 6),
        "confusion_matrix": matrix,
    }
