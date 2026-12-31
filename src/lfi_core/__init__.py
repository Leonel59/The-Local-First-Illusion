"""Core offline infrastructure for The Local-First Illusion (TM-LFI-001)."""

from .canary import generate_canary_repo, verify_canary_repo
from .classifier import ClassificationResult, classify_event
from .corpus import (
    ALLOWED_CATEGORIES,
    ALLOWED_CLAIM_TYPES,
    MANDATORY_GATES,
    seal_corpus_manifest,
    summarize_corpus,
    validate_corpus_entry,
    verify_corpus_manifest,
)
from .metrics import RateMetric, compute_research_metrics, inter_rater_agreement, wilson_ci95
from .ollama_mock import MockOllamaServer, MockRequestLog
from .sandbox import SandboxConfig, build_docker_run_command, execute_audit_run
from .schema import (
    ALLOWED_EGRESS_STAGES,
    ALLOWED_ORIGINS,
    ALLOWED_SCENARIOS,
    CONTROL_CLASSES,
    TAXONOMY_CLASSES,
    ValidationError,
    build_manifest,
    canonical_sha256,
    validate_record,
    verify_manifest,
)
from .trace_log import TraceWriter, verify_trace_file

__version__ = "0.4.0"

__all__ = [
    "ALLOWED_CATEGORIES",
    "ALLOWED_CLAIM_TYPES",
    "ALLOWED_EGRESS_STAGES",
    "ALLOWED_ORIGINS",
    "ALLOWED_SCENARIOS",
    "CONTROL_CLASSES",
    "ClassificationResult",
    "MANDATORY_GATES",
    "MockOllamaServer",
    "MockRequestLog",
    "RateMetric",
    "SandboxConfig",
    "TAXONOMY_CLASSES",
    "TraceWriter",
    "ValidationError",
    "__version__",
    "build_docker_run_command",
    "build_manifest",
    "canonical_sha256",
    "classify_event",
    "compute_research_metrics",
    "execute_audit_run",
    "generate_canary_repo",
    "inter_rater_agreement",
    "seal_corpus_manifest",
    "summarize_corpus",
    "validate_corpus_entry",
    "validate_record",
    "verify_canary_repo",
    "verify_corpus_manifest",
    "verify_manifest",
    "verify_trace_file",
    "wilson_ci95",
]
