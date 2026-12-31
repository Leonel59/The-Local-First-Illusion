"""Core offline infrastructure for The Local-First Illusion (TM-LFI-001)."""

from .canary import generate_canary_repo, verify_canary_repo
from .classifier import ClassificationResult, classify_event
from .ollama_mock import MockOllamaServer, MockRequestLog
from .sandbox import SandboxConfig, build_docker_run_command, execute_audit_run
from .schema import (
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

__version__ = "0.2.0"

__all__ = [
    "ALLOWED_ORIGINS",
    "ALLOWED_SCENARIOS",
    "CONTROL_CLASSES",
    "ClassificationResult",
    "MockOllamaServer",
    "MockRequestLog",
    "SandboxConfig",
    "TAXONOMY_CLASSES",
    "TraceWriter",
    "ValidationError",
    "__version__",
    "build_docker_run_command",
    "build_manifest",
    "canonical_sha256",
    "classify_event",
    "execute_audit_run",
    "generate_canary_repo",
    "validate_record",
    "verify_canary_repo",
    "verify_manifest",
    "verify_trace_file",
]
