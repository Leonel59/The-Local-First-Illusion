"""Core offline infrastructure for The Local-First Illusion (TM-LFI-001)."""

from .canary import generate_canary_repo, verify_canary_repo
from .classifier import ClassificationResult, classify_event
from .ollama_mock import MockOllamaServer, MockRequestLog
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

__version__ = "0.1.0"

__all__ = [
    "ALLOWED_ORIGINS",
    "ALLOWED_SCENARIOS",
    "CONTROL_CLASSES",
    "ClassificationResult",
    "MockOllamaServer",
    "MockRequestLog",
    "TAXONOMY_CLASSES",
    "ValidationError",
    "__version__",
    "build_manifest",
    "canonical_sha256",
    "classify_event",
    "generate_canary_repo",
    "validate_record",
    "verify_canary_repo",
    "verify_manifest",
]
