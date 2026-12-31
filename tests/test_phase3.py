"""Phase 3 offline unittest suite: corpus protocol, validation, stratification, sealing."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lfi_core.corpus import (  # noqa: E402
    MANDATORY_GATES,
    seal_corpus_manifest,
    summarize_corpus,
    validate_corpus_entry,
    verify_corpus_manifest,
)
from lfi_core.schema import ValidationError  # noqa: E402


def _unit_entry(index: int, *, category: str = "cli", claim_type: str = "local_first", **overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "tool_id": f"unit-fixture-tool-{index:02d}",
        "name": f"Unit Fixture Tool {index:02d}",
        "category": category,
        "repo_url": f"https://github.com/fixture-org/unit-tool-{index:02d}",
        "license": "MIT",
        "commit_sha": f"a1b2c3d4{index:04x}",
        "claim_url": f"https://github.com/fixture-org/unit-tool-{index:02d}/blob/main/README.md",
        "claim_verbatim": "Runs locally using your own Ollama endpoint.",
        "claim_captured_utc": "2026-12-30T21:30:00Z",
        "claim_type": claim_type,
        "supports_ollama_endpoint": True,
        "selection_gates": {g: True for g in MANDATORY_GATES},
    }
    entry.update(overrides)
    return entry


class TestCorpusValidation(unittest.TestCase):
    def test_valid_entry_and_manifest_seal_and_tamper(self) -> None:
        entries = [_unit_entry(1, category="cli"), _unit_entry(2, category="mcp", claim_type="offline")]
        manifest = seal_corpus_manifest(entries, status="verified_corpus", generated_at_utc="2026-12-30T21:35:00Z")
        verify_corpus_manifest(manifest)

        self.assertEqual(manifest["summary"]["total_tools"], 2)
        self.assertFalse(manifest["summary"]["sample_size_ready"])

        tampered = json.loads(json.dumps(manifest))
        tampered["entries"][0]["claim_verbatim"] = "Altered quote."
        with self.assertRaises(ValidationError):
            verify_corpus_manifest(tampered)

    def test_rejects_placeholders_bad_urls_and_failed_gates(self) -> None:
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(1, repo_url="http://github.com/org/repo"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(2, repo_url="https://not-allowed.invalid/org/repo"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(3, claim_url="https://example.org/readme"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(4, claim_verbatim="[placeholder] private tool"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(5, commit_sha="DEMO_001"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(6, claim_captured_utc="2026-12-30"))
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(7, supports_ollama_endpoint=False))

        bad_gates = {g: True for g in MANDATORY_GATES}
        bad_gates["ic3_commit_pinned"] = False
        with self.assertRaises(ValidationError):
            validate_corpus_entry(_unit_entry(8, selection_gates=bad_gates))

    def test_rejects_duplicate_tool_id_and_repo_url(self) -> None:
        e1 = _unit_entry(1)
        e2 = _unit_entry(1, repo_url="https://github.com/fixture-org/other-repo")
        with self.assertRaises(ValidationError):
            seal_corpus_manifest([e1, e2])

        e3 = _unit_entry(2, repo_url=str(e1["repo_url"]) + "/")
        with self.assertRaises(ValidationError):
            seal_corpus_manifest([e1, e3])

    def test_stratification_and_target_sample_gate(self) -> None:
        cats = ["cli"] * 9 + ["editor_extension"] * 8 + ["mcp"] * 8 + ["self_hosted"] * 7
        entries = [_unit_entry(i + 1, category=c) for i, c in enumerate(cats)]
        summary = summarize_corpus(entries)
        self.assertEqual(summary["total_tools"], 32)
        self.assertTrue(summary["sample_size_ready"])
        self.assertEqual(summary["by_category"]["cli"], 9)
        self.assertEqual(summary["by_category"]["editor_extension"], 8)
        self.assertEqual(summary["by_category"]["mcp"], 8)
        self.assertEqual(summary["by_category"]["self_hosted"], 7)

        over = [_unit_entry(i + 1) for i in range(41)]
        self.assertFalse(summarize_corpus(over)["sample_size_ready"])

    def test_template_and_protocol_artifacts_exist_and_honest(self) -> None:
        tpl_path = ROOT / "data" / "corpus" / "corpus_template.json"
        self.assertTrue(tpl_path.is_file())
        tpl = json.loads(tpl_path.read_text(encoding="utf-8"))
        self.assertEqual(tpl["status"], "pending_curation")
        self.assertEqual(tpl["entries"], [])

        proto_path = ROOT / "docs" / "SELECTION_PROTOCOL.md"
        self.assertTrue(proto_path.is_file())
        proto_text = proto_path.read_text(encoding="utf-8")
        for marker in ("IC-1", "IC-2", "IC-3", "IC-4", "IC-5", "EC-1"):
            self.assertIn(marker, proto_text)

    def test_pilot_corpus_and_literature_seed_verify(self) -> None:
        pilot_path = ROOT / "data" / "corpus" / "pilot_corpus_5.json"
        self.assertTrue(pilot_path.is_file())
        pilot = json.loads(pilot_path.read_text(encoding="utf-8"))
        verify_corpus_manifest(pilot)
        self.assertEqual(pilot["summary"]["total_tools"], 5)
        self.assertFalse(pilot["summary"]["sample_size_ready"])
        self.assertEqual(set(pilot["summary"]["by_category"].keys()), {"cli", "editor_extension", "mcp", "self_hosted"})
        self.assertTrue(all(v >= 1 for v in pilot["summary"]["by_category"].values()))

        lit_path = ROOT / "docs" / "LITERATURE_SEED.md"
        self.assertTrue(lit_path.is_file())
        lit_text = lit_path.read_text(encoding="utf-8")
        self.assertIn("api.crossref.org", lit_text)
        self.assertIn("10.46793/saum26.258v", lit_text)


if __name__ == "__main__":
    unittest.main()
