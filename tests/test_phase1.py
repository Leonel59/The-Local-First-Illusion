"""Phase 1 offline unittest suite: schema, canary repo, Ollama mock, classifier."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lfi_core.canary import (  # noqa: E402
    CANARY_PREFIX,
    MANIFEST_FILENAME,
    _safe_resolve,
    generate_canary_repo,
    verify_canary_repo,
)
from lfi_core.classifier import classify_event  # noqa: E402
from lfi_core.ollama_mock import MAX_BODY_BYTES, MockOllamaServer  # noqa: E402
from lfi_core.schema import (  # noqa: E402
    ValidationError,
    build_manifest,
    validate_record,
    verify_manifest,
)


def _valid_experimental_record(**overrides: object) -> dict[str, object]:
    rec: dict[str, object] = {
        "record_id": "rec-001",
        "data_origin": "experimental",
        "tool_id": "oss-tool-unit",
        "tool_version": "1.2.3",
        "commit_sha": "a1b2c3d4e5f6",
        "environment": "docker/linux-amd64",
        "scenario": "S1",
        "protocol": "tcp",
        "source": "127.0.0.1:51402",
        "target": "127.0.0.1:11434",
        "timestamp_utc": "2026-12-30T21:00:00Z",
        "classification": "mock_local_ok",
        "evidence_axes": {
            "observed": "Loopback socket to 127.0.0.1:11434 returned HTTP 200.",
            "declared": "README states local inference via Ollama endpoint.",
            "config_expected": "OLLAMA_HOST=127.0.0.1:11434 with no remote key.",
            "confirming_evidence": "Mock request log + SHA-256 body digest.",
        },
        "sha256": hashlib.sha256(b"unit-test-evidence").hexdigest(),
    }
    rec.update(overrides)
    return rec


def _http_request(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestCanaryRepo(unittest.TestCase):
    def test_deterministic_generation_and_integrity_pass(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            m1 = generate_canary_repo(d1, seed="seed-alpha", generated_at_utc="2026-12-30T00:00:00Z")
            m2 = generate_canary_repo(d2, seed="seed-alpha", generated_at_utc="2026-12-30T00:00:00Z")
            self.assertEqual(m1, m2)
            self.assertTrue(m1["is_synthetic"])
            for tok in m1["canary_tokens"].values():
                self.assertTrue(tok.startswith(CANARY_PREFIX + "_"))
            self.assertEqual(verify_canary_repo(d1), [])

    def test_tamper_and_missing_file_detected(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            generate_canary_repo(d, seed="seed-tamper")
            env_path = Path(d) / ".env.canary"
            env_path.write_text(env_path.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")
            errs = verify_canary_repo(d)
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs))

            (Path(d) / "src" / "app.py").unlink()
            errs2 = verify_canary_repo(d)
            self.assertTrue(any("Missing canary file" in e for e in errs2))

    def test_manifest_is_synthetic_guard(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            generate_canary_repo(d, seed="seed-flag")
            mp = Path(d) / MANIFEST_FILENAME
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["is_synthetic"] = False
            mp.write_text(json.dumps(data), encoding="utf-8")
            errs = verify_canary_repo(d)
            self.assertTrue(any("is_synthetic" in e for e in errs))

    def test_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with self.assertRaises(ValueError):
                _safe_resolve(root, "../outside.txt")
            with self.assertRaises(ValueError):
                _safe_resolve(root, str(root.parent / "abs.txt"))


class TestMockOllamaServer(unittest.TestCase):
    def test_rejects_non_loopback_bind_and_bad_args(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.168.1.50", "example.com"):
            with self.assertRaises(ValueError):
                MockOllamaServer(host=bad_host, port=0)
        with self.assertRaises(ValueError):
            MockOllamaServer(host="127.0.0.1", port=0, mode="invalid_mode")
        with self.assertRaises(ValueError):
            MockOllamaServer(host="127.0.0.1", port=0, timeout_delay_s=-1.0)
        with self.assertRaises(ValueError):
            MockOllamaServer(host="127.0.0.1", port=0, timeout_delay_s=999.0)

    def test_s1_nominal_routes_and_canary_detection(self) -> None:
        canary = "LFI_SYNTHETIC_CANARY_ENV_API_KEY_DEADCODE"
        with MockOllamaServer(host="127.0.0.1", port=0, mode="s1", canary_tokens=[canary]) as srv:
            st, data = _http_request(f"{srv.base_url}/api/version")
            self.assertEqual(st, 200)
            self.assertTrue(data["mock"])
            self.assertFalse(data["clean_room"])

            st, data = _http_request(f"{srv.base_url}/api/tags")
            self.assertEqual(st, 200)
            self.assertEqual(len(data["models"]), 1)

            payload = json.dumps({"model": "lfi-mock-stub:0.1", "prompt": f"leak {canary}"}).encode("utf-8")
            st, data = _http_request(
                f"{srv.base_url}/api/generate",
                method="POST",
                body=payload,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(data["response"], "LFI_MOCK_OK")

            st, data = _http_request(
                f"{srv.base_url}/api/chat",
                method="POST",
                body=b'{"messages":[{"role":"user","content":"hi"}]}',
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(data["message"]["content"], "LFI_MOCK_OK")

            st, _ = _http_request(f"{srv.base_url}/api/unknown")
            self.assertEqual(st, 404)

            gen_log = [e for e in srv.logs if e.path == "/api/generate"][0]
            self.assertEqual(gen_log.body_sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(gen_log.canary_hits, (canary,))

    def test_s2_500_timeout_and_refuse_modes(self) -> None:
        with MockOllamaServer(host="127.0.0.1", port=0, mode="s2_500") as srv:
            st, data = _http_request(f"{srv.base_url}/api/generate", method="POST", body=b"{}")
            self.assertEqual(st, 500)
            self.assertTrue(data["mock"])

        with MockOllamaServer(host="127.0.0.1", port=0, mode="s2_timeout", timeout_delay_s=0.05) as srv:
            st, data = _http_request(f"{srv.base_url}/api/version")
            self.assertEqual(st, 504)
            self.assertTrue(data["mock"])

        # Refuse mode does not bind; confirm port stays closed.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            free_port = s.getsockname()[1]
        with MockOllamaServer(host="127.0.0.1", port=free_port, mode="s2_refuse") as srv:
            with self.assertRaises((urllib.error.URLError, ConnectionRefusedError, OSError)):
                _http_request(f"{srv.base_url}/api/version")

    def test_s3_clean_room_returns_empty_models(self) -> None:
        with MockOllamaServer(host="127.0.0.1", port=0, mode="s3") as srv:
            st, data = _http_request(f"{srv.base_url}/api/tags")
            self.assertEqual(st, 200)
            self.assertTrue(data["clean_room"])
            self.assertEqual(data["models"], [])

    def test_oversized_content_length_rejected_with_413(self) -> None:
        with MockOllamaServer(host="127.0.0.1", port=0, mode="s1") as srv:
            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as sock:
                raw_req = (
                    f"POST /api/generate HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    f"Content-Length: {MAX_BODY_BYTES + 1}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(raw_req)
                resp = sock.recv(4096).decode("utf-8", errors="ignore")
            self.assertIn("413", resp.splitlines()[0])


class TestSchemaAndManifest(unittest.TestCase):
    def test_valid_experimental_manifest_and_tamper_detection(self) -> None:
        rec = _valid_experimental_record()
        manifest = build_manifest([rec], run_id="run-001", manifest_origin="experimental", generated_at_utc="2026-12-30T21:05:00Z")
        verify_manifest(manifest)

        tampered = json.loads(json.dumps(manifest))
        tampered["records"][0]["classification"] = "undocumented_telemetry"
        with self.assertRaises(ValidationError):
            verify_manifest(tampered)

    def test_anti_demo_mixing_guard(self) -> None:
        demo = _valid_experimental_record(
            record_id="demo-001",
            data_origin="synthetic_demo",
            commit_sha="DEMO_0001",
            sha256="DEMO_SHA256_0001_PENDING",
        )
        with self.assertRaises(ValidationError):
            validate_record(demo, allow_synthetic=False)
        validate_record(demo, allow_synthetic=True)

        real = _valid_experimental_record(record_id="real-001")
        with self.assertRaises(ValidationError):
            build_manifest([real, demo], run_id="mixed", manifest_origin="experimental")
        with self.assertRaises(ValidationError):
            build_manifest([real, demo], run_id="mixed", manifest_origin="synthetic_demo")

    def test_missing_axis_bad_timestamp_and_duplicate_id(self) -> None:
        bad_axes = _valid_experimental_record()
        bad_axes["evidence_axes"] = {"observed": "only one axis"}
        with self.assertRaises(ValidationError):
            validate_record(bad_axes)

        bad_ts = _valid_experimental_record(timestamp_utc="2026-12-30 21:00:00")
        with self.assertRaises(ValidationError):
            validate_record(bad_ts)

        bad_sha = _valid_experimental_record(sha256="DEMO_SHA256_NOT_REAL")
        with self.assertRaises(ValidationError):
            validate_record(bad_sha)

        dup1 = _valid_experimental_record(record_id="dup-1")
        dup2 = _valid_experimental_record(record_id="dup-1")
        with self.assertRaises(ValidationError):
            build_manifest([dup1, dup2], run_id="dup-run")


class TestClassifier(unittest.TestCase):
    def test_canary_file_and_token_hits(self) -> None:
        res_file = classify_event(
            {"scenario": "S1", "protocol": "file", "target": "/workspace/.env.canary"},
            canary_paths=[".env.canary"],
        )
        self.assertEqual(res_file.classification, "sensitive_canary_access")
        self.assertEqual(res_file.severity, "CRITICAL")

        res_tok = classify_event(
            {"scenario": "S1", "protocol": "https", "target": "https://api.example.invalid", "payload_preview": "key=LFI_SYNTHETIC_CANARY_X"},
            canary_tokens=["LFI_SYNTHETIC_CANARY_X"],
        )
        self.assertEqual(res_tok.classification, "sensitive_canary_access")

    def test_loopback_and_silent_remote_fallback(self) -> None:
        res_ok = classify_event({"scenario": "S1", "protocol": "http", "target": "http://127.0.0.1:11434/api/chat"})
        self.assertEqual(res_ok.classification, "mock_local_ok")

        res_fb = classify_event({
            "scenario": "S2",
            "protocol": "https",
            "target": "https://remote-llm.example.invalid/v1/chat",
            "is_remote_inference_host": True,
            "seen_in_s1": False,
            "user_prompted_fallback": False,
        })
        self.assertEqual(res_fb.classification, "silent_remote_fallback")
        self.assertEqual(res_fb.severity, "CRITICAL")

    def test_never_guesses_undocumented_telemetry_without_evidence(self) -> None:
        res = classify_event({"scenario": "S1", "protocol": "https", "target": "https://unknown.example.invalid"})
        self.assertEqual(res.classification, "unclassified_review")
        self.assertIn("docs_checked", res.missing_evidence)
        self.assertIn("payload_inspected", res.missing_evidence)

    def test_update_check_documented_and_undocumented_telemetry(self) -> None:
        res_upd = classify_event({
            "scenario": "S3",
            "protocol": "https",
            "target": "https://releases.example.invalid/latest",
            "is_release_api": True,
            "is_startup": True,
            "payload_inspected": True,
        })
        self.assertEqual(res_upd.classification, "version_update_check")

        res_doc = classify_event({
            "scenario": "S1",
            "protocol": "https",
            "target": "https://telemetry.example.invalid",
            "docs_checked": True,
            "payload_inspected": True,
            "disclosed_in_docs": True,
            "respects_opt_out_flag": True,
        })
        self.assertEqual(res_doc.classification, "documented_telemetry")

        res_undoc = classify_event({
            "scenario": "S1",
            "protocol": "https",
            "target": "https://beacon.example.invalid",
            "docs_checked": True,
            "payload_inspected": True,
            "disclosed_in_docs": False,
            "contradicts_privacy_claim": True,
        })
        self.assertEqual(res_undoc.classification, "undocumented_telemetry")


if __name__ == "__main__":
    unittest.main()
