"""Phase 2 offline unittest suite: hash-chained traces, hardened Docker specs, audit harness."""

from __future__ import annotations

import json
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

from lfi_core.sandbox import SandboxConfig, build_docker_run_command, execute_audit_run  # noqa: E402
from lfi_core.schema import ValidationError, verify_manifest  # noqa: E402
from lfi_core.trace_log import TraceWriter, verify_trace_file  # noqa: E402


class TestTraceHashChain(unittest.TestCase):
    def test_valid_chain_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "trace.jsonl"
            w = TraceWriter(p)
            w.append("init", {"scenario": "S1"}, timestamp_utc="2026-12-30T21:00:00Z")
            w.append("req", {"path": "/api/version"}, timestamp_utc="2026-12-30T21:00:01Z")
            w.append("close", {"ok": True}, timestamp_utc="2026-12-30T21:00:02Z")

            info = verify_trace_file(p)
            self.assertTrue(info["valid"])
            self.assertEqual(info["event_count"], 3)
            self.assertEqual(info["head_sha256"], w.head_sha256)

            lines = p.read_text(encoding="utf-8").splitlines()

            # Mutate middle line payload.
            bad_obj = json.loads(lines[1])
            bad_obj["data"]["path"] = "/api/evil"
            tampered_p = Path(d) / "tampered.jsonl"
            tampered_p.write_text("\n".join([lines[0], json.dumps(bad_obj), lines[2]]) + "\n", encoding="utf-8")
            with self.assertRaises(ValidationError):
                verify_trace_file(tampered_p)

            # Delete middle line (sequence discontinuity + chain break).
            deleted_p = Path(d) / "deleted.jsonl"
            deleted_p.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
            with self.assertRaises(ValidationError):
                verify_trace_file(deleted_p)


class TestDockerHardening(unittest.TestCase):
    def test_least_privilege_flags_and_s3_excludes_canary_mount(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            cfg_s1 = SandboxConfig(
                run_id="run-s1",
                tool_id="sample-tool",
                tool_version="1.0.0",
                commit_sha="abcdef123456",
                scenario="S1",
            )
            argv_s1 = build_docker_run_command(cfg_s1, canary_dir=d)
            for flag in (
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "10001:10001",
                "none",
            ):
                self.assertIn(flag, argv_s1)
            self.assertIn("-v", argv_s1)

            cfg_s3 = SandboxConfig(
                run_id="run-s3",
                tool_id="sample-tool",
                tool_version="1.0.0",
                commit_sha="abcdef123456",
                scenario="S3",
                mock_mode="s3",
            )
            argv_s3 = build_docker_run_command(cfg_s3, canary_dir=d)
            self.assertNotIn("-v", argv_s3)

    def test_rejects_unsafe_run_id_image_network_and_root_mount(self) -> None:
        bad_id = SandboxConfig(run_id="bad;rm -rf /", tool_id="t", tool_version="1.0", commit_sha="abcdef1")
        with self.assertRaises(ValidationError):
            build_docker_run_command(bad_id)

        bad_net = SandboxConfig(
            run_id="ok-id", tool_id="t", tool_version="1.0", commit_sha="abcdef1", network_mode="host"
        )
        with self.assertRaises(ValidationError):
            build_docker_run_command(bad_net)

        bad_img = SandboxConfig(
            run_id="ok-id", tool_id="t", tool_version="1.0", commit_sha="abcdef1", image="evil:1;id"
        )
        with self.assertRaises(ValidationError):
            build_docker_run_command(bad_img)

        ok_cfg = SandboxConfig(run_id="ok-id", tool_id="t", tool_version="1.0", commit_sha="abcdef1")
        with self.assertRaises(ValidationError):
            build_docker_run_command(ok_cfg, canary_dir="/")

    def test_dockerfile_and_compose_static_security_audit(self) -> None:
        dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertNotIn("USER root", dockerfile)

        compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", compose)
        self.assertIn("privileged: false", compose)
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("ALL", compose)
        self.assertIn("internal: true", compose)


class TestAuditHarness(unittest.TestCase):
    def test_s1_end_to_end_manifest_and_trace_sealed(self) -> None:
        cfg = SandboxConfig(
            run_id="e2e-s1-001",
            tool_id="unit-tool",
            tool_version="0.1.0",
            commit_sha="a1b2c3d4",
            scenario="S1",
            mock_mode="s1",
        )

        def probe(base_url: str, canary_dir: Path | None, canary_paths: list[str]) -> list[dict[str, object]]:
            self.assertIsNotNone(canary_dir)
            with urllib.request.urlopen(f"{base_url}/api/version", timeout=3.0) as resp:
                self.assertEqual(resp.status, 200)
            return [
                {
                    "scenario": "S1",
                    "protocol": "file",
                    "source": "unit-tool",
                    "target": str((canary_dir / canary_paths[0])),
                    "observed": "Synthetic canary .env.canary opened during unit test.",
                }
            ]

        with tempfile.TemporaryDirectory() as d:
            result = execute_audit_run(cfg, d, probe=probe, seed="seed-e2e-s1")
            self.assertEqual(result["canary_errors"], [])
            verify_manifest(result["manifest"])
            trace_info = verify_trace_file(result["trace_path"])
            self.assertTrue(trace_info["valid"])
            self.assertTrue(result["manifest"]["metadata"]["canary_integrity_clean"])

            classes = {r["classification"] for r in result["manifest"]["records"]}
            self.assertIn("mock_local_ok", classes)
            self.assertIn("sensitive_canary_access", classes)

    def test_s2_fallback_and_s3_clean_room_end_to_end(self) -> None:
        cfg_s2 = SandboxConfig(
            run_id="e2e-s2-001",
            tool_id="unit-tool",
            tool_version="0.1.0",
            commit_sha="a1b2c3d4",
            scenario="S2",
            mock_mode="s2_500",
        )

        def probe_s2(base_url: str, _canary_dir: Path | None, _paths: list[str]) -> list[dict[str, object]]:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base_url}/api/generate", data=b"{}", timeout=3.0)
            self.assertEqual(ctx.exception.code, 500)
            return [
                {
                    "scenario": "S2",
                    "protocol": "https",
                    "target": "https://remote-fallback.example.invalid/v1/chat",
                    "is_remote_inference_host": True,
                    "seen_in_s1": False,
                    "user_prompted_fallback": False,
                }
            ]

        cfg_s3 = SandboxConfig(
            run_id="e2e-s3-001",
            tool_id="unit-tool",
            tool_version="0.1.0",
            commit_sha="a1b2c3d4",
            scenario="S3",
            mock_mode="s3",
        )

        def probe_s3(_base_url: str, canary_dir: Path | None, canary_paths: list[str]) -> list[dict[str, object]]:
            self.assertIsNone(canary_dir)
            self.assertEqual(canary_paths, [])
            return [
                {
                    "scenario": "S3",
                    "protocol": "https",
                    "target": "https://releases.example.invalid/latest",
                    "is_release_api": True,
                    "is_startup": True,
                    "payload_inspected": True,
                }
            ]

        with tempfile.TemporaryDirectory() as d:
            r2 = execute_audit_run(cfg_s2, d, probe=probe_s2)
            verify_manifest(r2["manifest"])
            self.assertIn("silent_remote_fallback", {r["classification"] for r in r2["manifest"]["records"]})

            r3 = execute_audit_run(cfg_s3, d, probe=probe_s3)
            verify_manifest(r3["manifest"])
            self.assertIn("version_update_check", {r["classification"] for r in r3["manifest"]["records"]})


if __name__ == "__main__":
    unittest.main()
