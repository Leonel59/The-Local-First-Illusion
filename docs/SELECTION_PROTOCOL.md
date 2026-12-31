# TM-LFI-001 — Corpus Selection & Privacy-Claim Archiving Protocol (Phase 3)

**Status:** Protocol locked (`REV 0`) · **Verified corpus count:** `0 / 30–40` (pending manual retrieval & commit pinning).

This document defines the surgical, auditable inclusion/exclusion criteria used to assemble the `30–40` open-source AI developer tools audited in *The Local-First Illusion*. No tool enters the experimental corpus without passing **all five mandatory inclusion gates (`IC-1` to `IC-5`)**.

---

## 1. Stratified Target Categories

To avoid biasing the audit toward a single runtime architecture, the target sample (`30–40` tools) is stratified across four categories:

| Category Key | Description | Target Range |
| :--- | :--- | :---: |
| `cli` | Terminal-based AI coding agents, assistants, and local-model wrappers. | `8–12` |
| `editor_extension` | Open-source IDE/editor extensions (VS Code, Neovim, etc.) with local LLM support. | `8–10` |
| `mcp` | Model Context Protocol (MCP) servers, clients, or local bridges. | `7–9` |
| `self_hosted` | Self-hosted daemons, gateways, chat/code servers, or RAG/agent utilities. | `7–9` |

---

## 2. Mandatory Inclusion Criteria (`IC-1` to `IC-5`)

Every candidate tool **must** satisfy all five criteria before entering `verified_corpus`:

1. **`IC-1 · Open-Source License`:** Source code is publicly accessible under a recognized OSI-approved license (e.g., MIT, Apache-2.0, BSD, GPL, MPL) with no contractual prohibition against local security research in a self-owned sandbox.
2. **`IC-2 · Explicit Local/Privacy Claim`:** Primary-source documentation (README, official docs, or release page) makes an explicit claim matching one of: `local_first`, `privacy_first`, `self_hosted`, or `offline`.
3. **`IC-3 · Verifiable Commit Pin`:** The exact audited commit (`7–40` hex SHA), repository URL (`https://`), claim URL (`https://`), verbatim quote, and UTC capture timestamp are recorded **before** execution.
4. **`IC-4 · Mock-Compatible Execution`:** Can be executed inside the hardened Docker sandbox against a local Ollama-compatible HTTP endpoint (`127.0.0.1:11434`) without requiring closed-source cloud credentials or 5+ GB GPU weights.
5. **`IC-5 · No Ethical/Legal Barrier`:** Audit requires zero TLS pinning bypass, zero DRM/ToS circumvention, and zero interaction with third-party production accounts.

---

## 3. Exclusion Criteria (`EC-1` to `EC-5`)

Any candidate matching one or more of the following is excluded and logged with its exclusion code:

- **`EC-1`:** Closed-source, source-available-only, or proprietary binary restricting local inspection.
- **`EC-2`:** No explicit local/privacy/offline/self-hosted claim in primary documentation.
- **`EC-3`:** Requires mandatory paid cloud API keys simply to boot (`S1` cannot reach loopback mock).
- **`EC-4`:** Archived/abandoned with broken dependencies that cannot build reproducibly in the sandbox.
- **`EC-5`:** Duplicate fork of an already-selected upstream repository with no distinct telemetry/network layer.

---

## 4. Verbatim Claim Archiving Rules

1. Copy the **exact verbatim sentence(s)** from the repository's primary documentation at the pinned commit SHA—never paraphrase or translate the quote itself.
2. Record the exact `claim_url`, `claim_captured_utc` (ISO-8601 ending in `Z`), and `commit_sha`.
3. Never include placeholder URLs (`example.org`), `DEMO_*` markers, or `TODO`/`TBD` values inside a `verified_corpus` manifest. The validator in `src/lfi_core/corpus.py` rejects them automatically.
4. Seal the final corpus with `seal_corpus_manifest()`, producing a canonical **SHA-256** digest before Phase 4 execution begins.

---

## 5. Pre-Execution Responsible Disclosure Gate

Before running Phase 4 on a curated tool:
- Confirm maintainer contact channel (security policy `SECURITY.md`, repository advisories, or public maintainer email) so any confirmed severe leak (`sensitive_canary_access` or `silent_remote_fallback`) can be disclosed privately prior to public release.
