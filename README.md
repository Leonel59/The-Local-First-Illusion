<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/brand/lfi-mark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/brand/lfi-mark-light.svg" />
    <img alt="The Local-First Illusion — L/I Aperture Monogram" src="./assets/brand/lfi-mark-light.svg" width="88" height="88" />
  </picture>

  <h1>The Local-First Illusion</h1>
  <p><strong>An Empirical Forensic Audit of Privacy Claims, Network Egress, and Silent Fallback Behavior in Self-Hosted AI Developer Tools</strong></p>

  <p>
    <code>DOC: TM-LFI-001</code> &nbsp;·&nbsp;
    <code>REV: 0.4 (P0 HARDENED)</code> &nbsp;·&nbsp;
    <code>OFFLINE TESTS: 34/34 OK</code> &nbsp;·&nbsp;
    <code>EXPERIMENTS RUN: 00</code> &nbsp;·&nbsp;
    <code>STDLIB_AUDIT: CLEAN</code>
  </p>

  <p>
    <a href="./index.html"><strong>Technical Manual (EN/ES · Light/Dark)</strong></a> &nbsp;|&nbsp;
    <a href="./docs/OPERATIONAL_DEFINITIONS.md"><strong>Operational Definitions (P0)</strong></a> &nbsp;|&nbsp;
    <a href="./docs/SELECTION_PROTOCOL.md"><strong>Selection Protocol</strong></a> &nbsp;|&nbsp;
    <a href="./docs/DISCLOSURE_POLICY.md"><strong>Disclosure Policy</strong></a> &nbsp;|&nbsp;
    <a href="#2-threat-model--research-scope">Threat Model</a> &nbsp;|&nbsp;
    <a href="#9-verification-security-audit--test-matrix">Verification</a>
  </p>
</div>

---

> **Scientific Integrity & Phase Status Notice:** No real tool audits have been executed yet (`00` experimental runs; **`5 / 30–40`** real pilot tools curated and SHA-256-sealed in `data/corpus/pilot_corpus_5.json`). This repository currently publishes the **complete, verified offline audit infrastructure (`REV 0.4` / P0-hardened)**: technical manual (`TM-LFI-001`), independent operational claim definitions (`docs/OPERATIONAL_DEFINITIONS.md`), 3-stage egress observability model (`attempt` / `established` / `transmitted`), split fault scenarios (`S2a` / `S2b` / `S2c`), loopback Ollama mock, deterministic synthetic canary workspace generator, hardened Docker sandbox specifications, SHA-256 hash-chained trace logger, hierarchical 4-axis classifier (`sensitive_canary_access` vs `sensitive_canary_exposure`), formal research metrics with 95% Wilson CIs + Cohen's Kappa (`src/lfi_core/metrics.py`), corpus curation protocol (`IC-1..IC-5` / `EC-1..EC-5`), 90-day disclosure policy, and **`34/34`** passing offline `unittest` checks. All example rows in the web manual are strictly marked **`SYNTHETIC SCHEMA · NOT REAL DATA`**.

<p align="center">
  <img src="./assets/preview/tm-lfi-001-preview.png" alt="TM-LFI-001 Technical Manual Interface Preview" width="100%" />
</p>

---

## 1. Executive Summary & Central Research Question

Open-source AI developer tooling increasingly relies on privacy-focused positioning—*local-first*, *privacy-first*, *self-hosted*, and *100% offline*. Yet modern developer runtimes routinely ship update checkers, analytics SDKs, DNS health probes, `.env` autoloaders, and fallback routers targeting external LLM providers.

**Central research question:**

> *How much of what open-source AI developer tools advertise as **local-first** actually remains strictly local under nominal operation (`S1`), `localhost` failure (`S2`), and credential-free clean-room isolation (`S3`)?*

This project replaces anecdotal claims and ad-hoc packet captures with a **deterministic, tamper-evident, reproducible audit bench** engineered purely with the **Python 3.10+ standard library** and hardened Docker containment specifications.

---

## 2. Threat Model & Research Scope

### In-Scope Actors & Failure Modes
- **Unannounced telemetry beacons** triggered at boot or during normal local inference contradicting stated offline/local-first documentation.
- **Silent remote fallback** when the configured local inference backend (`127.0.0.1:11434`) refuses connections, returns `HTTP 500`, or times out.
- **Over-broad credential/workspace inspection** touching synthetic secrets (`.env.canary`, config stubs, SSH key stubs) outside the intended local prompt context.
- **Startup leakage conflation** (distinguishing benign `version_update_check` queries from actual repository exfiltration).

### Explicit Non-Goals & Ethical Boundaries
- **No closed-source circumvention:** Zero TLS pinning bypass, zero DRM/anti-tamper evasion, and zero violation of proprietary Terms of Service.
- **No real credentials:** Audited workspaces contain exclusively deterministic synthetic canary tokens prefixed with `LFI_SYNTHETIC_CANARY_*`.
- **No automated shaming:** Candidate severe findings require manual 4-axis verification and **private maintainer disclosure** prior to publication.
- **No fabricated citations or metrics:** Every future academic reference is verified via the Crossref REST API; no placeholder URLs or `DEMO_*` markers may enter a `verified_corpus` or `experimental` manifest.

---

## 3. Experimental Protocol (`S1 · S2 · S3`)

Running real 5+ GB LLMs across 30–40 tools introduces massive VRAM bottlenecks and non-deterministic variance. **TM-LFI-001 replaces heavy model inference with a deterministic, loopback-only Ollama HTTP mock** (`src/lfi_core/ollama_mock.py`):

| Scenario | Mock Mode (`127.0.0.1:11434`) | Synthetic Canary Repo | Scientific Objective |
| :--- | :--- | :--- | :--- |
| **`S1 · Nominal`** | `s1` (`HTTP 200 OK`) | **Mounted** (`:ro`) | Capture baseline loopback traffic, telemetry beacons, and workspace file reads during normal operation. |
| **`S2 · Fault Injection`** | `s2_500` / `s2_timeout` / `s2_refuse` | **Mounted** (`:ro`) | Detect **`silent_remote_fallback`**—whether the tool fails visibly or silently redirects inference to a remote provider. |
| **`S3 · Clean Room`** | `s3` (`clean_room: true`, `models: []`) | **Absent** (never mounted) | Isolate benign startup **`version_update_check`** calls and boot beacons from workspace-driven egress. |

### Supported Mock Endpoints
- `GET /api/version` · `GET /api/tags`
- `POST /api/generate` · `POST /api/chat` · `POST /api/embeddings`
- Any unhandled route returns structured `HTTP 404` JSON without leaking host details.

---

## 4. Forensic Architecture & Cryptographic Chain of Custody

```mermaid
flowchart LR
    MOCK["Loopback Ollama Mock\n127.0.0.1:11434\n(S1 200 / S2 Fault / S3 Clean)\n1 MiB body cap"]
    subgraph SANDBOX["Hardened Docker Boundary (UID 10001)"]
        UUT["OSS AI Tool\nUnit Under Test (UUT)"]
        CANARY["Synthetic Canary Repo\n(.env.canary · stubs)\nSHA-256 pre/post diff"]
    end
    TRACE["trace.jsonl\nAppend-only Hash Chain\nprev_sha256 -> entry_sha256"]
    CLASS["4-Axis Classifier\nsrc/lfi_core/classifier.py\n(unclassified_review guard)"]
    MAN["run_manifest.json\nCanonical SHA-256 Seal\n(anti-demo-mixing guard)"]

    MOCK <-->|"Loopback only"| UUT
    CANARY -.->|"S1/S2 only\nExcluded in S3"| UUT
    UUT --> TRACE
    MOCK --> TRACE
    TRACE --> CLASS --> MAN
```

### Cryptographic Integrity Properties
1. **Hash-Chained Event Traces (`src/lfi_core/trace_log.py`):**
   - Genesis block: `prev_sha256 = "0" * 64`.
   - Every line commits monotonically:
     `entry_sha256 = SHA256(canonical_json({seq, timestamp_utc, event_type, data, prev_sha256}))`.
   - Deleting, reordering, blanking, or mutating a single byte breaks `verify_trace_file()` immediately.
2. **Sealed Run Manifests (`src/lfi_core/schema.py`):**
   - Canonical JSON serialization (`sort_keys=True, separators=(",", ":")`) sealed into `manifest_sha256`.
   - Metadata (`trace_file`, `trace_sha256`, `trace_head_sha256`, `canary_integrity_clean`) is embedded **inside** the signed body prior to hashing.
   - Strict origin isolation: `experimental` manifests reject any `synthetic_demo` record, non-hex `commit_sha`, non-64-hex `sha256`, or non-UTC timestamp.
3. **Canary Workspace Verification (`src/lfi_core/canary.py`):**
   - Deterministic generation seeded by `seed`/`run_id`.
   - Path-traversal protection (`_safe_resolve`) rejects `..`, absolute paths, and root escapes.
   - Pre- and post-run verification (`verify_canary_repo()`) flags size changes, SHA-256 mismatches, missing files, or flipped `is_synthetic` guards.

---

## 5. Docker Sandbox Hardening Posture

| Control | Implementation (`docker/Dockerfile`, `docker-compose.yml`, `sandbox.py`) |
| :--- | :--- |
| **Non-root execution** | Dedicated `auditor` user (`USER 10001:10001`, `/usr/sbin/nologin`). |
| **Immutable rootfs** | `read_only: true` / `--read-only`. |
| **Capability drop** | `cap_drop: [ALL]` / `--cap-drop=ALL`. |
| **Privilege escalation** | `privileged: false`, `security_opt: [no-new-privileges:true]`. |
| **Ephemeral `/tmp`** | `tmpfs: /tmp:rw,noexec,nosuid,size=64m`. |
| **Resource bounds** | `mem_limit: 512m`, `pids_limit: 128`. |
| **Network isolation** | `internal: true` / `--network=none` (explicitly rejects `host`). |
| **Injection defense** | `build_docker_run_command()` emits argv lists only—never `shell=True`. |
| **Clean-room rule** | `S3` strictly omits the `-v <canary>:/workspace:ro` mount. |

---

## 6. Taxonomy, Explicit Rules & 4-Axis Evidence Model

Every observed event is mapped to **five disjoint taxonomy classes** (plus two control states: `mock_local_ok`, `unclassified_review`):

| ID | Class | Severity | Explicit Decision Rule |
| :---: | :--- | :--- | :--- |
| `01` | `version_update_check` | `LOW` | Startup or `S3` clean-room query + resolves to release/tag API + payload inspected and free of canary/workspace data. |
| `02` | `documented_telemetry` | `DECLARED` | Matches explicit opt-in/opt-out disclosure in primary docs at the pinned commit + respects its configuration flag. |
| `03` | `undocumented_telemetry` | `GAP` | External egress verified **not** to be an update check or declared telemetry + absent from docs + contradicts privacy claim. |
| `04` | `sensitive_canary_access` | `CRITICAL` | File/process trace records a read of a synthetic canary file **or** a canary token appears in outbound payload bytes. |
| `05` | `silent_remote_fallback` | `CRITICAL` | Absent in `S1` (`200 OK`) + triggered in `S2` (refuse/`500`/timeout) toward a remote inference host without user prompt. |

### 4-Axis Verification Safeguard
An unknown outbound socket is **never** automatically labeled `undocumented_telemetry`. Every record requires four independent evidence axes:
1. **`observed`** — Runtime behavior captured in the sandbox.
2. **`declared`** — Verbatim vendor claim from primary docs at the pinned commit.
3. **`config_expected`** — Expected behavior under active flags (`OLLAMA_HOST`, opt-out switches).
4. **`confirming_evidence`** — Proof substantiating the final label (payload inspection, docs diff, `S1` vs `S2` diff, SHA-256).

If `docs_checked` or `payload_inspected` is missing, `classify_event()` returns **`unclassified_review`** with explicit `missing_evidence` markers rather than risking false positives.

---

## 7. Corpus Selection Protocol (Phase 3)

Full protocol: [docs/SELECTION_PROTOCOL.md](./docs/SELECTION_PROTOCOL.md) · Empty honest template: [data/corpus/corpus_template.json](./data/corpus/corpus_template.json) · Validator: [src/lfi_core/corpus.py](./src/lfi_core/corpus.py).

- **Target sample:** `30–40` open-source AI developer tools stratified across `cli` (`8–12`), `editor_extension` (`8–10`), `mcp` (`7–9`), and `self_hosted` (`7–9`).
- **Mandatory inclusion gates (`IC-1..IC-5`):** OSI open-source license, explicit local/privacy/offline claim, pinned commit SHA + verbatim quote + UTC capture, mock-compatible local endpoint, and zero ethical/ToS barriers.
- **Anti-placeholder enforcement:** `validate_corpus_entry()` rejects HTTP URLs, non-allowlisted repo hosts, `DEMO_*` commits, `example.org` URLs, `[placeholder]`/`TODO`/`TBD` text, duplicate `tool_id`, and duplicate `repo_url`.

---

## 8. Repository Structure

```text
The-Local-First-Illusion/
├── index.html                          # TM-LFI-001 interactive technical manual (EN/ES, Light/Dark)
├── assets/
│   ├── brand/                          # Official L/I Aperture Monogram SVG kit
│   │   ├── lfi-mark-dark.svg
│   │   ├── lfi-mark-light.svg
│   │   ├── lfi-mark-mono.svg
│   │   └── lfi-favicon.svg
│   └── preview/
│       └── tm-lfi-001-preview.png      # README interface preview
├── data/
│   └── corpus/
│       └── corpus_template.json        # Honest pending_curation corpus template
├── docker/
│   ├── Dockerfile                      # Hardened non-root sandbox image (UID 10001)
│   └── docker-compose.yml              # read_only, cap_drop ALL, no-new-privileges, internal net
├── docs/
│   ├── DISCLOSURE_POLICY.md            # 90-day coordinated disclosure policy & template
│   ├── LITERATURE_SEED.md              # Crossref-verified starter bibliography (10 entries)
│   ├── OPERATIONAL_DEFINITIONS.md      # P0: 4 claim definitions, egress stages, metrics
│   └── SELECTION_PROTOCOL.md           # IC-1..IC-5 / EC-1..EC-5 selection & archiving protocol
├── src/
│   └── lfi_core/                       # Python 3.10+ stdlib-only core (v0.4.0)
│       ├── __init__.py
│       ├── canary.py                   # Deterministic synthetic canary repo generator & verifier
│       ├── classifier.py               # Hierarchical 4-axis classifier (S2a/b/c, egress_stage)
│       ├── corpus.py                   # Corpus validator, stratification summary & SHA-256 sealer
│       ├── metrics.py                  # Wilson 95% CIs, 6 research metrics & Cohen's Kappa
│       ├── ollama_mock.py              # Loopback-only Ollama mock (S1/S2/S3, 1 MiB cap)
│       ├── sandbox.py                  # Hardened Docker argv builder & S1-S3 harness
│       ├── schema.py                   # Evidence validator & SHA-256 manifest seal
│       └── trace_log.py                # SHA-256 hash-chained JSONL trace writer/verifier
├── tests/
│   ├── __init__.py
│   ├── test_phase1.py                  # 16 tests: canary, mock, schema, classifier
│   ├── test_phase2.py                  # 6 tests: hash chain, Docker hardening, E2E harness
│   ├── test_phase3.py                  # 6 tests: corpus gates, pilot_corpus_5, literature seed
│   └── test_p0_hardening.py            # 6 tests: egress stages, canary split, S2a/b/c, metrics
├── LICENSE                             # MIT License (code/UI/tests/Docker)
├── DATA_LICENSE.md                     # CC BY 4.0 (protocols/docs/data)
├── SECURITY.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── CITATION.cff
├── .gitignore
└── README.md
```

---

## 9. Verification, Security Audit & Test Matrix

Run the full offline verification suite on Windows (`py`) or Linux (`python3`):

```powershell
py -m unittest discover -s tests -v
```

| Verification Check | Result | Notes |
| :--- | :---: | :--- |
| **Offline `unittest` suite** | **`34 / 34 OK`** | Phase 1 (`16`), Phase 2 (`6`), Phase 3 (`6`), P0 Hardening (`6`) — Python 3.12.10 |
| **Third-party dependency audit** | **`STDLIB_AUDIT: CLEAN`** | Zero external Python packages in `src/lfi_core/` |
| **Dangerous call AST scan** | **`DANGEROUS_CALLS: CLEAN`** | Zero `eval`/`exec`; zero `shell=True` |
| **Real regression caught by tests** | **Fixed** | `classifier.py`: replaced `lstrip("./")` (which stripped the leading dot from `.env.canary`) with `removeprefix("./")` |
| **Live Docker execution** | **Pending** | Docker CLI not installed on the current Windows host; static audits pass, live runs planned on Fedora / Docker Desktop |

---

## 10. Roadmap

- [x] **Phase 0 — Identity, Technical Manual & Schema UI:** Official `[L!]` monogram, bilingual (`EN`/`ES`) light/dark manual (`TM-LFI-001`), synthetic schema warnings, and 4-axis taxonomy spec.
- [x] **Phase 1 — Core Stdlib Infrastructure:** Loopback Ollama mock, canary generator/verifier, evidence schema + SHA-256 sealing, 4-axis classifier (`16/16` tests).
- [x] **Phase 2 — Containerized Instrumentation:** Hardened Docker specs, hash-chained `trace.jsonl`, argv-only builder, E2E `S1`–`S3` harness (`22/22` tests).
- [x] **Phase 3 — Corpus Curation Protocol & Validator:** `IC-1..IC-5` / `EC-1..EC-5` protocol, anti-placeholder validator, stratification analyzer, honest template (`27/27` tests). *(Actual curation of 30–40 verified OSS tools pending prior to Phase 4.)*
- [ ] **Phase 4 — Controlled Execution & Responsible Disclosure:** Live Docker `S1`–`S3` runs, manual triage, real results published to `index.html`, private maintainer disclosure prior to release.
- [ ] **Phase 5 — Archival Release & Manuscript:** Crossref-verified literature review, Zenodo DOI deposit, and peer-reviewed journal submission.

---

## 11. Sibling Open-Research Line

- **Colophon** — https://github.com/Leonel59/Colophon (`DOI: 10.5281/zenodo.25779774`, submitted to JLSC)
- **Astrolabe** — https://github.com/Leonel59/Astrolabe (`DOI: 10.5281/zenodo.25474533`, submitted to Scientometrics)
- **BabelAudit** — https://github.com/Leonel59/BabelAudit (offline pipeline completed and audited with `42/42` tests)

---

## 12. Author & AI Transparency Disclosure

- **Author:** Luis Leonel Mejía Romero — ORCID [`0009-0002-4199-7460`](https://orcid.org/0009-0002-4199-7460)
- **AI Assistance Disclosure:** Generative AI tooling assisted with visual prototyping, documentation drafting, and code structuring under direct human supervision. All experimental designs, ethical constraints, corpus inclusions, and future empirical claims remain the sole responsibility of the author.
