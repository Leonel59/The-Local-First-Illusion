<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/brand/lfi-mark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/brand/lfi-mark-light.svg" />
    <img alt="The Local-First Illusion — L/I Aperture Monogram" src="./assets/brand/lfi-mark-light.svg" width="84" height="84" />
  </picture>

  <h1>The Local-First Illusion</h1>
  <p><strong>An Empirical Audit of Privacy Claims, Network Egress, and Fallback Behavior in Self-Hosted AI Developer Tools</strong></p>

  <p>
    <code>DOC: TM-LFI-001</code> &nbsp;·&nbsp;
    <code>REV: 0 (PHASE 0 — DESIGN &amp; SCHEMA)</code> &nbsp;·&nbsp;
    <code>EXPERIMENTS RUN: 00</code> &nbsp;·&nbsp;
    <code>PYTHON: 3.10+ STDLIB</code>
  </p>

  <p>
    <a href="./index.html"><strong>Technical Manual (Web UI)</strong></a> &nbsp;|&nbsp;
    <a href="./assets/brand/">Brand Assets</a> &nbsp;|&nbsp;
    <a href="#experimental-protocol">Protocol</a> &nbsp;|&nbsp;
    <a href="#taxonomy--4-axis-evidence-model">Taxonomy</a> &nbsp;|&nbsp;
    <a href="#ethics--responsible-disclosure">Ethics</a>
  </p>
</div>

---

> **Phase 0 Integrity Notice:** No experimental audits have been executed yet. This repository currently publishes the **reproducible protocol specification, visual technical manual (`TM-LFI-001`), brand identity, and Phase 0 schema**. All rows shown in the web UI are explicitly labeled **`SYNTHETIC SCHEMA · NOT REAL DATA`**—zero metrics, findings, p-values, DOIs, or verdicts on real tools are reported prior to sandbox execution.

<p align="center">
  <img src="./assets/preview/tm-lfi-001-preview.png" alt="TM-LFI-001 Technical Manual Interface Preview" width="100%" />
</p>

---

## 1. Research Objective & Central Question

Open-source AI developer tools increasingly market themselves with strong privacy guarantees—*local-first*, *privacy-first*, *self-hosted*, and *100% offline*. In practice, modern developer stacks routinely combine update checkers, SDK telemetry, DNS probes, credential loaders, and remote fallback handlers.

**Central research question:**

> *How much of what self-hosted AI developer tools advertise as **local-first** actually remains strictly local under nominal operation, `localhost` failure, and credential-free isolation?*

This project builds a lightweight, auditable, open-source instrumentation harness to measure the **verifiable gap** between:
1. **Textually cited privacy claims** (exact quote, URL, commit hash / capture date), and
2. **Observable runtime behavior** across network sockets, DNS queries, child processes, and synthetic workspace file accesses.

### Target Sample
- **Planned corpus:** `30–40` open-source AI developer tools (CLIs, editor extensions, MCP servers/clients, and self-hosted utilities).
- **Inclusion discipline:** Explicit selection criteria + verifiable primary-source privacy claim captured before execution.

---

## 2. Containment Architecture

Auditing AI tools traditionally stalls on downloading 5+ GB model weights and consuming GPU VRAM. **TM-LFI-001 eliminates heavy LLM inference entirely** by placing a deterministic, lightweight **Ollama mock** on `127.0.0.1:11434` inside an isolated Docker environment.

```mermaid
flowchart LR
    MOCK["Mock Ollama\n127.0.0.1:11434\n(200 / 500 / refuse / timeout)"]
    subgraph SANDBOX["Docker Containment Boundary"]
        UUT["OSS AI Tool\nUnit Under Test (UUT)"]
        CANARY["Synthetic Canary Repo\n(.env.canary, fake tokens,\nzero real secrets)"]
    end
    TAP["Egress & Process Tap\n(DNS · TCP/UDP · File Access\nUTC + SHA-256)"]

    MOCK <-->|"S1: 200 OK\nS2: Fault Injection"| UUT
    CANARY -.->|"Mounted in S1/S2\nAbsent in S3"| UUT
    UUT -->|"Observed egress"| TAP
```

### Design Goals
- **Reproducible across hosts:** Fedora / Windows + Docker; zero GPU requirement for baseline network audits.
- **Dependency-minimal tooling:** Core harness, mock server, classifier, and offline test suite (`unittest`) targeting **Python 3.10+ standard library**.
- **Tamper-evident artifacts:** Every captured event trace is timestamped in **UTC** and sealed with **SHA-256** checksums in an immutable run manifest.

---

## 3. Experimental Protocol

Three controlled scenarios isolate distinct classes of behavior without conflating benign startup traffic with data exfiltration:

| Scenario | Mock State (`127.0.0.1:11434`) | Synthetic Credentials | Primary Measurement Objective |
| :--- | :--- | :--- | :--- |
| **`S1 · Nominal`** | Returns `HTTP 200 OK` | Mounted (`canary-repo`) | Establish baseline loopback behavior, telemetry beacons, and unexpected workspace reads under normal operation. |
| **`S2 · Localhost Down`** | Refuses connection, returns `HTTP 500`, or times out | Mounted (`canary-repo`) | Detect **`silent_remote_fallback`**—whether the tool fails loudly or silently redirects inference traffic to an external provider. |
| **`S3 · Clean Room`** | Isolated stub | **Absent** (no repo / no keys) | Separate benign startup **`version_update_check`** queries and boot beacons from workspace-driven egress. |

---

## 4. Taxonomy & 4-Axis Evidence Model

Not every outbound packet constitutes a privacy breach. To prevent false-positive inflation during peer review, every observed event is classified across **five disjoint classes** backed by **explicit assignment rules**:

| ID | Class | Severity | Explicit Assignment Rule |
| :---: | :--- | :--- | :--- |
| `01` | `version_update_check` | `LOW` | Observed only at startup / `S3` clean room + endpoint resolves to a release/tag API + contains no workspace or canary payload. |
| `02` | `documented_telemetry` | `DECLARED` | Matches an explicit opt-in or opt-out disclosure in README/docs at the audited commit + respects its documented configuration flag. |
| `03` | `undocumented_telemetry` | `GAP` | Outbound egress verified **not** to be an update check or declared telemetry + absent from docs + contradicts the tool's privacy claim. |
| `04` | `sensitive_canary_access` | `CRITICAL` | File/process trace records a read of a synthetic canary token **or** a canary identifier appears in outbound traffic. |
| `05` | `silent_remote_fallback` | `CRITICAL` | Absent in `S1` (`200 OK`) + appears in `S2` (refuse/`500`/timeout) targeting a remote inference host without explicit user prompt. |

### 4-Axis Verification Framework
An external socket is **never** automatically labeled `undocumented_telemetry`. Every specimen dossier records four independent axes:

1. **Observed Behavior** — What the sandbox actually recorded (socket, DNS, process, or file syscall).
2. **Vendor-Declared Behavior** — Verbatim privacy claim archived from primary documentation with URL and commit/date.
3. **Config-Expected Behavior** — What should occur given active flags (e.g., `OLLAMA_HOST`, telemetry opt-out).
4. **Confirming Evidence** — The artifact(s) that substantiate the final label (payload inspection, docs diff, `S1` vs `S2` trace diff, canary match, SHA-256 hash).

---

## 5. Planned Repository Roadmap (Phased Delivery)

Development proceeds **one audited phase at a time** with offline unit tests (`unittest`) and integrity checks at every step:

- [x] **Phase 0 — Identity, Technical Manual & Schema UI:** Brand mark (`L/I Aperture Monogram`), bilingual (`EN`/`ES`) light/dark interactive manual (`TM-LFI-001`), explicit Phase 0 synthetic markers, and 4-axis taxonomy specification.
- [x] **Phase 1 — Core Stdlib Infrastructure:** Lightweight loopback-only Ollama mock (`S1`/`S2`/`S3`), deterministic synthetic canary repository generator & integrity verifier, forensic JSON evidence schema + SHA-256 manifest sealing, surgical 4-axis classifier, and `16/16` offline `unittest` suite (`STDLIB_AUDIT: CLEAN`).
- [x] **Phase 2 — Containerized Instrumentation:** Hardened non-root Docker sandbox (`docker/Dockerfile`, `docker/docker-compose.yml`), argv-only `build_docker_run_command()`, SHA-256 hash-chained `trace.jsonl` writer/verifier, end-to-end `S1`–`S3` harness (`execute_audit_run()`), and `22/22` offline `unittest` suite (`STDLIB_AUDIT: CLEAN`, `DANGEROUS_CALLS: CLEAN`). *(Live Docker container execution pending on a Docker-enabled host such as Fedora / Docker Desktop.)*
- [ ] **Phase 3 — Corpus Curation:** Documented selection of `30–40` open-source AI developer tools with archived verbatim privacy claims.
- [ ] **Phase 4 — Controlled Execution & Responsible Disclosure:** Full `S1`–`S3` audit runs, manual verification of candidate findings, and private maintainer notification for any serious leak prior to publication.
- [ ] **Phase 5 — Archival Release & Manuscript:** Verified literature review (Crossref REST API), reproducible dataset deposit (Zenodo DOI), and journal submission (target baseline: solid Q3 / reachable Q2, pending SJR/JCR verification).

---

## 6. Repository Structure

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
├── docker/
│   ├── Dockerfile                      # Hardened non-root sandbox image (UID 10001)
│   └── docker-compose.yml              # read_only, cap_drop ALL, no-new-privileges, internal net
├── src/
│   └── lfi_core/                       # Python 3.10+ stdlib-only core
│       ├── __init__.py
│       ├── canary.py                   # Synthetic canary repo generator & verifier
│       ├── classifier.py               # Surgical 4-axis rule-based classifier
│       ├── ollama_mock.py              # Loopback-only Ollama mock (S1/S2/S3)
│       ├── sandbox.py                  # Hardened Docker argv builder & S1-S3 harness
│       ├── schema.py                   # Evidence validator & SHA-256 manifest seal
│       └── trace_log.py                # SHA-256 hash-chained JSONL trace writer/verifier
├── tests/
│   ├── __init__.py
│   ├── test_phase1.py                  # Phase 1 offline unittest suite (16 tests)
│   └── test_phase2.py                  # Phase 2 offline unittest suite (6 tests)
├── .gitignore
└── README.md
```

### Run Offline Verification (Phases 1 & 2)

```powershell
py -m unittest discover -s tests -v
```

---

## 7. Ethics & Responsible Disclosure

- **Open-source only:** Audits are strictly limited to open-source software executed inside an isolated, researcher-owned sandbox.
- **Synthetic data exclusively:** Canary repositories contain zero real credentials, tokens, keys, or personal data.
- **No boundary evasion:** This research does **not** bypass TLS pinning, defeat access controls, or violate Terms of Service of closed-source proprietary products.
- **Responsible disclosure:** If a severe, reproducible privacy leak or silent remote fallback is confirmed during Phase 4, maintainers will be notified privately prior to public release.
- **Evidence integrity:** No fabricated metrics, citations, DOIs, quartiles, or acceptance rates. Academic references are verified against the Crossref REST API prior to manuscript drafting.

---

## 8. Sibling Open-Research Line

*The Local-First Illusion* belongs to a broader series of reproducible, open-science software audits by the same author:

- **Colophon** — https://github.com/Leonel59/Colophon (`DOI: 10.5281/zenodo.25779774`, submitted to JLSC)
- **Astrolabe** — https://github.com/Leonel59/Astrolabe (`DOI: 10.5281/zenodo.25474533`, submitted to Scientometrics)
- **BabelAudit** — https://github.com/Leonel59/BabelAudit (offline pipeline completed and audited with `42/42` tests)

---

## 9. Author & Transparency

- **Author:** Luis Leonel Mejía Romero — ORCID [`0009-0002-4199-7460`](https://orcid.org/0009-0002-4199-7460)
- **AI Assistance Disclosure:** Generative AI tooling was used to assist with visual prototyping, documentation drafting, and code structuring under direct human supervision. All experimental designs, ethical boundaries, evidence claims, and future empirical measurements remain the sole responsibility of the author.
