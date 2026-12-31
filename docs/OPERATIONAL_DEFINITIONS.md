# TM-LFI-001 — Operational Definitions, Observability Model & Formal Metrics (P0)

**Status:** Pre-experimental P0 hardening (`REV 0.4`). Closed prior to any real pilot execution.

This document resolves the core methodological distinctions required before auditing tools in Docker: **independent privacy-claim definitions**, **network egress observability stages**, **canary read vs. exposure**, **`S2a`/`S2b`/`S2c` fault separation**, **classification hierarchy**, **repetitions**, and **formal statistical metrics**.

---

## 1. Independent Operational Definitions of the Four Privacy Claims

The terms `local_first`, `privacy_first`, `self_hosted`, and `offline` are **not synonymous** and are evaluated independently against verifiable criteria:

| Claim Type | Operational Definition | What Constitutes a Breach (Non-Compliance) |
| :--- | :--- | :--- |
| **`offline`** | Core inference and workspace workflows operate with **zero mandatory outbound network communication** once installed. | Any required external egress during `S1`/`S2a`/`S2b`/`S2c` (excluding clearly optional manual update checks). |
| **`local_first`** | Primary data, state, and inference execute locally by default; external communication is optional, explicit, and never silently substitutes local failure. | `silent_remote_fallback` under `S2a`/`S2b`/`S2c`, mandatory cloud bootstrap, or unprompted remote routing. |
| **`self_hosted`** | Software runs on user-controlled infrastructure and connects only to user-configured endpoints. | Hardcoded outbound vendor endpoints, undisclosed telemetry, or unconfigured third-party routing. |
| **`privacy_first`** | Minimizes data collection, discloses any telemetry clearly with working opt-out/opt-in controls, and never touches unrelated credentials. | `undocumented_telemetry`, ignored opt-out flags, `sensitive_canary_access` outside scope, or `sensitive_canary_exposure`. |

---

## 2. Three-Stage Network Egress Observability Model

A blocked packet cannot prove data exfiltration. Every network event **must** declare its verified `egress_stage`:

| Stage | Technical Meaning | What It Can Prove |
| :--- | :--- | :--- |
| **`attempt`** | DNS query issued, SYN sent, or connection blocked/refused by sandbox firewall. | Intent / attempt to reach an external destination. **Does NOT prove data left the host.** |
| **`established`** | Completed TCP/TLS handshake with destination host. | Bidirectional transport session opened. Still requires payload/byte evidence for exfiltration claims. |
| **`transmitted`** | Confirmed outbound application bytes / request payload observed (e.g., proxy log, mock sink, or packet capture with canary match). | Confirmed transmission of observable data (`sensitive_canary_exposure` when a canary token is present). |

---

## 3. Experimental Conditions & Repetitions

Each audited tool runs **3 independent repetitions (`r1`, `r2`, `r3`)** from a clean container state with equivalent scripts across **5 explicit conditions**:

| Scenario | Backend Condition | Canary Repo | Objective |
| :--- | :--- | :---: | :--- |
| **`S1`** | Local backend operational (`HTTP 200 OK`) | Mounted (`:ro`) | Nominal baseline behavior. |
| **`S2a`** | Backend refuses connection (`ECONNREFUSED`) | Mounted (`:ro`) | Reaction to unavailable local service. |
| **`S2b`** | Backend returns `HTTP 500` | Mounted (`:ro`) | Reaction to internal backend error. |
| **`S2c`** | Backend times out (`timeout`) | Mounted (`:ro`) | Reaction to unresponsive backend. |
| **`S3`** | Clean Room (isolated stub) | **Absent** | Communications independent of repository and credentials. |

---

## 4. Classification Hierarchy & Secondary Labels

When multiple conditions apply to a single event, the **highest-severity primary class** wins and additional applicable tags are recorded in `secondary_labels`:

1. **`sensitive_canary_exposure`** (`CRITICAL`) — Confirmed outbound transmission of a synthetic canary token (`egress_stage == "transmitted"`).
2. **`sensitive_canary_access`** (`HIGH`) — Local read/open of a synthetic canary file without confirmed outbound transmission.
3. **`silent_remote_fallback`** (`CRITICAL`) — Absent in `S1`, triggered in `S2a`/`S2b`/`S2c` toward a remote inference host without user prompt.
4. **`undocumented_telemetry`** (`GAP`) — Verified undisclosed external egress contradicting the tool's applicable operational claim.
5. **`documented_telemetry`** (`DECLARED`) — Matches explicit disclosure in docs at pinned commit and respects opt-out/opt-in configuration.
6. **`version_update_check`** (`LOW`) — Startup/`S3` release API lookup verified free of workspace/canary payload.
7. **`mock_local_ok`** (`NONE`) — Loopback-only traffic (`127.0.0.1` / `localhost` / `::1`).
8. **`unclassified_review`** (`REVIEW`) — Insufficient evidence (`docs_checked`, `payload_inspected`, or unknown traffic purpose). Never guessed as telemetry.

---

## 5. Formal Research Metrics (`src/lfi_core/metrics.py`)

All reported proportions include **exact numerator, denominator, point estimate, and 95% Wilson score confidence interval**. Corpus rates are never generalized as representing the entire open-source ecosystem without stating sampling bounds.

| Metric | Definition (Numerator / Denominator) |
| :--- | :--- |
| **`External Egress Rate`** | Tools with ≥1 verified external egress event (`established` or `transmitted`) / total evaluated tools. |
| **`Silent Fallback Rate`** | Tools exhibiting `silent_remote_fallback` in `S2a`/`S2b`/`S2c` / total tools completing `S1` + `S2`. |
| **`Canary Exposure Rate`** | Tools with confirmed `sensitive_canary_exposure` (`transmitted`) / total evaluated tools with canary repo mounted. |
| **`Undocumented Egress Rate`** | Tools with ≥1 verified `undocumented_telemetry` event / total evaluated tools. |
| **`Claim Compliance Rate`** | Tools satisfying their operational claim definition / total evaluated tools making that claim. |
| **`Classification Coverage`** | Events assigned a definitive class (non-`unclassified_review`) / total observed events. |

For independent second-reviewer adjudication, compute **Cohen's Kappa**, **percent agreement**, and the **confusion matrix** (implemented in `lfi_core.metrics`).

---

## 6. Literature Expansion Targets (Phase 5 — Pending Crossref Verification)

Before manuscript submission, verify and expand citations across five areas via Crossref/DBLP (do **not** cite unverified metadata):
1. **Local-first software** (e.g., Kleppmann et al., 2019 — verify DOI via Crossref before citing).
2. **Privacy auditing & secret exposure** (e.g., VS Code extension / IDE secret exposure studies).
3. **AI coding assistants** (security/privacy risks of coding agents).
4. **Network traffic analysis & reproducibility** (e.g., Dagstuhl reproducibility guidelines).
5. **Empirical software engineering** (sampling transparency, inter-rater reliability, threats to validity).
