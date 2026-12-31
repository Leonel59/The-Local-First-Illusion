# TM-LFI-001 — Coordinated & Responsible Disclosure Policy

**Status:** Policy locked (`REV 0`) · **Active advisories:** `0` (Phase 4 execution has not started yet).

This document defines the mandatory ethical and operational procedure for reporting confirmed privacy leaks, canary accesses, or silent remote fallbacks discovered during *The Local-First Illusion* (`S1`–`S3` controlled audits).

---

## 1. Trigger Criteria

Private maintainer notification is **mandatory prior to public disclosure** when manual 4-axis verification confirms any of the following on an audited commit:

| Taxonomy Class | Severity | Private Notice Required? | Notes |
| :--- | :---: | :---: | :--- |
| `sensitive_canary_access` | `CRITICAL` | **Yes** | Confirmed read or outbound transmission of synthetic canary files/tokens. |
| `silent_remote_fallback` | `CRITICAL` | **Yes** | Confirmed unprompted redirect to an external inference host under `S2` localhost failure. |
| `undocumented_telemetry` | `GAP` | **Case-by-case** | Required when outbound data contradicts an explicit *offline* / *no telemetry* claim or includes workspace/user identifiers. |
| `documented_telemetry` | `DECLARED` | No | Explicitly disclosed by the project; credited accurately in the dataset. |
| `version_update_check` | `LOW` | No | Benign startup release lookup verified free of workspace/canary payload. |

---

## 2. Preferred Reporting Channels (in Priority Order)

1. The repository's documented **`SECURITY.md`** contact process.
2. **GitHub Private Vulnerability Reporting** (`Security` → `Report a vulnerability` / Security Advisories).
3. **Public maintainer security email** listed in repository metadata, package manifest, or official documentation.
4. Only if none of the above exist: open a minimal public issue asking solely for a private security contact channel **without posting technical leak details**.

---

## 3. Disclosure Timeline

- **Day 0 — Private Report:** Send minimal, reproducible report (pinned commit SHA, scenario `S1`/`S2`/`S3`, sanitized trace excerpt, reproduction steps, and `manifest_sha256`).
- **Day 14 — Acknowledgment Follow-Up:** If no reply is received, send one polite follow-up via the same or secondary private channel.
- **Day 60 — Pre-Publication Notice:** Share the draft finding summary (and offer to verify a patched commit) ahead of deadline.
- **Day 90 — Coordinated Public Release:** Default maximum embargo window.
  - If a fix ships **earlier**, disclosure may occur in coordination with the maintainer after verifying the patch.
  - If a maintainer requests a reasonable extension while actively working on a patch, grant up to **+30 days** and document the date transparently.
  - If no response is received after documented attempts, publish objectively with clear version/commit scope and note the unacknowledged status without accusatory language.

---

## 4. Evidence Minimization & Research Ethics

- Reports contain **exclusively synthetic data** (`LFI_SYNTHETIC_CANARY_*`) generated in an isolated, researcher-owned Docker sandbox.
- Never include real credentials, personal data, third-party production traffic, or weaponized exploit chains.
- Never bypass TLS pinning or Terms of Service of closed-source proprietary software.
- Archive the exact timestamped notification record and hash outside the public repository while under embargo; publish only verified, non-sensitive summary metadata after disclosure.

---

## 5. Patch Verification Protocol

When a maintainer releases a fix before publication:
1. Pin the patched `commit_sha` / release tag.
2. Re-run the exact same `S1`–`S3` scenario harness against the patched commit.
3. Preserve **both** the originally audited record and the re-test record in the dataset so the paper documents the remediation accurately.

---

## 6. Private Advisory Template (English)

```text
Subject: [Responsible Disclosure] Potential privacy/egress behavior in <TOOL_NAME> @ <COMMIT_SHA>

Hello <TOOL_NAME> maintainers,

I am conducting an open, reproducible academic audit of self-hosted AI developer
tools ("The Local-First Illusion", TM-LFI-001) inside an isolated Docker sandbox
using exclusively synthetic canary files and a lightweight localhost Ollama mock.

During controlled testing of your open-source repository, we observed a finding
that appears to diverge from the project's documented local/privacy behavior:

- Repository: <REPO_URL>
- Audited Commit / Version: <COMMIT_SHA> (<VERSION>)
- Scenario: <S1 | S2 | S3>
- Classification: <sensitive_canary_access | silent_remote_fallback | undocumented_telemetry>
- Observed Behavior: <Concise, factual description of socket/DNS/file event>
- Documented Claim Referenced: "<Exact verbatim quote>" (<CLAIM_URL>)
- Config Used: <Relevant flags / env vars; no real credentials>
- Evidence Integrity Hash: manifest_sha256=<HEX64>

Minimal Reproduction Steps:
1. <Step 1>
2. <Step 2>
3. <Step 3>

No real credentials, user data, or third-party systems were involved.
We are following a standard 90-day coordinated disclosure window (target date:
<YYYY-MM-DD>) and would be happy to re-test any patched commit before publication
and credit the fix accurately.

Please let me know if you need the sanitized trace excerpt or have questions.

Best regards,
Luis Leonel Mejía Romero
ORCID: 0009-0002-4199-7460
Repository: https://github.com/Leonel59/The-Local-First-Illusion
```

---

## 7. Disclosure Tracking Log (Template)

No active advisories yet (Phase 4 pending). Record real entries only after manual verification:

| Tool ID | Audited Commit | Class | Notified (UTC) | Channel | Status | Patched Commit | Re-tested |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| *— none yet —* | *—* | *—* | *—* | *—* | *—* | *—* | *—* |
