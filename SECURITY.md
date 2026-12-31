# Security Policy

## Scope

*The Local-First Illusion* (`TM-LFI-001`) is an open, reproducible academic security audit framework. It audits **only open-source software** inside an isolated, researcher-owned Docker sandbox using **exclusively synthetic canary tokens** (`LFI_SYNTHETIC_CANARY_*`).

## Reporting a Vulnerability

If you discover a security issue in **this repository's code** (e.g., sandbox hardening, path-traversal guard, loopback mock binding, manifest validation) or wish to discuss a disclosure related to an audited tool:

- **Preferred:** Use GitHub **Private Vulnerability Reporting** under the repository's **Security** tab.
- **Do not** open a public issue containing unpatched security details or any real credentials.
- For our coordinated 90-day disclosure process for third-party audited projects, see [`docs/DISCLOSURE_POLICY.md`](./docs/DISCLOSURE_POLICY.md).
