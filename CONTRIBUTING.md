# Contributing

Contributions that strengthen reproducibility, security hardening, corpus verification, or offline test coverage are welcome.

## Ground Rules
1. **Python 3.10+ stdlib only** for `src/lfi_core/` (no mandatory third-party dependencies).
2. **Offline verification required:** Every code change must pass:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
   (On Windows: `py -m unittest discover -s tests -v`.)
3. **Zero fabricated data:** Never submit placeholder URLs, `DEMO_*` markers, or paraphrased quotes inside `verified_corpus` or `experimental` manifests.
4. **Ethical scope:** Only add open-source repositories passing `IC-1` through `IC-5` in [`docs/SELECTION_PROTOCOL.md`](./docs/SELECTION_PROTOCOL.md). Never bypass TLS pinning or closed-source Terms of Service.
5. **Responsible disclosure:** Do not open public issues or PRs disclosing unpatched privacy leaks in third-party projects; follow [`docs/DISCLOSURE_POLICY.md`](./docs/DISCLOSURE_POLICY.md).

## Submitting a Corpus Candidate
- Pin an exact `7–40` hex `commit_sha` and `https://` `claim_url`.
- Copy the privacy claim **verbatim** and record `claim_captured_utc` in ISO-8601 UTC (`...Z`).
- Confirm all 5 mandatory inclusion gates (`selection_gates`) pass validation via `lfi_core.corpus.validate_corpus_entry()`.
