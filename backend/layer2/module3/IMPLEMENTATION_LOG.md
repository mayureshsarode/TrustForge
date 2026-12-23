# QR, UPI and URL Analyzer: implementation log (2026-12-22)

| Phase | Result |
|---|---|
| 1 Shared URL engine | `layer2/shared/url_intelligence.py`; Module 1 and Module 3 `url_analyzer.py` are wrappers |
| 2 QR decoding, UPI validation | `qr_decoder.py`, `payload_classifier.py`, new `upi_analyzer.py` |
| 3 Context and separate scores | `context_checker.py`, `pipeline.py`, `schemas.py`, `router.py` |
| 4 Safe fetching, Layer 3 failures | `ssrf_guard.py`, `webpage_inspector.py`, `layer3/evidence_status.py`, `layer3/router.py`, reporters |
| 5 Dashboard | `scanResult.ts`, `api.ts`, `Dashboard.tsx`, `History.tsx` |
| 6 Regression | Module 3: 112 passed. Layer 3: 44 passed. Module 1 URL demo: no false negatives. Frontend build passes |

## Rules to keep
- `null` score = not assessed. Layer 3 changes an unsupported "Safe" to "Inconclusive"; it never softens another verdict.
- The Random Forest and its seven inputs are unchanged.
- Unknown domain age (-1) is given to the model as 99999 (its "no domain" value) and still reported as unknown.
  A suspicious link with unknown age cannot be "Safe". `central_brain.py` has only this change.
- The model's QR input is the mismatch score, or `qr_risk_score` when that is 0.75 or more (call-forwarding
  codes and bait payees). The original did the same inside its mismatch score. Weaker QR risks are only reported.
- Valid mandate QRs alone are a caution, not a contradiction (they were "Malicious" before).
- Live webpage fetching is off unless `PRISM_ENABLE_LIVE_FETCH=true`.

- `/brain/score`: omitted URL and mismatch scores mean "not assessed"; an unchecked link cannot be "Safe".
- Images whose content differs from their extension or MIME type are rejected (`image_type_mismatch`).

## RLIM integration (2026-12-23)
- RLIM imported unmodified into `layer2/rlim/`; used through `layer2/shared/message_language.py` by Modules 1 and 3.
- New `not_assessed` mismatch status. Several amounts or payees without a clear link are `ambiguous`, even if one matches.
- Romanised Hindi now needs the RLIM models; without them it is `not_assessed`.
- Tests: Module 3 158, Module 1 9, RLIM 145, Layer 3 52 passed. With real models: 218 passed (RLIM suite and Module 3 integration).
- Module 1 without a loaded text model now returns a `null` score (`degraded_reason: model_unavailable`), not about 1%.
- The public `ProsusAI/finbert` fallback still supplies the text score, by the team's decision; it is only labelled (`model_notice`).
- Details, settings and memory: `layer2/rlim/INTEGRATION.md`.

## Open decisions
- An authenticated sender can still be "Safe" with moderate QR risk; reported as `authentication_conflict`.
- Whether to enable live fetching, which needs outbound network controls first.

## Not verified
Tesseract OCR, live WHOIS/RDAP, real websites, FinBERT inference, Groq output, real e-mail, most Layer 1 tests.
