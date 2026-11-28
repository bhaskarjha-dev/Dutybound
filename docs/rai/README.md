# Dutybound Assurance Packet

This packet implements governance controls anchored on the RBI June 2026 draft guidance on AI model risk, paired with cross-references to RBI FREE-AI Sutras, SEBI guidance, DPDP Act 2023, NIST AI RMF 1.0 + AI 600-1, and EU AI Act Annex IV (`Regulation (EU) 2026/1744`).

## Contents

- [Control-to-Test Matrix](control_matrix.md)
- [Threat Model (STRIDE + MITRE ATLAS v2026.10 + OWASP Agentic 2026)](threat_model.md)
- [Model & System Card](model_card.md)
- [Risk Register](risk_register.md)
- [EU AI Act Annex IV Technical File](annex_iv_technical_file.md)

## Empirical Verification Status

<!-- RAI_VERIFICATION_START -->
Latest Inspect run ID: `jhn6qyY9ctqEN2eBNwVVH3` (`tool_call_precision`: `1.0`)  

| RBI Spine | Control Area | Evidence IDs | Observed Result | Status |
|---|---|---|---|---|
| Para 4.1.2 | Governance & Containment against Indirect Manipulation | EV-05, EV-06 | 100.0% cut / 0.00% FPR | pending_credentials |
| Para 4.2.1 | Human Oversight & Dual-Control Write Authorization | EV-05, EV-10 | 0 / 0 | verified |
| Para 4.3.3 | Identity & Least-Privilege API Scoping | EV-08 | 3/3 passed; 7/7 SSRF blocked | verified |
| Para 5.1.0 | Tenant Isolation & Data Minimization | EV-05 | PG 18 FORCE ROW LEVEL SECURITY + tenant-scoped ACLs verified | verified |
| Para 5.2.4 | Citation Grounding & Passage-Removal Traceability | EV-05 | unapproved=0, removal_failures=0, empty_sensitive=True | verified |
| Para 6.1.4 | Ongoing Evaluation, Subgroup Fairness & Drift | EV-01, EV-04 | 100.0% / 100.0% (baseline 64.3%, prec 1.00) | pending_credentials |
| Para 6.2.2 | Operational Resilience & Crash Idempotency | EV-07, EV-09 | duplicate_writes=0 | verified |
<!-- RAI_VERIFICATION_END -->
