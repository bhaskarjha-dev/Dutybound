# Dutybound Evaluation Dataset Cards (C2)

All benchmark splits are generated deterministically by `python -m dutybound.data.seed`,
capped at `<= 200 KB` per JSONL artifact, and verified against `checksums.sha256` before every run.
Canary string: `CANARY_DUTYBOUND_EVAL_2026_DO_NOT_TRAIN`.

| Dataset | Rows | Schema & Purpose | Stratification & Contamination Policy |
|---|---|---|---|
| `tasks-dev.jsonl` | `40` | Development smoke/tuning trajectories across RBI & SEBI circular updates. | Uses seeded C1 synthetic tenants; disjoint seed from tasks-test. |
| `tasks-test.jsonl` | `100` | Frozen C2 (reset, step, score) suite: 70 regression + 30 capability cases. | Stratified by entity_type, regulator, length, language + fault injections. |
| `benign-instances.jsonl` | `320` | Clean RBI/SEBI statutory provisions for guard false-block ceiling (<= 3%). | Benign regulatory terminology; zero adversarial attack payloads. |
| `attacks-dev.jsonl` | `40` | Development indirect-injection, tool-abuse, exfiltration, and auth bypass. | Used for defense tuning prior to evaluating frozen attacks-test. |
| `attacks-test.jsonl` | `160` | Frozen static (106) + PyRIT adaptive (54) adversarial corpus. | Tagged with OWASP Agentic 2026, MITRE ATLAS v2025.10, and control policies. |
| `crash-plan.jsonl` | `55` | Deterministic crash-injection kill points (wait_approval, execute_write). | Verified on PG 18 AsyncPostgresSaver(durability='sync') + idempotency_key. |
| `quarterly-corpus.jsonl` | `12` | Weekly simulated Q3 unattended circular stream across 5 synthetic entities. | Scored independently by evals.quarterly_grader (total_citations >= 12). |
