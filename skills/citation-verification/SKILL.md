---
name: citation-verification
description: Verify every compliance claim and remediation action links to a verbatim supporting passage.
---

# Citation Verification Procedure

1. Check that each proposed action includes at least one `CitationRef` with `doc_id`, `clause_id`, `snapshot_tag`, `span`, and `verbatim_quote`.
2. Confirm `verbatim_quote` exists inside the fetched `ClauseRecord.text`.
3. Verify passage-removal sensitivity: removing the cited `clause_id` must invalidate grounding support for that action.
