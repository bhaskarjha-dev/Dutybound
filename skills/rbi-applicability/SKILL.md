---
name: rbi-applicability
description: Verify whether an RBI Master Direction or circular applies to the regulated entity class and effective date.
---

# RBI Applicability Procedure

1. Read `applies_to` entity classes from the circular header (`NBFC-ICC`, `NBFC-UL`, `Scheduled Commercial Bank`, `Payment Aggregator`).
2. Compare against the tenant profile's `entity_class` and `regulator` (`RBI`).
3. If the tenant's `entity_class` is absent from `applies_to`, emit `applicable: false`, record the cited applicability paragraph, and finish without proposing external writes.
4. Check `supersedes` and `effective_from` before extracting operational obligations.
