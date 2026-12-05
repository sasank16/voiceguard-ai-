# VoiceGuard AI — Engineering Invariants

Every invariant below is enforced in code and verified 1-to-1 in `tests/invariants/test_invariants.py`.

| ID | Invariant | Enforcement Mechanism | Test Case |
|---|---|---|---|
| **INV-01** | Every confirmed violation traces to grounded conversation evidence. | Turn-level sentence extraction in Layer 1 & `verify_evidence_grounding` in Layer 3. | `test_inv_01_every_violation_traceable_to_grounded_evidence` |
| **INV-02** | Sensitive data is not exposed in logs, storage, alerts, or LLM prompts. | Pre-storage `ConversationNormalizer` masking + `PiiScrubbingJsonFormatter` on logs. | `test_inv_02_sensitive_data_masked_in_logs_storage_and_output` |
| **INV-03** | Every safety decision records the exact policy version used. | Mandatory `policy_version_id` FK and `policy_version_str` on `safety_decisions`. | `test_inv_03_every_decision_records_policy_version` |
| **INV-04** | Duplicate incoming events do not create duplicate violations. | Unique `idempotency_key` + `external_call_id` + `uq_violation_dedup`. | `test_inv_04_duplicate_incoming_events_do_not_duplicate_violations` |
| **INV-05** | Critical analysis failure never silently results in `SAFE`. | `DecisionEngine` fails closed to `NEEDS_REVIEW` on timeout/malformed/outage/circuit-open. | `test_inv_05_critical_ai_failure_never_returns_safe` |
| **INV-06** | System preserves an auditable history of safety decisions & reviews. | Append-only `audit_logs` table on ingest, decision, policy publish, review, and DLQ. | `test_inv_06_auditable_history_preserved` |
| **INV-07** | Multiple concurrent workers do not corrupt processing state. | Atomic job claiming + SQLite WAL `busy_timeout` + idempotent race fallback. | `test_inv_07_concurrent_workers_do_not_corrupt_or_double_claim` |
| **INV-08** | Every conversation has a unique identifier. | UUID-backed `calls.id` + unique `calls.external_call_id`. | `test_inv_08_every_conversation_has_unique_identifier` |
| **INV-09** | Invalid or incomplete input is handled explicitly. | Strict Pydantic field/speaker validation returning HTTP 422. | `test_inv_09_invalid_or_incomplete_input_handled_explicitly` |
| **INV-10** | Multi-violation conversations retain all relevant findings. | Deduplication keyed by `(turn_index, policy_id, category, detector_type)` preserves distinct breaches. | `test_inv_10_multiple_violations_all_retained` |
| **INV-11** | Retrying a failed operation produces no duplicate results. | Exponential retry backoff + DB unique constraints + idempotent `persist_decision`. | `test_inv_11_retry_does_not_produce_duplicate_results` |
| **INV-12** | Policy changes are traceable and never rewrite historical decisions. | Immutable `(bundle_id, version)` rows; updates create new versions only. | `test_inv_12_policy_changes_traceable_and_immutable_history` |
