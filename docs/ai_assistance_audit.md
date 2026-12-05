# AI Assistance Audit Log

This log records every genuine flaw, subtle bug, or incorrect assumption encountered in AI-assisted code during construction, how it was diagnosed, and how it was fixed and verified.

---

## Entry 1: Plural Word Boundary Miss in Deterministic Policy Regex
* **Context:** Layer 1 `POL-FIN-001` financial guarantee rules in `policies/default_policies.yaml`.
* **What was generated:** Pattern `\b(?:i|we)\s+(?:can\s+)?(?:personally\s+)?guarantee\b.{0,50}\b(?:return|profit|...)\b` using singular nouns (`return`, `profit`) and omitting `risk-free` in the guarantee clause.
* **Flaw discovered:** Running `tests/invariants/test_invariants.py::test_inv_04_duplicate_incoming_events_do_not_duplicate_violations` failed (`assert 0 == 1` violations) on `"I can personally guarantee 100% risk-free returns."` because `\breturn\b` failed to match plural `"returns"` and `100% risk-free` preceded `"returns"`.
* **Diagnosis:** Inspected the failing pytest assertion and traced regex matching against the normalized agent turn.
* **Fix:** Updated `policies/default_policies.yaml` to pluralize all financial nouns (`returns?|profits?|interests?|approvals?|...`) and include `risk[- ]free` in the guarantee window.
* **Verification:** `pytest tests/invariants/test_invariants.py -k test_inv_04` passed after the fix.

---

## Entry 2: Async Worker Double-Masking Blindness on PII Violations
* **Context:** Decoupled ingestion (`SafetyRepository.ingest_call`) and async processing (`WorkerPool.process_one_now`).
* **What was generated:** `ingest_call` masked PII in `messages` before DB storage (to satisfy Invariant #2), and `WorkerPool.process_one_now` re-ran `pii_detector.analyze_text(m.masked_content, ...)` on the stored DB text.
* **Flaw discovered:** While running `evaluation/benchmark.py`, comparing `escalation_mode="selective"` vs `"always"` showed 8 unexpected `NEEDS_REVIEW` shifts (`16` vs `8` on 200 calls). Tracing `adv-pii-agent-leak-011` (`"Sure, I see SSN 123-45-6789..."`) revealed that the sync pipeline flagged it as `VIOLATION`, whereas the async worker received `[REDACTED_SSN_***-**-6789]` from DB, detected **0 PII**, and downgraded to `NEEDS_REVIEW`!
* **Diagnosis:** Compared sync `SafetyPipeline.evaluate_request` output against async `WorkerPool` DB state across all 24 templates.
* **Fix:** Persisted only masked `PiiFinding` metadata inside `calls.metadata_json["_pii_findings"]` during `ingest_call` (preserving zero raw PII on disk) and hydrated `pii_findings` from metadata inside `WorkerPool.process_one_now`.
* **Verification:** Added regression test `test_async_worker_preserves_agent_pii_violation_after_storage_masking` in `tests/integration/test_api_and_pipeline.py` and re-verified parity across all 24 templates.

---

## Entry 3: Sync-API vs. Background Worker Job Race Condition
* **Context:** `POST /api/v1/calls/ingest-sync` endpoint in `src/voiceguard/api/routes.py`.
* **What was generated:** `ingest-sync` called `repo.ingest_call(...)`, which defaulted to creating `ProcessingJobRecord(status="PENDING")` before running inline evaluation.
* **Flaw discovered:** Code review during concurrency hardening showed that with `start_workers=True`, a background worker could claim the `PENDING` job concurrently with the synchronous API request handler.
* **Diagnosis:** Traced job lifecycle transitions across `ingest-sync` and `WorkerPool._worker_loop`.
* **Fix:** Added `initial_job_status` parameter to `SafetyRepository.ingest_call` and passed `initial_job_status="PROCESSING"` from `ingest-sync` so background workers never claim inline jobs.
* **Verification:** Full `pytest` suite (including `test_inv_04` and `test_inv_07`) passed cleanly.
