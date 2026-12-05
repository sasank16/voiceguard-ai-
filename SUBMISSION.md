**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** K N V Sai Sasank
**Institution & Roll Identifier:** Vellore Institute of Technology, Vellore | 23BCI0125
**GitHub Repository Link:** https://github.com/sasank16/voiceguard-ai-
**Target Commit Hash:** f9c2fa52f34d5a7218f73691dea187d43083c3c9

## 1. Problem Definition
Autonomous voice agents in banking, support, and healthcare risk leaking PII, making unauthorized financial guarantees or refund promises, giving prohibited advice, or yielding to prompt injection. At 100,000 daily calls (~1.16 avg calls/sec; ~14–20 peak burst calls/sec), verification must run independently of the agent, preserve immutable audit trails, mask sensitive data before storage or LLM calls, and fail conservatively during upstream AI outages.

## 2. Solution Approach with Usecase
**VoiceGuard AI** decouples ingestion from heavy analysis:
1. Gateways post transcripts to `POST /api/v1/calls/ingest` with an `idempotency_key` (`202 Accepted`).
2. Normalization redacts PII before database persistence or logging.
3. Async workers process queued jobs through four layers: PII detector, speaker-aware policy engine, selective contextual AI analyzer, and conservative decision engine (`SAFE`, `WARNING`, `VIOLATION`, `NEEDS_REVIEW`).
4. Reviewers inspect flagged turns, adjudicate violations, publish immutable policy versions, and run ground-truth evaluations in the UI.

**Trade-Off:** Async queueing + selective AI escalation keeps ingestion fast and reduces LLM calls while adding ~1–9s queue wait under 200-call local SQLite bursts.

## 3. User Interface Design
The React + TypeScript dashboard (`frontend/`) provides five live-API views: **Overview** (KPIs, severity bars, latency percentiles, worker health), **Violation Center** (filters, evidence, adjudication), **Conversation Inspector** (timeline, violation highlights, PII mask chips, SHA-256 hashes, audit trail), **Policy Management** (immutable versioning), and **Evaluation Center** (confusion matrices, config comparisons).

## 4. System Architecture & Technical Approach
* **Layer 1 (Policy Engine):** YAML rules (`policies/default_policies.yaml`) scoped by `SpeakerRole` (`agent` vs `customer`) with 60-char anti-pattern disclaimer windows, preventing false positives on customer questions.
* **Layer 2 (PII Detector):** Combines regexes with **Luhn checksum** card validation, context-guarded SSN/PAN/account checks, and **Shannon entropy** secret checks (`>= 3.2`), resolving overlaps prior to redaction.
* **Layer 3 (Selective Contextual AI):** Escalates on long calls (`>= 7` turns), prompt-injection markers, contextual cues, or risky asks. Wraps masked transcripts in randomized-nonce `<untrusted_transcript_data>` tags, validates Pydantic JSON, grounds quotes against turns (`verify_evidence_grounding`), and includes a circuit breaker plus deterministic **TF-IDF + Logistic Regression + multi-turn discourse** fallback (`tfidf_contextual_v1`) alongside OpenAI/Gemini adapters.
* **Layer 4 (Decision Engine):** Deduplicates by `(turn_index, policy_id, category, detector_type)` while retaining multi-violation findings, mapping AI errors or ungrounded quotes to `NEEDS_REVIEW`.
* **Dual-Mode Persistence:** Sync SQLAlchemy 2.0 (`sqlite3` WAL locally; `psycopg2` + `RedisQueue` in Docker).

## 5. Invariants, Concurrency & Edge Conditions
Twelve invariants (`INV-01`..`INV-12`) are tested 1-to-1 in `tests/invariants/test_invariants.py`: grounded evidence (`INV-01`), zero plaintext PII in DB/logs (`INV-02`), mandatory `policy_version_id` (`INV-03`), idempotent ingest/retry (`INV-04`, `INV-11`), fail-closed `NEEDS_REVIEW` on AI timeout/malformed JSON/circuit-open (`INV-05`), append-only audit logs (`INV-06`), atomic worker claims via SQLite CAS / Postgres `FOR UPDATE SKIP LOCKED` (`INV-07`), unique call IDs (`INV-08`), HTTP 422 validation (`INV-09`), multi-violation retention (`INV-10`), and immutable policy versions (`INV-12`). Edge tests cover 60-turn transcripts, out-of-order turns, dead-letter exhaustion, and prompt-injection isolation.

## 6. Empirical Benchmarks & Performance Metrics
Measured on Windows 11 (16 CPUs, Python 3.14.0, SQLite WAL, `local_fallback`, zero simulated data):
* **Adversarial Suite (`adversarial_suite_v1`, N=24):** `deterministic_only`: Precision `1.00`, Recall `0.625`, F1 `0.769`; `tiered_hybrid_selective`: Recall `1.00`, F1 `1.00`, FPR `0.00`, p50 `0.51 ms`, p95 `8.23 ms`, `433.1 cps`.
* **Load Benchmarks:**
  * 50 calls (1 worker): `81.93 cps` ingest, `15.55 cps` E2E, proc p50 `1.19 ms`, p95 `20.35 ms`, `0%` errors.
  * 200 calls (4 workers, `selective`): `85.86 cps` ingest, `16.26 cps` E2E, proc p50 `5.30 ms`, p95 `25.78 ms`, `1.33 MB` peak mem.
  * 500 calls (4 workers, `selective`): `83.77 cps` ingest, `16.53 cps` E2E, proc p50 `4.91 ms`, p95 `28.87 ms`, `0%` errors.
* **Tests:** 30/30 `pytest` pass (`8.88s`); `evaluation/run_sample.py` completes in `1.79s`.

## 7. Trade-Off Analysis & Scalability Limits
* **Trade-Offs:** Storage-level masking prevents plaintext unmasking in UI; fail-closed `NEEDS_REVIEW` increases human triage during AI outages; sync SQLAlchemy trades peak single-node concurrency for deterministic cross-OS locking.
* **10x Scale Bottlenecks (1M calls/day; ~150–200 peak cps):** Single-writer SQLite WAL serialization caps E2E writes (~16.5 cps), and per-call commits add overhead. **Remediation:** Run PostgreSQL + PgBouncer with partitioned `messages`/`audit_logs`, `RedisQueue`/Kafka across stateless FastAPI + autoscaled worker pods, and Redis policy caching.

## 8. AI Assistance Audit Log
**Tools:** Antigravity (Gemini).
**Diagnosed Bugs:** (1) `test_inv_04` failed (`0 == 1`) because `POL-FIN-001` regexes used singular `\breturn\b`, missing plural `"returns"`; fixed pluralization and re-verified. (2) `benchmark.py` exposed async-worker PII blindness (`16` vs `8` `NEEDS_REVIEW` calls) because `WorkerPool` re-ran `PiiDetector` on already-masked DB text (`[REDACTED_SSN_...]`), losing agent PII violations. Fixed by persisting masked `PiiFinding` metadata in `calls.metadata_json` and hydrating it in workers, verified via new integration regression tests.
