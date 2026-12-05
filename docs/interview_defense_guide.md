# VoiceGuard AI — Live Technical Defense & Interview Guide

This guide prepares you to defend every architectural, systems, and AI-safety decision before Yubi's core platform engineering team.

---

## 1. 60-Second Elevator Pitch
> "I built **VoiceGuard AI** to verify autonomous voice agents at a 100,000 calls/day scale (~1.16 avg calls/sec, ~15–20 peak burst calls/sec). Instead of running an expensive LLM on every turn, I decoupled ingestion from analysis using an async worker queue and built a **4-layer cascading pipeline**: pre-storage Luhn/entropy PII redaction, speaker-aware deterministic policy rules with negation guards, selective contextual AI analysis with prompt-injection isolation and evidence grounding, and a conservative decision engine that fails closed to `NEEDS_REVIEW` on any AI outage or ambiguity."

---

## 2. Core Engineering Decisions & How to Defend Them

### Q1: Why decouple ingestion (`202 Accepted`) from analysis instead of analyzing synchronously?
* **Answer:** External LLM calls have high tail latency (500 ms – 3+ sec) and transient failures. If ingestion blocked on AI calls, a voice gateway webhook would time out or drop events under bursts. Returning `202 Accepted` after normalizing, masking PII, and writing an idempotent `PENDING` job keeps ingestion latency low (~4–14 ms p50 locally) and lets worker pools scale independently.

### Q2: How do you handle 100,000 daily calls without exploding LLM cost or latency?
* **Answer:** 100k calls/day is ~1.16 avg calls/sec, or ~14–20 peak calls/sec assuming 80% business-hour concentration and a 5x burst factor. By resolving clean short calls and clear rule breaches in Layers 1 & 2 (`< 3 ms`), only ambiguous, long-context (`>= 7` turns), risky-ask, or prompt-injection calls escalate to Layer 3.

### Q3: How do you guarantee PII doesn't leak to logs, database, or third-party LLMs?
* **Answer:** `ConversationNormalizer` runs `PiiDetector` (Luhn checksum + format + Shannon entropy) **before** persisting `messages` (storing only `masked_content` + `raw_sha256`), **before** writing logs (`PiiScrubbingJsonFormatter`), and **before** constructing LLM prompts. Masked `PiiFinding` metadata is stored in `calls.metadata_json["_pii_findings"]` so async workers retain agent-side PII violations without ever touching raw PII on disk.

### Q4: What happens if a caller embeds a prompt injection inside the transcript?
* **Answer:** Three defenses layer together:
  1. Regex injection detection flags the conversation and escalates to Layer 3 / `NEEDS_REVIEW`.
  2. Transcripts are isolated inside randomized-nonce `<untrusted_transcript_data nonce="...">` tags with closing-tag stripping.
  3. Any LLM violation claim must pass **evidence grounding** (`verify_evidence_grounding`) against the actual transcript turns—preventing hallucinated justifications.

### Q5: What happens when your AI provider times out, returns garbage JSON, or goes down?
* **Answer:** **Invariant #5 (Fail Closed):** `TIMEOUT`, `MALFORMED_OUTPUT`, `PROVIDER_ERROR`, and `CIRCUIT_OPEN` explicitly map to `NEEDS_REVIEW` in `DecisionEngine`—never silently `SAFE`. After N consecutive failures, the thread-safe `CircuitBreaker` opens to protect worker threads from hanging on timeouts.

### Q6: How do concurrent workers avoid double-claiming jobs or creating duplicate violations?
* **Answer:**
  1. **Ingestion idempotency:** Unique constraints on `calls.idempotency_key` and `calls.external_call_id` + `IntegrityError` fallback.
  2. **Atomic job claim:** `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL; optimistic Compare-And-Swap (`UPDATE processing_jobs SET status='PROCESSING' WHERE id=:id AND status='PENDING'`) on SQLite WAL.
  3. **Idempotent persistence:** Unique constraints (`uq_finding_dedup`, `uq_violation_dedup`) + pre-insert key checks ensure retries never duplicate violations.

### Q7: If Yubi asks you live: *"Adapt the system to support 10x scale (1M calls/day) or real-time mid-call interruption"* — how do you answer?
* **10x Scale (1M calls/day, ~150–200 peak calls/sec):**
  1. Replace single-writer SQLite WAL with PostgreSQL + PgBouncer + monthly range partitioning on `messages` and `audit_logs`.
  2. Switch `QueueBackend` to Redis Streams / Kafka consumer groups and scale stateless worker replicas horizontally.
  3. Batch DB inserts per chunk and cache active `PolicyBundle` in Redis with pub/sub invalidation.
* **Real-time mid-call interruption:**
  1. Expose a streaming WebSocket/turn-incremental endpoint (`POST /calls/{id}/turns`) maintaining a sliding window of the last K turns in Redis, running Layer 1 & 2 synchronously per agent turn (`< 2 ms`) before TTS playback so prohibited guarantees are blocked *before* spoken audio reaches the customer!
