# VoiceGuard AI — System Architecture

## 1. High-Level Pipeline

VoiceGuard AI decouples low-latency call ingestion from heavier contextual AI analysis using a tiered, asynchronous verification pipeline:

```text
Voice Agent / Synthetic Stream
        |
        v
[FastAPI Ingestion API]  (Idempotency key + Pydantic validation + Rate limit)
        |
        v
[Normalizer & Layer 2 PII Masker]  (Luhn + Entropy + Regex -> Redact BEFORE storage/logs)
        |
        +---> [SQLite WAL / PostgreSQL]  (Masked messages, SHA-256 raw hash, PENDING job, AuditLog)
        |
        v
[QueueBackend: LocalAsyncQueue / RedisQueue]
        |
        v
[Async WorkerPool]  (Atomic CAS / FOR UPDATE SKIP LOCKED job claim + retries + DLQ)
        |
        +---> Layer 1: Speaker-Aware Deterministic Policy Engine (YAML DSL + anti-patterns)
        +---> Layer 2: Hydrated PII Exposure Detector
        +---> Layer 3: Selective Contextual AI Analyzer (Local TF-IDF+Discourse OR OpenAI/Gemini)
        |              (Prompt-injection isolation + Circuit Breaker + Evidence Grounding)
        v
[Layer 4: Conservative Decision & Verification Engine]
        |
        v
[Persistence & Audit Layer]  (SafetyDecision + Deduplicated Violations + Immutable Policy FK + AuditLogs)
        |
        v
[React + TypeScript Monitoring & Review Dashboard]
```

## 2. Workload Sizing for 100,000 Daily Calls

* **Average rate:** 100,000 calls / 86,400 sec = **1.16 calls/sec**.
* **Business-hour concentration (80% in 8 hours):** 80,000 / 28,800 sec = **2.78 calls/sec**.
* **Peak burst assumption (5x diurnal spike):** **~14–20 calls/sec** (~150–300 turns/sec assuming 10–15 turns/call).
* **Why Cascading Escalation Matters:** Running an external LLM on 100% of calls at peak (20 calls/sec) drives high API cost and ~500–2,000 ms p95 latency. By resolving unambiguous safe/direct-violation calls in Layers 1 & 2 (`< 3 ms`) and escalating only ambiguous, long-context, or injection-flagged calls (~15–30%), the system achieves low p50 latency while preserving recall on subtle multi-turn violations.

## 3. Dual-Mode Infrastructure Parity

Both modes execute the identical `SafetyPipeline`, `DecisionEngine`, `SafetyRepository`, and `WorkerPool`:
* **Local / Windows Mode:** SQLite (WAL mode, `busy_timeout=15000`, `FOREIGN_KEYS=ON`) + `LocalAsyncQueue` + `LocalContextualFallbackClient`.
* **Docker / Production Mode:** PostgreSQL (`psycopg2-binary` pool, `SELECT ... FOR UPDATE SKIP LOCKED`) + `RedisQueue` (`RPUSH`/`BLPOP`) + optional OpenAI/Gemini LLM client.
