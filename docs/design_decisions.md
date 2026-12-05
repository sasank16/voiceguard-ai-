# VoiceGuard AI — Design Decisions & Trade-Offs

## 1. Cascading Tiered Detection vs. Always-On LLM
* **Choice:** Run Luhn/entropy PII detection and speaker-aware deterministic regexes on 100% of calls, and selectively escalate ambiguous, long-context, or injection-flagged calls to Layer 3.
* **Trade-Off:** Cuts AI invocation volume and median latency by avoiding redundant LLM calls on clearly benign short calls or obvious deterministic violations, at the risk that a subtle violation lacking any escalation cue could stay on the fast path unless `ai_escalation_mode=always` or periodic audit sampling is enabled.

## 2. Dual-Mode Sync SQLAlchemy 2.0 vs. Heavy Celery/Async-Only Stack
* **Choice:** Standard SQLAlchemy 2.0 (`sqlite3` WAL locally + `psycopg2` in Docker) paired with an `asyncio` worker pool (`LocalAsyncQueue` or `RedisQueue`).
* **Trade-Off:** Avoids Celery's Windows/Python 3.14 incompatibilities and eliminates heavy broker setup for <3-minute local evaluation, while keeping a clean `QueueBackend` abstraction for multi-container Redis + PostgreSQL scaling.

## 3. Pre-Storage PII Masking + Metadata Hydration
* **Choice:** Mask PII during normalization *before* storing `messages.masked_content` and store only masked `PiiFinding` metadata in `calls.metadata_json` for async workers.
* **Trade-Off:** Guarantees raw PII is never written to SQLite/PostgreSQL or leaked to LLM prompts, at the cost of administrators not being able to "unmask" raw card numbers later in the UI (raw hashes remain in `raw_sha256` for forensic verification).

## 4. Conservative Decision Lattice (`NEEDS_REVIEW` on Uncertainty)
* **Choice:** Any AI timeout, malformed JSON, circuit-open state, prompt injection, or ungrounded AI quote escalates to `NEEDS_REVIEW` instead of `SAFE`.
* **Trade-Off:** Increases human reviewer queue volume during upstream AI outages in exchange for zero silent safety blind spots.

## 5. Bottlenecks at 10x Scale (~1,000,000 calls/day, ~150–200 peak calls/sec)
1. **Single-writer SQLite lock:** SQLite WAL serializes writes (~15–80 writes/sec locally). **Remediation:** Switch to PostgreSQL with connection pooling (`PgBouncer`), partitioned `messages`/`audit_logs` tables, and `SKIP LOCKED` workers (already supported via `VOICEGUARD_DATABASE_URL`).
2. **Per-call DB transaction overhead:** Currently 3–4 transactions per call lifecycle. **Remediation:** Batch message/audit inserts and cache active policy bundles in Redis with pub/sub invalidation.
3. **In-process worker pool & rate limiter:** Tied to one API process. **Remediation:** Deploy stateless FastAPI ingestion pods behind an ALB/NGINX, Redis rate-limiting, and horizontally autoscaled worker replicas consuming `RedisQueue`.
