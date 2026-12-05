# VoiceGuard AI — Autonomous Voice Agent Safety, Compliance & Runtime Verification Platform

**Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification**

VoiceGuard AI is an independent, multi-layer runtime safety monitoring and verification platform designed to continuously audit autonomous AI voice agent conversations against compliance policies, sensitive data exposure, and subtle contextual policy breaches.

---

## Key Features

1. **4-Layer Tiered Safety Pipeline**
   * **Layer 1 — Speaker-Aware Deterministic Policy Engine (`src/voiceguard/safety/policy_engine.py`):** Evaluates YAML-configured rules (`policies/default_policies.yaml`) only on authorized target speakers (`agent` vs `customer`) with local negation/disclaimer anti-pattern guards.
   * **Layer 2 — Validated PII & Secret Detector (`src/voiceguard/safety/pii_detector.py`):** Detects payment cards (Luhn-validated), SSN/PAN IDs, context-guarded accounts, emails, phones, and high-entropy secrets—redacting them **before** DB storage, structured JSON logging, or LLM analysis.
   * **Layer 3 — Selective Contextual AI Analyzer (`src/voiceguard/safety/ai_analyzer.py`):** Cascading escalation triggers only on ambiguous, long-context, or prompt-injection calls; includes randomized nonce transcript isolation, Pydantic schema validation, **evidence grounding** against normalized turns, circuit breaker, and a zero-API **TF-IDF + multi-turn discourse fallback** alongside OpenAI/Gemini adapters.
   * **Layer 4 — Conservative Decision & Verification Engine (`src/voiceguard/safety/decision_engine.py`):** Merges and deduplicates multi-detector findings into `SAFE`, `WARNING`, `VIOLATION`, or `NEEDS_REVIEW`—never silently downgrading AI failures/timeouts to `SAFE`.
2. **Dual-Mode Infrastructure**
   * **Local Mode:** SQLite (WAL mode) + `asyncio` worker pool (runs natively with zero external services).
   * **Docker / Production Mode:** PostgreSQL (`FOR UPDATE SKIP LOCKED`) + Redis queue + multi-container Compose stack.
3. **Immutable Policy Versioning & Audit Trail**
   * Policy edits publish immutable new versions (`v1.0.0`, `v1.1.0`, ...); historical safety decisions stay pinned to their exact `policy_version_id`.
4. **React + TypeScript Monitoring Dashboard (`frontend/`)**
   * Overview Dashboard, Violation Center, Conversation Inspector (highlighted turns & PII masking), Policy Management, and Evaluation Center.

---

## Architecture Flow

```text
Voice Agent / Synthetic Stream
   -> POST /api/v1/calls/ingest (FastAPI + Rate Limit + Idempotency Key)
   -> Normalization & Pre-Storage PII Redaction (SQLite WAL / PostgreSQL)
   -> QueueBackend (LocalAsyncQueue / RedisQueue)
   -> Async WorkerPool (Atomic Job Claim + Retries + Dead-Letter Queue)
   -> [Layer 1 Policy] + [Layer 2 PII] + [Layer 3 Selective AI] -> [Layer 4 Decision]
   -> Persisted Decision, Deduplicated Violations, Immutable AuditLog
   -> React + TypeScript Dashboard & Evaluation Center
```

---

## Quick Start & One-Command Sample Evaluation (< 3 Minutes)

### 1. One-Command End-to-End Evaluation (PDF Mandate #1)
Runs dataset generation, async worker pipeline ingestion, adversarial ground-truth evaluation, and detector configuration comparison on an isolated SQLite WAL database (completes in **~2–3 seconds**):

```bash
make run
# or on Windows / cross-platform:
python evaluation/run_sample.py
```

Or via Docker:
```bash
docker build -t voiceguard-ai .
docker run --rm voiceguard-ai
```

### 2. Run Full Automated Test Suite (Unit, Integration, Edge, Adversarial, Performance, & All 12 Invariants)
```bash
python -m pytest -v
```

### 3. Run Concurrency & Load Benchmarks
```bash
python evaluation/benchmark.py
```

### 4. Generate Synthetic & Adversarial Datasets
```bash
python datasets/generator.py
```

### 5. Launch Full Local Server + Built Dashboard
```bash
# 1) Build frontend (already built in frontend/dist if using prebuilt bundle)
cd frontend && npm install && npm run build && cd ..

# 2) Start FastAPI backend + async worker pool (serves API + UI on port 8000)
python -m uvicorn voiceguard.main:app --host 0.0.0.0 --port 8000 --app-dir src
```
Open `http://localhost:8000` in your browser (or run `npm run dev` inside `frontend/` on port `5173` during development).

### 6. Launch Full Stack via Docker Compose (PostgreSQL + Redis + Backend + Frontend)
```bash
cp .env.example .env
docker compose up --build
```

---

## Known Limitations
* Local benchmarks run on SQLite WAL, where a single writer lock caps concurrent write throughput (~14–16 end-to-end calls/sec vs. ~200+ in-memory pipeline calls/sec). Production deployments should point `VOICEGUARD_DATABASE_URL` to PostgreSQL and `VOICEGUARD_QUEUE_BACKEND=redis`.
* The offline `local_fallback` analyzer uses TF-IDF + multi-turn discourse rules rather than a generative LLM; novel paraphrased idioms outside training phrases may require configuring `OPENAI_API_KEY` or `GEMINI_API_KEY`.
* Docker Compose multi-container execution should be verified in an environment with Docker Engine installed (Docker CLI was not present on the local Windows build host).

---

## Further Documentation
* [docs/architecture.md](docs/architecture.md)
* [docs/invariants.md](docs/invariants.md)
* [docs/threat_model.md](docs/threat_model.md)
* [docs/design_decisions.md](docs/design_decisions.md)
* [docs/benchmark_report.md](docs/benchmark_report.md)
* [docs/ai_assistance_audit.md](docs/ai_assistance_audit.md)
* [docs/interview_defense_guide.md](docs/interview_defense_guide.md)
* [SUBMISSION.md](SUBMISSION.md)
