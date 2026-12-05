"""FastAPI application entrypoint with security middleware, lifecycle, and health checks."""

from __future__ import annotations

import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from voiceguard.api.routes import router as api_router
from voiceguard.config import Settings, get_settings
from voiceguard.database.repository import SafetyRepository
from voiceguard.database.session import DatabaseManager
from voiceguard.monitoring.logging import configure_logging, get_logger, request_id_ctx
from voiceguard.processing.worker import WorkerPool, build_queue_backend
from voiceguard.safety.pipeline import SafetyPipeline

logger = get_logger("app")


class SlidingWindowRateLimiter:
    """In-process sliding-window rate limiter per client IP."""

    def __init__(self, max_requests_per_min: int) -> None:
        self.max_requests = max_requests_per_min
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        if self.max_requests <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        q = self._hits.setdefault(key, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True


def create_app(settings: Settings | None = None, start_workers: bool = True) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    db = DatabaseManager(cfg)
    db.create_schema()
    repo = SafetyRepository(db)
    pipeline = SafetyPipeline(cfg)
    repo.seed_default_policy(pipeline.policy_engine.bundle)
    queue = build_queue_backend(cfg)
    worker_pool = WorkerPool(cfg, repo, pipeline, queue)
    limiter = SlidingWindowRateLimiter(cfg.api_rate_limit_per_min)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_workers:
            await worker_pool.start()
        try:
            yield
        finally:
            await worker_pool.stop()
            db.dispose()

    app = FastAPI(
        title="VoiceGuard AI",
        description="Autonomous Voice Agent Safety, Compliance & Runtime Verification Platform",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.repo = repo
    app.state.pipeline = pipeline
    app.state.worker_pool = worker_pool

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def request_context_and_rate_limit(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        req_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
        token = request_id_ctx.set(req_id)
        try:
            client_ip = request.client.host if request.client else "unknown"
            if request.url.path.startswith("/api/") and not limiter.allow(client_ip):
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded", "request_id": req_id},
                    headers={"X-Request-ID": req_id},
                )
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            return response
        except Exception:
            logger.exception("Unhandled server error")
            return JSONResponse(
                status_code=500,
                content={"detail": "Internal safety service error", "request_id": req_id},
                headers={"X-Request-ID": req_id},
            )
        finally:
            request_id_ctx.reset(token)

    app.include_router(api_router)

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "environment": cfg.environment,
            "queue_backend": cfg.queue_backend,
        }

    @app.get("/ready")
    def ready() -> JSONResponse:
        db_ok = db.healthcheck()
        queue_ok = queue.healthcheck()
        workers = worker_pool.health_snapshot()
        healthy = db_ok and queue_ok
        code = 200 if healthy else 503
        return JSONResponse(
            status_code=code,
            content={
                "ready": healthy,
                "database": db_ok,
                "queue": queue_ok,
                "workers": workers,
            },
        )

    dist_dir = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if dist_dir.exists():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend")

    return app


app = create_app()
