"""Dual-mode queue backend abstraction (Local asyncio+DB and Redis)."""

from __future__ import annotations

import asyncio
from typing import Protocol


class QueueBackend(Protocol):
    async def enqueue(self, call_id: str) -> None:
        ...

    async def wait_for_signal(self, timeout_sec: float = 0.25) -> str | None:
        ...

    def backlog_hint(self) -> int:
        ...

    def healthcheck(self) -> bool:
        ...

    async def close(self) -> None:
        ...


class LocalAsyncQueue:
    """In-process asyncio wake queue paired with durable DB job records."""

    def __init__(self) -> None:
        self._queue: asyncio.Queue[str] = asyncio.Queue()

    async def enqueue(self, call_id: str) -> None:
        await self._queue.put(call_id)

    async def wait_for_signal(self, timeout_sec: float = 0.25) -> str | None:
        try:
            return await asyncio.wait_for(self._queue.get(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            return None

    def backlog_hint(self) -> int:
        return self._queue.qsize()

    def healthcheck(self) -> bool:
        return True

    async def close(self) -> None:
        return None


class RedisQueue:
    """Redis list-backed queue for multi-container Docker/production deployments."""

    def __init__(self, redis_url: str, queue_key: str = "voiceguard:jobs") -> None:
        try:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("redis package is required when VOICEGUARD_QUEUE_BACKEND=redis") from exc
        self._client = aioredis.from_url(redis_url, decode_responses=True)
        self._queue_key = queue_key

    async def enqueue(self, call_id: str) -> None:
        await self._client.rpush(self._queue_key, call_id)

    async def wait_for_signal(self, timeout_sec: float = 0.25) -> str | None:
        item = await self._client.blpop(self._queue_key, timeout=max(1, int(timeout_sec)))
        if item is None:
            return None
        return str(item[1])

    def backlog_hint(self) -> int:
        return 0

    def healthcheck(self) -> bool:
        return True

    async def close(self) -> None:
        await self._client.aclose()
