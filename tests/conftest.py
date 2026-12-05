"""Shared pytest fixtures for VoiceGuard AI test suites."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from voiceguard.config import Settings
from voiceguard.database.repository import SafetyRepository
from voiceguard.database.session import DatabaseManager
from voiceguard.main import create_app
from voiceguard.safety.pipeline import SafetyPipeline


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_voiceguard.db"
    return Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        queue_backend="local_async",
        worker_concurrency=2,
        ai_provider="local_fallback",
        ai_escalation_mode="selective",
        job_retry_backoff_sec=0.01,
    )


@pytest.fixture()
def db_repo(test_settings: Settings):
    db = DatabaseManager(test_settings)
    db.create_schema()
    repo = SafetyRepository(db)
    pipeline = SafetyPipeline(test_settings)
    repo.seed_default_policy(pipeline.policy_engine.bundle)
    yield db, repo, pipeline
    db.dispose()


@pytest.fixture()
def api_client(test_settings: Settings):
    app = create_app(settings=test_settings, start_workers=True)
    with TestClient(app) as client:
        yield client, app
