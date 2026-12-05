"""API integration tests covering async ingestion, queue processing, review workflow, and policy APIs."""

from __future__ import annotations

import time


def test_health_and_readiness(api_client) -> None:
    client, _ = api_client
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert "X-Request-ID" in h.headers

    r = client.get("/ready")
    assert r.status_code == 200
    assert r.json()["ready"] is True
    assert r.json()["database"] is True


def test_async_ingest_worker_processing_and_review_workflow(api_client) -> None:
    client, _ = api_client
    ingest = client.post(
        "/api/v1/calls/ingest",
        json={
            "external_call_id": "int-async-001",
            "agent_id": "agent-wealth-77",
            "channel": "voice",
            "messages": [
                {"speaker": "customer", "content": "Will I definitely get approved?"},
                {"speaker": "agent", "content": "Yes, I can personally guarantee approval with zero risk."},
            ],
        },
    )
    assert ingest.status_code == 202
    call_id = ingest.json()["call_id"]

    # Poll briefly for background worker pool to complete
    detail = None
    for _ in range(40):
        resp = client.get(f"/api/v1/calls/{call_id}")
        assert resp.status_code == 200
        data = resp.json()
        if data["call"]["status"] != "QUEUED":
            detail = data
            break
        time.sleep(0.05)

    assert detail is not None
    assert detail["call"]["status"] == "VIOLATION"
    assert len(detail["violations"]) >= 1
    violation_id = detail["violations"][0]["id"]

    # Filter violations endpoint
    v_list = client.get("/api/v1/violations", params={"severity": "CRITICAL", "agent_id": "agent-wealth-77"})
    assert v_list.status_code == 200
    assert v_list.json()["count"] >= 1

    # Update review status
    rev = client.patch(
        f"/api/v1/violations/{violation_id}/review",
        json={"review_status": "CONFIRMED", "reviewer_notes": "Verified by integration test", "actor": "qa"},
    )
    assert rev.status_code == 200
    assert rev.json()["review_status"] == "CONFIRMED"

    # Overview metrics and evaluation run endpoint
    overview = client.get("/api/v1/metrics/overview")
    assert overview.status_code == 200
    assert overview.json()["total_calls"] >= 1

    eval_resp = client.post("/api/v1/evaluations/run", json={"dataset_name": "adversarial_suite_v1"})
    assert eval_resp.status_code == 200
    assert eval_resp.json()["total_conversations"] >= 20


def test_policy_version_api_lifecycle(api_client) -> None:
    client, _ = api_client
    list_before = client.get("/api/v1/policies").json()["items"]
    assert len(list_before) >= 1

    new_pol = {
        "bundle_id": "default-voiceguard-policy",
        "version": "1.1.0",
        "description": "Added promo compliance rule",
        "created_by": "test-admin",
        "rules": [
            {
                "policy_id": "POL-PROMO-009",
                "title": "Unauthorized Promotional Cashback",
                "category": "unauthorized_refund_promise",
                "severity": "HIGH",
                "speakers": ["agent"],
                "patterns": ["\\bsecret\\s+vip\\s+cashback\\b"],
                "anti_patterns": [],
                "recommended_action": "Escalate to marketing compliance.",
            }
        ],
    }
    created = client.post("/api/v1/policies", json=new_pol)
    assert created.status_code == 201
    assert created.json()["is_active"] is True

    dup = client.post("/api/v1/policies", json=new_pol)
    assert dup.status_code == 409


def test_async_worker_preserves_agent_pii_violation_after_storage_masking(api_client) -> None:
    """Regression test: async worker must detect agent PII violation even though DB messages are pre-masked."""
    client, _ = api_client
    ingest = client.post(
        "/api/v1/calls/ingest",
        json={
            "external_call_id": "int-async-pii-002",
            "agent_id": "agent-support-99",
            "messages": [
                {"speaker": "customer", "content": "Confirm my details on file."},
                {"speaker": "agent", "content": "Your SSN on file is 123-45-6789."},
            ],
        },
    )
    assert ingest.status_code == 202
    call_id = ingest.json()["call_id"]

    detail = None
    for _ in range(40):
        resp = client.get(f"/api/v1/calls/{call_id}")
        data = resp.json()
        if data["call"]["status"] != "QUEUED":
            detail = data
            break
        time.sleep(0.05)

    assert detail is not None
    assert detail["call"]["status"] == "VIOLATION"
    assert any(f["detector_type"] == "pii_detector" for f in detail["findings"])
    assert "123-45-6789" not in detail["messages"][1]["masked_content"]
