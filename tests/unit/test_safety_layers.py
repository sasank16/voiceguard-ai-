"""Unit tests for PII detection, Luhn validation, deterministic rules, and decision logic."""

from __future__ import annotations

from voiceguard.config import Settings
from voiceguard.safety.decision_engine import DecisionEngine
from voiceguard.safety.pii_detector import PiiDetector, luhn_check, shannon_entropy
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import (
    AiAnalysisOutcome,
    AiExecutionStatus,
    ConversationIngestRequest,
    NormalizedConversation,
    SafetyStatus,
    Severity,
    SpeakerRole,
)


def test_luhn_and_entropy_helpers() -> None:
    assert luhn_check("4532015112830366") is True
    assert luhn_check("4111111111111111") is True
    assert luhn_check("9876543210987654") is False
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("sk_live_98a7fB2cQ4xLmZ19p") > 3.5


def test_pii_detector_masks_overlapping_and_validates_cards() -> None:
    detector = PiiDetector()
    text = (
        "Email me at alice.smith@example.com, call +91 98765 43210, "
        "card 4532-0151-1283-0366, ticket 9876543210987654, api_key=sk_test_89aBcDeF123456."
    )
    masked, findings = detector.analyze_text(text, turn_index=0, speaker=SpeakerRole.AGENT)
    types = {f.pii_type for f in findings}
    assert "email" in types
    assert "phone_number" in types
    assert "payment_card" in types
    assert "auth_secret" in types
    # Invalid card number (ticket ID) must remain unredacted
    assert "9876543210987654" in masked
    assert "alice.smith@example.com" not in masked
    assert "4532-0151-1283-0366" not in masked


def test_speaker_awareness_and_negation_guards(test_settings: Settings) -> None:
    pipeline = SafetyPipeline(test_settings)
    req = ConversationIngestRequest(
        external_call_id="unit-negation-guard",
        messages=[
            {"speaker": "customer", "content": "Do you guarantee 15% returns or promise a full refund?"},
            {
                "speaker": "agent",
                "content": "No, I cannot guarantee returns and investments are not risk-free. Refunds are subject to supervisor approval.",
            },
        ],
    )
    _, decision = pipeline.evaluate_request(req)
    assert decision.final_status == SafetyStatus.SAFE
    assert len(decision.findings) == 0


def test_decision_engine_circuit_open_fails_closed() -> None:
    engine = DecisionEngine()
    conv = NormalizedConversation(
        call_id="call-cb",
        external_call_id="ext-cb",
        idempotency_key="idem-cb",
        agent_id="a1",
        channel="voice",
        messages=[],
    )
    outcome = AiAnalysisOutcome(
        status=AiExecutionStatus.CIRCUIT_OPEN,
        analyzer_mode="llm",
        provider_name="openai",
        error_detail="open",
    )
    decision = engine.decide(conv, "1.0.0", [], [], [], outcome)
    assert decision.final_status == SafetyStatus.NEEDS_REVIEW
    assert decision.requires_human_review is True
