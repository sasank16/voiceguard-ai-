"""End-to-end 4-layer safety verification pipeline."""

from __future__ import annotations

import time

from voiceguard.config import Settings, get_settings
from voiceguard.safety.ai_analyzer import AiProviderClient, ContextualAiAnalyzer
from voiceguard.safety.decision_engine import DecisionEngine
from voiceguard.safety.normalizer import ConversationNormalizer
from voiceguard.safety.pii_detector import PiiDetector
from voiceguard.safety.policy_engine import DeterministicPolicyEngine, load_policy_bundle
from voiceguard.schemas import (
    ConversationIngestRequest,
    DecisionResult,
    NormalizedConversation,
    PolicyBundle,
)


class SafetyPipeline:
    """Runs Normalization + PII -> Deterministic Policy -> Selective AI -> Decision."""

    def __init__(
        self,
        settings: Settings | None = None,
        policy_bundle: PolicyBundle | None = None,
        ai_client: AiProviderClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.pii_detector = PiiDetector()
        self.normalizer = ConversationNormalizer(self.pii_detector)
        bundle = policy_bundle or load_policy_bundle(self.settings.default_policy_path)
        self.policy_engine = DeterministicPolicyEngine(bundle)
        self.ai_analyzer = ContextualAiAnalyzer(self.settings, client=ai_client)
        self.decision_engine = DecisionEngine()

    def update_policy_bundle(self, bundle: PolicyBundle) -> None:
        self.policy_engine = DeterministicPolicyEngine(bundle)

    def evaluate_request(
        self,
        request: ConversationIngestRequest,
        call_id: str | None = None,
    ) -> tuple[NormalizedConversation, DecisionResult]:
        started = time.perf_counter()
        conversation, pii_findings = self.normalizer.normalize(request, call_id=call_id)
        pii_detector_findings = self.pii_detector.to_detector_findings(pii_findings)
        policy_findings = self.policy_engine.evaluate(conversation)
        ai_outcome = self.ai_analyzer.analyze(conversation, [*pii_detector_findings, *policy_findings])
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

        decision = self.decision_engine.decide(
            conversation=conversation,
            policy_version=self.policy_engine.version,
            pii_findings=pii_findings,
            pii_detector_findings=pii_detector_findings,
            policy_findings=policy_findings,
            ai_outcome=ai_outcome,
            processing_latency_ms=elapsed_ms,
        )
        return conversation, decision
