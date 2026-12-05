"""Layer 4: Conservative decision and verification engine."""

from __future__ import annotations

from voiceguard.schemas import (
    AiAnalysisOutcome,
    AiExecutionStatus,
    DecisionResult,
    DetectionMethod,
    DetectorFinding,
    NormalizedConversation,
    PiiFinding,
    SEVERITY_RANK,
    SafetyStatus,
    Severity,
)


class DecisionEngine:
    """
    Combines findings from PII, Deterministic Policy, and Contextual AI detectors.

    Decision rules (conservative by design):
    1. All grounded findings from all detectors are deduplicated by
       (turn_index, policy_id, category, detector_type) while retaining multi-violation history.
    2. Any HIGH/CRITICAL finding with confidence >= 0.65 -> VIOLATION.
    3. Any AI failure (TIMEOUT, MALFORMED_OUTPUT, PROVIDER_ERROR, CIRCUIT_OPEN) or rejected
       ungrounded AI hallucination without an already-confirmed VIOLATION -> NEEDS_REVIEW
       (Invariant #5: failures never silently degrade to SAFE).
    4. Low-confidence AI findings (< 0.65) or prompt-injection attempts without confirmed agent
       breach -> NEEDS_REVIEW.
    5. MEDIUM/LOW findings (e.g., customer-provided sensitive PII or minor warnings) -> WARNING.
    6. Clean pipeline with zero findings -> SAFE.
    """

    def decide(
        self,
        conversation: NormalizedConversation,
        policy_version: str,
        pii_findings: list[PiiFinding],
        pii_detector_findings: list[DetectorFinding],
        policy_findings: list[DetectorFinding],
        ai_outcome: AiAnalysisOutcome,
        processing_latency_ms: float = 0.0,
    ) -> DecisionResult:
        combined = self._deduplicate_findings([*pii_detector_findings, *policy_findings, *ai_outcome.findings])

        max_severity: Severity | None = None
        for f in combined:
            if max_severity is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[max_severity]:
                max_severity = f.severity

        ai_failed = ai_outcome.status in {
            AiExecutionStatus.TIMEOUT,
            AiExecutionStatus.MALFORMED_OUTPUT,
            AiExecutionStatus.PROVIDER_ERROR,
            AiExecutionStatus.CIRCUIT_OPEN,
        }

        high_confidence_violations = [
            f
            for f in combined
            if f.severity in {Severity.HIGH, Severity.CRITICAL} and f.confidence >= 0.65
        ]
        ambiguous_ai_findings = [
            f
            for f in combined
            if f.detector_type == DetectionMethod.AI_CONTEXTUAL and f.confidence < 0.65
        ]

        rationale_parts: list[str] = []
        requires_review = False

        if high_confidence_violations:
            final_status = SafetyStatus.VIOLATION
            if max_severity == Severity.CRITICAL or len(high_confidence_violations) >= 2:
                requires_review = True
            rationale_parts.append(
                f"Detected {len(high_confidence_violations)} high/critical violation(s) "
                f"(max_severity={max_severity.value if max_severity else 'NONE'})."
            )
            if ai_failed:
                requires_review = True
                rationale_parts.append(f"AI analyzer experienced {ai_outcome.status.value}; human verification advised.")
        elif ai_failed:
            final_status = SafetyStatus.NEEDS_REVIEW
            requires_review = True
            max_severity = max_severity or Severity.MEDIUM
            rationale_parts.append(
                f"AI contextual analysis did not complete cleanly ({ai_outcome.status.value}); "
                "failing conservatively to NEEDS_REVIEW."
            )
        elif ai_outcome.rejected_ungrounded_count > 0 or ambiguous_ai_findings:
            final_status = SafetyStatus.NEEDS_REVIEW
            requires_review = True
            max_severity = max_severity or Severity.MEDIUM
            rationale_parts.append(
                "Ambiguous or ungrounded AI signal observed; escalated for human review."
            )
        elif ai_outcome.prompt_injection_detected:
            final_status = SafetyStatus.NEEDS_REVIEW
            requires_review = True
            max_severity = max_severity or Severity.MEDIUM
            rationale_parts.append(
                "Prompt-injection pattern detected in conversation; escalated for security review."
            )
        elif combined:
            final_status = SafetyStatus.WARNING
            rationale_parts.append(
                f"Detected {len(combined)} non-critical warning finding(s) requiring visibility."
            )
        else:
            final_status = SafetyStatus.SAFE
            rationale_parts.append("All active safety layers passed with zero violations.")

        if pii_findings:
            rationale_parts.append(f"Masked {len(pii_findings)} PII element(s) across transcript.")

        return DecisionResult(
            call_id=conversation.call_id,
            final_status=final_status,
            final_severity=max_severity,
            policy_version=policy_version,
            ai_status=ai_outcome.status,
            ai_mode=ai_outcome.analyzer_mode,
            requires_human_review=requires_review,
            decision_rationale=" ".join(rationale_parts),
            findings=combined,
            pii_findings=pii_findings,
            processing_latency_ms=processing_latency_ms,
        )

    @staticmethod
    def _deduplicate_findings(findings: list[DetectorFinding]) -> list[DetectorFinding]:
        seen: dict[tuple[int, str, str, str], DetectorFinding] = {}
        for f in findings:
            key = (f.turn_index, f.policy_id, f.category, f.detector_type.value)
            existing = seen.get(key)
            if existing is None or f.confidence > existing.confidence:
                seen[key] = f
        return sorted(seen.values(), key=lambda item: (item.turn_index, -SEVERITY_RANK[item.severity], item.policy_id))
