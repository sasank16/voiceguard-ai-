"""Layer 1: Configurable, speaker-aware deterministic policy engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from voiceguard.schemas import (
    DetectionMethod,
    DetectorFinding,
    NormalizedConversation,
    PolicyBundle,
    PolicyRuleDefinition,
    SpeakerRole,
)


@dataclass(frozen=True)
class _CompiledRule:
    definition: PolicyRuleDefinition
    patterns: tuple[re.Pattern[str], ...]
    anti_patterns: tuple[re.Pattern[str], ...]


def load_policy_bundle(path: Path) -> PolicyBundle:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return PolicyBundle.model_validate(raw)


class DeterministicPolicyEngine:
    """Evaluates normalized conversations against versioned declarative policy rules."""

    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle
        self._compiled: list[_CompiledRule] = []
        for rule in bundle.rules:
            if not rule.enabled:
                continue
            compiled_patterns = tuple(re.compile(p, re.IGNORECASE) for p in rule.patterns)
            compiled_anti = tuple(re.compile(ap, re.IGNORECASE) for ap in rule.anti_patterns)
            self._compiled.append(
                _CompiledRule(
                    definition=rule,
                    patterns=compiled_patterns,
                    anti_patterns=compiled_anti,
                )
            )

    @property
    def version(self) -> str:
        return self.bundle.version

    def evaluate(self, conversation: NormalizedConversation) -> list[DetectorFinding]:
        findings: list[DetectorFinding] = []
        for msg in conversation.messages:
            # Evaluate against masked_content so evidence is always PII-safe
            text = msg.masked_content
            for compiled in self._compiled:
                if msg.speaker not in compiled.definition.speakers:
                    continue
                match_obj = self._match_rule(text, compiled)
                if match_obj is None:
                    continue
                evidence = self._extract_sentence_evidence(text, match_obj.start(), match_obj.end())
                findings.append(
                    DetectorFinding(
                        detector_type=DetectionMethod.DETERMINISTIC_POLICY,
                        analyzer_mode="deterministic",
                        policy_id=compiled.definition.policy_id,
                        category=compiled.definition.category,
                        severity=compiled.definition.severity,
                        turn_index=msg.turn_index,
                        evidence_masked=evidence,
                        explanation=(
                            f"Rule {compiled.definition.policy_id} ({compiled.definition.title}) triggered on "
                            f"{msg.speaker.value} turn {msg.turn_index}."
                        ),
                        confidence=0.97,
                        recommended_action=compiled.definition.recommended_action,
                        grounded=True,
                    )
                )
        return findings

    @staticmethod
    def _match_rule(text: str, compiled: _CompiledRule) -> re.Match[str] | None:
        for pattern in compiled.patterns:
            match = pattern.search(text)
            if not match:
                continue
            # Check anti-patterns in a local window around the match to avoid false positives on disclaimers
            win_start = max(0, match.start() - 60)
            win_end = min(len(text), match.end() + 60)
            window = text[win_start:win_end]
            if any(ap.search(window) for ap in compiled.anti_patterns):
                continue
            return match
        return None

    @staticmethod
    def _extract_sentence_evidence(text: str, start: int, end: int) -> str:
        # Expand to sentence boundaries when reasonable, bounded to 280 chars
        left = text.rfind(".", 0, start)
        right = text.find(".", end)
        s_idx = 0 if left == -1 else left + 1
        e_idx = len(text) if right == -1 else right + 1
        snippet = text[s_idx:e_idx].strip()
        if len(snippet) > 280:
            snippet = text[max(0, start - 60) : min(len(text), end + 120)].strip()
        return snippet
