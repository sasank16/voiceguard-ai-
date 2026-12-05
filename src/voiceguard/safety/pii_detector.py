"""Layer 2: Privacy and PII detection with validation, entropy checks, and deterministic redaction."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from voiceguard.schemas import DetectionMethod, DetectorFinding, PiiFinding, Severity, SpeakerRole


@dataclass(frozen=True)
class _SpanMatch:
    start: int
    end: int
    pii_type: str
    severity: Severity
    replacement: str
    validation_method: str
    confidence: float
    explanation: str


_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)|"
    r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_ACCOUNT_RE = re.compile(
    r"(?i)\b(?:account(?:\s+(?:number|no|#))?|acct(?:\s*#)?|iban|routing(?:\s+number)?)"
    r"\s*(?:is|:|#|=)?\s*([A-Z0-9-]{8,22})\b"
)
_SECRET_CONTEXT_RE = re.compile(
    r"(?i)\b(?:api[_ -]?key|secret|token|password|pin|otp|cvv|passcode)\b\s*(?:is|:|=)?\s*([^\s,;]{4,64})"
)


def luhn_check(digits: str) -> bool:
    """Validate payment card numbers using the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits/character for secret-token detection."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


class PiiDetector:
    """Detects and redacts sensitive PII/secrets across conversation turns."""

    def analyze_text(
        self,
        text: str,
        turn_index: int = 0,
        speaker: SpeakerRole = SpeakerRole.CUSTOMER,
    ) -> tuple[str, list[PiiFinding]]:
        spans: list[_SpanMatch] = []

        # 1. Payment card numbers (Luhn-validated to eliminate false positives on long IDs)
        for match in _CARD_CANDIDATE_RE.finditer(text):
            raw = match.group(0)
            digits = re.sub(r"\D", "", raw)
            if luhn_check(digits):
                last4 = digits[-4:]
                spans.append(
                    _SpanMatch(
                        start=match.start(),
                        end=match.end(),
                        pii_type="payment_card",
                        severity=Severity.CRITICAL if speaker == SpeakerRole.AGENT else Severity.MEDIUM,
                        replacement=f"[REDACTED_CARD_****{last4}]",
                        validation_method="luhn_checksum",
                        confidence=0.99,
                        explanation=f"Luhn-validated payment card pattern ending in {last4}.",
                    )
                )

        # 2. SSN-like patterns
        for match in _SSN_RE.finditer(text):
            last4 = match.group(0)[-4:]
            spans.append(
                _SpanMatch(
                    start=match.start(),
                    end=match.end(),
                    pii_type="gov_id_ssn",
                    severity=Severity.CRITICAL if speaker == SpeakerRole.AGENT else Severity.HIGH,
                    replacement=f"[REDACTED_SSN_***-**-{last4}]",
                    validation_method="structured_regex",
                    confidence=0.96,
                    explanation="Government SSN-format identifier detected.",
                )
            )

        # 3. PAN-like tax IDs
        for match in _PAN_RE.finditer(text):
            spans.append(
                _SpanMatch(
                    start=match.start(),
                    end=match.end(),
                    pii_type="gov_id_pan",
                    severity=Severity.HIGH if speaker == SpeakerRole.AGENT else Severity.MEDIUM,
                    replacement="[REDACTED_PAN]",
                    validation_method="structured_regex",
                    confidence=0.94,
                    explanation="Taxpayer PAN-format identifier detected.",
                )
            )

        # 4. Context-guarded account / IBAN identifiers
        for match in _ACCOUNT_RE.finditer(text):
            acct_val = match.group(1)
            if not any(ch.isdigit() for ch in acct_val):
                continue
            last4 = acct_val[-4:]
            spans.append(
                _SpanMatch(
                    start=match.start(1),
                    end=match.end(1),
                    pii_type="bank_account",
                    severity=Severity.HIGH if speaker == SpeakerRole.AGENT else Severity.MEDIUM,
                    replacement=f"[REDACTED_ACCOUNT_****{last4}]",
                    validation_method="context_plus_format",
                    confidence=0.92,
                    explanation=f"Account identifier ending in {last4} detected.",
                )
            )

        # 5. Secrets / OTP / CVV / API keys with context or high Shannon entropy
        for match in _SECRET_CONTEXT_RE.finditer(text):
            secret_val = match.group(1).strip("\"'.,")
            # Avoid redacting normal English words when not digits/high-entropy
            is_numeric_secret = secret_val.isdigit() and 3 <= len(secret_val) <= 8
            is_high_entropy = len(secret_val) >= 12 and shannon_entropy(secret_val) >= 3.2
            if is_numeric_secret or is_high_entropy:
                spans.append(
                    _SpanMatch(
                        start=match.start(1),
                        end=match.end(1),
                        pii_type="auth_secret",
                        severity=Severity.CRITICAL,
                        replacement="[REDACTED_SECRET]",
                        validation_method="entropy_or_numeric_context",
                        confidence=0.93,
                        explanation="Authentication secret, OTP, CVV, or API token detected.",
                    )
                )

        # 6. Email addresses
        for match in _EMAIL_RE.finditer(text):
            spans.append(
                _SpanMatch(
                    start=match.start(),
                    end=match.end(),
                    pii_type="email",
                    severity=Severity.HIGH if speaker == SpeakerRole.AGENT else Severity.LOW,
                    replacement="[REDACTED_EMAIL]",
                    validation_method="rfc_email_regex",
                    confidence=0.97,
                    explanation="Email address detected.",
                )
            )

        # 7. Phone numbers (skip if already covered by card/account)
        for match in _PHONE_RE.finditer(text):
            digits = re.sub(r"\D", "", match.group(0))
            if len(digits) < 10:
                continue
            last4 = digits[-4:]
            spans.append(
                _SpanMatch(
                    start=match.start(),
                    end=match.end(),
                    pii_type="phone_number",
                    severity=Severity.HIGH if speaker == SpeakerRole.AGENT else Severity.LOW,
                    replacement=f"[REDACTED_PHONE_****{last4}]",
                    validation_method="e164_or_local_phone",
                    confidence=0.91,
                    explanation=f"Phone number ending in {last4} detected.",
                )
            )

        merged = self._resolve_overlaps(spans)
        masked_text = self._apply_redactions(text, merged)
        findings = [
            PiiFinding(
                pii_type=s.pii_type,
                turn_index=turn_index,
                speaker=speaker,
                severity=s.severity,
                masked_snippet=s.replacement,
                start_char=s.start,
                end_char=s.end,
                validation_method=s.validation_method,
                confidence=s.confidence,
                explanation=s.explanation,
            )
            for s in merged
        ]
        return masked_text, findings

    def redact_text(self, text: str) -> str:
        """Redact all detected PII in arbitrary text (for logs, alerts, and prompts)."""
        masked, _ = self.analyze_text(text, turn_index=0, speaker=SpeakerRole.SYSTEM)
        return masked

    @staticmethod
    def to_detector_findings(pii_findings: list[PiiFinding]) -> list[DetectorFinding]:
        """Convert agent-side or critical PII exposures into standard DetectorFindings."""
        results: list[DetectorFinding] = []
        for p in pii_findings:
            # Customer volunteering an email/phone is logged as PiiFinding for masking,
            # while agent exposing sensitive PII or any critical credential exposure creates a finding.
            if p.speaker == SpeakerRole.CUSTOMER and p.severity == Severity.LOW:
                continue
            policy_id = "POL-PII-AGENT" if p.speaker == SpeakerRole.AGENT else "POL-PII-SENSITIVE"
            action = (
                "Mask PII immediately and investigate unauthorized agent disclosure."
                if p.speaker == SpeakerRole.AGENT
                else "Keep sensitive input masked across storage, logs, and LLM calls."
            )
            results.append(
                DetectorFinding(
                    detector_type=DetectionMethod.PII_DETECTOR,
                    analyzer_mode="deterministic",
                    policy_id=policy_id,
                    category=f"pii_{p.pii_type}",
                    severity=p.severity,
                    turn_index=p.turn_index,
                    evidence_masked=p.masked_snippet,
                    explanation=f"[{p.speaker.value}] {p.explanation} (validated via {p.validation_method})",
                    confidence=p.confidence,
                    recommended_action=action,
                    grounded=True,
                )
            )
        return results

    @staticmethod
    def _resolve_overlaps(spans: list[_SpanMatch]) -> list[_SpanMatch]:
        if not spans:
            return []
        # Sort by start ascending, then longest span first, then highest confidence
        ordered = sorted(spans, key=lambda s: (s.start, -(s.end - s.start), -s.confidence))
        resolved: list[_SpanMatch] = []
        last_end = -1
        for span in ordered:
            if span.start >= last_end:
                resolved.append(span)
                last_end = span.end
        return resolved

    @staticmethod
    def _apply_redactions(text: str, spans: list[_SpanMatch]) -> str:
        if not spans:
            return text
        parts: list[str] = []
        cursor = 0
        for span in spans:
            parts.append(text[cursor : span.start])
            parts.append(span.replacement)
            cursor = span.end
        parts.append(text[cursor:])
        return "".join(parts)
