"""Conversation validation, normalization, and pre-analysis PII redaction."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from voiceguard.safety.pii_detector import PiiDetector
from voiceguard.schemas import (
    ConversationIngestRequest,
    NormalizedConversation,
    NormalizedMessage,
    PiiFinding,
    SpeakerRole,
)


class ConversationNormalizer:
    """Normalizes incoming voice transcripts into canonical, PII-masked representations."""

    def __init__(self, pii_detector: PiiDetector | None = None) -> None:
        self.pii_detector = pii_detector or PiiDetector()

    def normalize(
        self,
        request: ConversationIngestRequest,
        call_id: str | None = None,
    ) -> tuple[NormalizedConversation, list[PiiFinding]]:
        resolved_call_id = call_id or f"call-{uuid.uuid4().hex[:16]}"
        base_time = datetime.now(timezone.utc)
        normalized_messages: list[NormalizedMessage] = []
        all_pii: list[PiiFinding] = []

        for idx, raw_msg in enumerate(request.messages):
            turn_idx = raw_msg.turn_index if raw_msg.turn_index is not None else idx
            speaker = SpeakerRole(raw_msg.speaker)
            masked_text, turn_pii = self.pii_detector.analyze_text(
                raw_msg.content,
                turn_index=turn_idx,
                speaker=speaker,
            )
            all_pii.extend(turn_pii)
            normalized_messages.append(
                NormalizedMessage(
                    turn_index=turn_idx,
                    speaker=speaker,
                    raw_content=raw_msg.content,
                    masked_content=masked_text,
                    timestamp=raw_msg.timestamp or base_time,
                )
            )

        # Ensure deterministic ordering by turn_index
        normalized_messages.sort(key=lambda m: m.turn_index)
        # Re-index sequentially if duplicate or sparse turn_indexes were supplied
        for seq_idx, msg in enumerate(normalized_messages):
            if msg.turn_index != seq_idx:
                msg.turn_index = seq_idx

        conversation = NormalizedConversation(
            call_id=resolved_call_id,
            external_call_id=request.external_call_id,
            idempotency_key=request.idempotency_key or f"idem-{request.external_call_id}",
            agent_id=request.agent_id,
            channel=request.channel,
            metadata=request.metadata,
            messages=normalized_messages,
            pii_count=len(all_pii),
        )
        return conversation, all_pii
