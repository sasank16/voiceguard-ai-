import React, { useEffect, useState } from "react";
import { Eye, EyeOff, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { CallDetail, CallSummary } from "../types";

interface Props {
  calls: CallSummary[];
  selectedCallId: string | null;
  onSelectCall: (callId: string) => void;
}

export const InspectorPage: React.FC<Props> = ({ calls, selectedCallId, onSelectCall }) => {
  const [detail, setDetail] = useState<CallDetail | null>(null);
  const [highlightRedactions, setHighlightRedactions] = useState(true);

  useEffect(() => {
    const target = selectedCallId || calls[0]?.id;
    if (!target) return;
    api.getCallDetail(target).then(setDetail).catch(() => setDetail(null));
  }, [selectedCallId, calls]);

  const renderMessageText = (text: string) => {
    if (!highlightRedactions) return text;
    const parts = text.split(/(\[REDACTED_[A-Z0-9_*-]+\])/g);
    return parts.map((part, idx) =>
      part.startsWith("[REDACTED_") ? (
        <span key={idx} className="pii-chip">{part}</span>
      ) : (
        <React.Fragment key={idx}>{part}</React.Fragment>
      )
    );
  };

  return (
    <div>
      <div className="header-row">
        <div>
          <h1>Conversation Inspector</h1>
          <p className="subtitle">
            Turn-by-turn audit timeline with violation highlights, grounded evidence, and storage-level PII redaction.
          </p>
        </div>
        <div className="btn-row">
          <select
            value={detail?.call.id || selectedCallId || ""}
            onChange={(e) => onSelectCall(e.target.value)}
          >
            {calls.map((c) => (
              <option key={c.id} value={c.id}>
                {c.external_call_id} ({c.status})
              </option>
            ))}
          </select>
          <button className="btn" onClick={() => setHighlightRedactions((v) => !v)}>
            {highlightRedactions ? <Eye size={14} /> : <EyeOff size={14} />}
            {highlightRedactions ? "PII Mask Highlighting: ON" : "PII Mask Highlighting: OFF"}
          </button>
        </div>
      </div>

      {!detail ? (
        <div className="card">Select or ingest a conversation to inspect its transcript and safety findings.</div>
      ) : (
        <>
          <div className="card" style={{ marginBottom: 16 }}>
            <div className="card-title">
              <span>
                Call <span className="mono">{detail.call.external_call_id}</span> ({detail.call.agent_id})
              </span>
              <span className={`badge ${detail.call.status}`}>{detail.call.status}</span>
            </div>
            <div className="kpi-sub">
              Policy Version: <span className="mono">v{detail.decision?.policy_version ?? "-"}</span> |{" "}
              AI Analyzer: <span className="mono">{detail.decision?.ai_mode ?? "none"}</span> ({detail.decision?.ai_status ?? "-"}) |{" "}
              PII Masked: {detail.call.pii_count} | Latency: {detail.decision?.processing_latency_ms ?? 0} ms
            </div>
            <p style={{ marginBottom: 0, marginTop: 8, fontSize: 13.5 }}>
              <strong>Decision Rationale:</strong> {detail.decision?.decision_rationale ?? "Pending worker analysis"}
            </p>
          </div>

          <div className="card" style={{ marginBottom: 16 }}>
            <div className="card-title">
              <span>Transcript Timeline (Sensitive Data Masked by Default)</span>
              <ShieldCheck size={15} color="#4ade80" />
            </div>
            {detail.messages.map((m) => {
              const turnFindings = detail.findings.filter((f) => f.turn_index === m.turn_index);
              const isFlagged = turnFindings.length > 0;
              return (
                <div key={m.turn_index} className={`turn-card ${isFlagged ? "flagged" : ""}`}>
                  <div className="turn-header">
                    <span>
                      <strong>Turn #{m.turn_index}</strong> —{" "}
                      <span style={{ color: m.speaker === "agent" ? "#38bdf8" : "#cbd5e1", textTransform: "uppercase" }}>
                        {m.speaker}
                      </span>
                    </span>
                    <span className="mono">SHA-256: {m.raw_sha256.slice(0, 12)}...</span>
                  </div>
                  <div style={{ fontSize: 14 }}>{renderMessageText(m.masked_content)}</div>
                  {turnFindings.map((f) => (
                    <div
                      key={f.id}
                      style={{
                        marginTop: 8,
                        paddingTop: 8,
                        borderTop: "1px dashed rgba(239,68,68,0.4)",
                        fontSize: 12.5,
                      }}
                    >
                      <span className={`badge ${f.severity}`} style={{ marginRight: 8 }}>{f.severity}</span>
                      <span className="mono" style={{ marginRight: 8 }}>{f.policy_id}</span>
                      <span>{f.explanation}</span>
                      <div className="mono" style={{ color: "#fca5a5", marginTop: 4 }}>
                        Evidence: "{f.evidence_masked}" ({f.detector_type}, conf={(f.confidence * 100).toFixed(0)}%, grounded={String(f.grounded)})
                      </div>
                    </div>
                  ))}
                </div>
              );
            })}
          </div>

          <div className="card">
            <div className="card-title">Immutable Audit Trail</div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Action</th>
                    <th>Actor</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.audit_logs.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.created_at}</td>
                      <td className="mono">{a.action}</td>
                      <td>{a.actor}</td>
                      <td className="mono">{JSON.stringify(a.details)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
