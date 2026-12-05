import React, { useMemo, useState } from "react";
import { Check, ExternalLink, Search, X } from "lucide-react";
import { api } from "../api";
import type { ReviewStatus, ViolationItem } from "../types";

interface Props {
  violations: ViolationItem[];
  onRefresh: () => Promise<void>;
  onInspectCall: (callId: string) => void;
}

export const ViolationsPage: React.FC<Props> = ({ violations, onRefresh, onInspectCall }) => {
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [agent, setAgent] = useState("");
  const [policy, setPolicy] = useState("");
  const [reviewStatus, setReviewStatus] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<ViolationItem | null>(null);
  const [notes, setNotes] = useState("");

  const filtered = useMemo(() => {
    return violations.filter((v) => {
      if (severity && v.severity !== severity) return false;
      if (category && v.category !== category) return false;
      if (agent && !v.agent_id.toLowerCase().includes(agent.toLowerCase())) return false;
      if (policy && !v.policy_id.toLowerCase().includes(policy.toLowerCase())) return false;
      if (reviewStatus && v.review_status !== reviewStatus) return false;
      if (dateFrom && v.created_at.slice(0, 10) < dateFrom) return false;
      if (search) {
        const q = search.toLowerCase();
        const hay = `${v.call_id} ${v.external_call_id} ${v.evidence_masked} ${v.explanation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [violations, severity, category, agent, policy, reviewStatus, dateFrom, search]);

  const categories = Array.from(new Set(violations.map((v) => v.category)));

  const handleReview = async (status: ReviewStatus) => {
    if (!selected) return;
    await api.reviewViolation(selected.id, status, notes || undefined);
    setSelected({ ...selected, review_status: status, reviewer_notes: notes || selected.reviewer_notes });
    setNotes("");
    await onRefresh();
  };

  return (
    <div>
      <div className="header-row">
        <div>
          <h1>Violation Center</h1>
          <p className="subtitle">Search, filter, audit evidence, and adjudicate detected policy or PII breaches.</p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="filter-bar">
          <div style={{ position: "relative", flex: "1 1 220px" }}>
            <Search size={14} style={{ position: "absolute", left: 10, top: 11, color: "var(--muted)" }} />
            <input
              style={{ width: "100%", paddingLeft: 30 }}
              placeholder="Search call ID, evidence, or explanation..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All Categories</option>
            {categories.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <input placeholder="Filter agent..." value={agent} onChange={(e) => setAgent(e.target.value)} />
          <input placeholder="Policy ID..." value={policy} onChange={(e) => setPolicy(e.target.value)} />
          <input type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
          <select value={reviewStatus} onChange={(e) => setReviewStatus(e.target.value)}>
            <option value="">All Review States</option>
            <option value="PENDING">PENDING</option>
            <option value="CONFIRMED">CONFIRMED</option>
            <option value="DISMISSED">DISMISSED</option>
            <option value="ESCALATED">ESCALATED</option>
          </select>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Call ID</th>
                <th>Policy</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Method</th>
                <th>Confidence</th>
                <th>Review</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((v) => (
                <tr
                  key={v.id}
                  onClick={() => setSelected(v)}
                  style={{ cursor: "pointer", background: selected?.id === v.id ? "rgba(56,189,248,0.08)" : undefined }}
                >
                  <td className="mono">{v.external_call_id}</td>
                  <td className="mono">{v.policy_id} (v{v.policy_version})</td>
                  <td>{v.category}</td>
                  <td><span className={`badge ${v.severity}`}>{v.severity}</span></td>
                  <td>{v.detection_method}</td>
                  <td className="mono">{(v.confidence * 100).toFixed(0)}%</td>
                  <td><span className={`badge ${v.review_status}`}>{v.review_status}</span></td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td colSpan={7} style={{ color: "var(--muted)" }}>No matching violations found.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected && (
        <div className="card">
          <div className="card-title">
            <span>Violation Detail — #{selected.id} ({selected.policy_id})</span>
            <button className="btn" onClick={() => setSelected(null)}><X size={14} /> Close</button>
          </div>
          <div className="grid-2">
            <div>
              <p><strong>Conversation ID:</strong> <span className="mono">{selected.call_id}</span></p>
              <p><strong>Agent ID:</strong> {selected.agent_id}</p>
              <p><strong>Violation Type:</strong> {selected.category}</p>
              <p><strong>Severity:</strong> <span className={`badge ${selected.severity}`}>{selected.severity}</span></p>
              <p><strong>Policy Version:</strong> <span className="mono">v{selected.policy_version}</span></p>
              <p><strong>Detection Method:</strong> {selected.detection_method} (Confidence {(selected.confidence * 100).toFixed(1)}%)</p>
              <p><strong>Timestamp:</strong> <span className="mono">{selected.created_at}</span></p>
            </div>
            <div>
              <p><strong>Evidence (Turn {selected.turn_index}, PII-Masked):</strong></p>
              <div className="turn-card flagged mono">{selected.evidence_masked}</div>
              <p><strong>Explanation:</strong> {selected.explanation}</p>
              <p><strong>Recommended Action:</strong> {selected.recommended_action}</p>
            </div>
          </div>
          <div className="filter-bar" style={{ marginTop: 12, marginBottom: 0 }}>
            <input
              style={{ flex: 1 }}
              placeholder="Reviewer note (optional)..."
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
            <button className="btn primary" onClick={() => handleReview("CONFIRMED")}><Check size={14} /> Confirm</button>
            <button className="btn" onClick={() => handleReview("ESCALATED")}>Escalate</button>
            <button className="btn" onClick={() => handleReview("DISMISSED")}>Dismiss</button>
            <button className="btn" onClick={() => onInspectCall(selected.call_id)}>
              <ExternalLink size={14} /> Open in Inspector
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
