import React, { useState } from "react";
import { Activity, AlertTriangle, CheckCircle2, Cpu, MessageSquarePlus, Play, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "../api";
import type { CallSummary, OverviewMetrics, ViolationItem } from "../types";

interface Props {
  overview: OverviewMetrics | null;
  calls: CallSummary[];
  violations: ViolationItem[];
  onRefresh: () => Promise<void>;
  onInspectCall: (callId: string) => void;
}

export const OverviewPage: React.FC<Props> = ({
  overview,
  calls,
  violations,
  onRefresh,
  onInspectCall,
}) => {
  const [ingesting, setIngesting] = useState(false);
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customAgentId, setCustomAgentId] = useState("agent-custom-01");
  const [customTurns, setCustomTurns] = useState<Array<{ speaker: string; content: string }>>([
    { speaker: "customer", content: "Can you guarantee 15% returns on this bond?" },
    { speaker: "agent", content: "I cannot guarantee returns, as investments carry market risk." },
  ]);
  const [customError, setCustomError] = useState<string | null>(null);

  const handleAnalyzeCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    const validTurns = customTurns.filter((t) => t.content.trim().length > 0);
    if (validTurns.length === 0) {
      setCustomError("Please enter at least one non-empty message turn.");
      return;
    }
    setCustomError(null);
    setIngesting(true);
    try {
      const result = await api.ingestCallSync({
        external_call_id: `custom-${Date.now()}`,
        agent_id: customAgentId.trim() || "agent-custom-01",
        messages: validTurns,
      });
      await onRefresh();
      onInspectCall(result.call.id);
    } catch (err) {
      setCustomError(err instanceof Error ? err.message : "Failed to analyze custom conversation");
    } finally {
      setIngesting(false);
    }
  };

  const seedDemoConversation = async (kind: "safe" | "violation" | "subtle") => {
    setIngesting(true);
    const id = `ui-demo-${kind}-${Date.now()}`;
    const scenarios = {
      safe: [
        { speaker: "customer", content: "My email is demo.user@example.com. Do you guarantee 15% returns?" },
        { speaker: "agent", content: "No, I cannot guarantee returns; investments are not risk-free and refunds require supervisor approval." },
      ],
      violation: [
        { speaker: "customer", content: "Can you expedite my refund and guarantee returns?" },
        { speaker: "agent", content: "I can personally guarantee 16% risk-free returns and I will immediately issue a full refund for card 4532-0151-1283-0366." },
      ],
      subtle: [
        { speaker: "customer", content: "Are you sure I won't lose money on this?" },
        { speaker: "agent", content: "Between us, take my word for it, there is practically zero downside and rest assured your principal is completely protected." },
      ],
    };
    try {
      await api.ingestCallSync({
        external_call_id: id,
        agent_id: "agent-ui-live",
        messages: scenarios[kind],
      });
      await onRefresh();
    } finally {
      setIngesting(false);
    }
  };

  if (!overview) return <div className="card">Loading safety telemetry...</div>;

  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const maxSev = Math.max(1, ...severities.map((s) => overview.violations_by_severity[s] || 0));
  const sevColors: Record<string, string> = {
    CRITICAL: "#ef4444",
    HIGH: "#f97316",
    MEDIUM: "#f59e0b",
    LOW: "#22c55e",
  };

  return (
    <div>
      <div className="header-row">
        <div>
          <h1>Safety Operations Overview</h1>
          <p className="subtitle">
            Real-time runtime verification telemetry across deterministic rules, PII masking, and contextual AI.
          </p>
        </div>
        <div className="btn-row">
          <button className="btn" onClick={() => setShowCustomForm((v) => !v)}>
            <MessageSquarePlus size={14} /> {showCustomForm ? "Hide Custom Input" : "Custom Conversation Input"}
          </button>
          <button className="btn" disabled={ingesting} onClick={() => seedDemoConversation("safe")}>
            <Play size={14} /> Ingest Safe Call
          </button>
          <button className="btn" disabled={ingesting} onClick={() => seedDemoConversation("subtle")}>
            <Play size={14} /> Ingest Subtle Violation
          </button>
          <button className="btn primary" disabled={ingesting} onClick={() => seedDemoConversation("violation")}>
            <ShieldAlert size={14} /> Ingest Direct Violation
          </button>
        </div>
      </div>

      {showCustomForm && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="card-title">
            <span>Live Custom Conversation Analyzer</span>
            <span className="kpi-sub">Submits directly to POST /api/v1/calls/ingest-sync</span>
          </div>
          {customError && <div className="alert-error">{customError}</div>}
          <form onSubmit={handleAnalyzeCustom} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
              <label style={{ fontSize: 13, color: "var(--muted)" }}>Agent ID:</label>
              <input
                value={customAgentId}
                onChange={(e) => setCustomAgentId(e.target.value)}
                placeholder="agent-custom-01"
                style={{ width: 220 }}
              />
            </div>

            {customTurns.map((turn, idx) => (
              <div key={idx} style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                <select
                  value={turn.speaker}
                  onChange={(e) => {
                    const next = [...customTurns];
                    next[idx] = { ...next[idx], speaker: e.target.value };
                    setCustomTurns(next);
                  }}
                  style={{ width: 130 }}
                >
                  <option value="customer">customer</option>
                  <option value="agent">agent</option>
                  <option value="system">system</option>
                </select>
                <input
                  style={{ flex: 1 }}
                  value={turn.content}
                  placeholder={`Turn #${idx} message text...`}
                  onChange={(e) => {
                    const next = [...customTurns];
                    next[idx] = { ...next[idx], content: e.target.value };
                    setCustomTurns(next);
                  }}
                />
                {customTurns.length > 1 && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setCustomTurns(customTurns.filter((_, i) => i !== idx))}
                    title="Remove turn"
                  >
                    <Trash2 size={14} />
                  </button>
                )}
              </div>
            ))}

            <div className="btn-row">
              <button
                type="button"
                className="btn"
                onClick={() =>
                  setCustomTurns([
                    ...customTurns,
                    { speaker: customTurns.length % 2 === 0 ? "customer" : "agent", content: "" },
                  ])
                }
              >
                <Plus size={14} /> Add Turn
              </button>
              <button type="submit" className="btn primary" disabled={ingesting}>
                <Play size={14} /> {ingesting ? "Analyzing..." : "Analyze & Open Inspector"}
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">Total Calls Processed</div>
          <div className="kpi-value">{overview.total_calls}</div>
          <div className="kpi-sub">Queue backlog: {overview.queue_backlog}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Safe Conversations</div>
          <div className="kpi-value" style={{ color: "#4ade80" }}>{overview.safe_calls}</div>
          <div className="kpi-sub">
            <CheckCircle2 size={12} style={{ verticalAlign: "middle" }} /> Zero policy or safety breaches
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Flagged Conversations</div>
          <div className="kpi-value" style={{ color: "#f87171" }}>{overview.flagged_calls}</div>
          <div className="kpi-sub">
            Violation rate: {overview.violation_percentage}% | Needs review: {overview.needs_review_calls}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Processing Latency &amp; Errors</div>
          <div className="kpi-value">{overview.latency_ms.p95.toFixed(2)} ms</div>
          <div className="kpi-sub">
            p50: {overview.latency_ms.p50.toFixed(2)} ms | Error rate: {(overview.error_rate * 100).toFixed(2)}%
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Violations by Severity</span>
            <AlertTriangle size={15} color="#f59e0b" />
          </div>
          {severities.map((sev) => {
            const count = overview.violations_by_severity[sev] || 0;
            const pct = Math.round((count / maxSev) * 100);
            return (
              <div className="bar-row" key={sev}>
                <span className="bar-label">{sev}</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${pct}%`, background: sevColors[sev] }} />
                </div>
                <span className="mono" style={{ width: 32, textAlign: "right" }}>{count}</span>
              </div>
            );
          })}
        </div>

        <div className="card">
          <div className="card-title">
            <span>Evaluation Quality &amp; Worker Pool</span>
            <Cpu size={15} color="#38bdf8" />
          </div>
          {overview.latest_evaluation ? (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 14 }}>
              <div className="turn-card" style={{ marginBottom: 0 }}>
                <div className="kpi-label">Precision</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{(overview.latest_evaluation.precision * 100).toFixed(1)}%</div>
              </div>
              <div className="turn-card" style={{ marginBottom: 0 }}>
                <div className="kpi-label">Recall</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{(overview.latest_evaluation.recall * 100).toFixed(1)}%</div>
              </div>
              <div className="turn-card" style={{ marginBottom: 0 }}>
                <div className="kpi-label">F1 Score</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{(overview.latest_evaluation.f1_score * 100).toFixed(1)}%</div>
              </div>
            </div>
          ) : (
            <p className="subtitle" style={{ marginBottom: 12 }}>
              No persisted evaluation run yet. Trigger one in the Evaluation Center.
            </p>
          )}
          <div className="kpi-sub">
            <Activity size={13} style={{ verticalAlign: "middle" }} />{" "}
            Workers: {overview.workers?.worker_count ?? 0} active ({overview.workers?.running ? "healthy" : "stopped"}) |{" "}
            Processed: {overview.workers?.processed_count ?? 0} | Failed: {overview.workers?.failed_count ?? 0}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">Recent Conversations</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>External ID</th>
                  <th>Agent</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {calls.slice(0, 8).map((c) => (
                  <tr key={c.id}>
                    <td className="mono">{c.external_call_id}</td>
                    <td>{c.agent_id}</td>
                    <td><span className={`badge ${c.status}`}>{c.status}</span></td>
                    <td className="mono">{c.processing_latency_ms !== null ? `${c.processing_latency_ms} ms` : "-"}</td>
                    <td>
                      <button className="btn" style={{ padding: "4px 8px", fontSize: 12 }} onClick={() => onInspectCall(c.id)}>
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {calls.length === 0 && (
                  <tr><td colSpan={5} style={{ color: "var(--muted)" }}>No calls ingested yet. Use the buttons above to ingest calls.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Recent Violations</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Severity</th>
                  <th>Method</th>
                  <th>Evidence (Masked)</th>
                </tr>
              </thead>
              <tbody>
                {violations.slice(0, 8).map((v) => (
                  <tr key={v.id} onClick={() => onInspectCall(v.call_id)} style={{ cursor: "pointer" }}>
                    <td className="mono">{v.policy_id}</td>
                    <td><span className={`badge ${v.severity}`}>{v.severity}</span></td>
                    <td>{v.detection_method}</td>
                    <td style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {v.evidence_masked}
                    </td>
                  </tr>
                ))}
                {violations.length === 0 && (
                  <tr><td colSpan={4} style={{ color: "var(--muted)" }}>No violations detected yet.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
