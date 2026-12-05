import React, { useState } from "react";
import { Play } from "lucide-react";
import { api } from "../api";
import type { EvaluationRun } from "../types";

interface Props {
  evaluations: EvaluationRun[];
  onRefresh: () => Promise<void>;
}

export const EvaluationsPage: React.FC<Props> = ({ evaluations, onRefresh }) => {
  const [running, setRunning] = useState(false);

  const runConfig = async (label: string, escalationMode: string) => {
    setRunning(true);
    try {
      await api.runEvaluation(label, escalationMode);
      await onRefresh();
    } finally {
      setRunning(false);
    }
  };

  const latest = evaluations[0];

  return (
    <div>
      <div className="header-row">
        <div>
          <h1>Evaluation &amp; Performance Center</h1>
          <p className="subtitle">
            Measured ground-truth adversarial evaluations comparing detector configurations (non-simulated).
          </p>
        </div>
        <div className="btn-row">
          <button className="btn" disabled={running} onClick={() => runConfig("deterministic_only", "never")}>
            <Play size={14} /> Run Deterministic Only
          </button>
          <button className="btn primary" disabled={running} onClick={() => runConfig("tiered_hybrid_selective", "selective")}>
            <Play size={14} /> Run Tiered Hybrid
          </button>
          <button className="btn" disabled={running} onClick={() => runConfig("full_ai_always", "always")}>
            <Play size={14} /> Run Full AI Always
          </button>
        </div>
      </div>

      {latest && (
        <div className="grid-4">
          <div className="card">
            <div className="kpi-label">Latest Run Precision</div>
            <div className="kpi-value">{(latest.precision * 100).toFixed(1)}%</div>
            <div className="kpi-sub">FPR: {(latest.false_positive_rate * 100).toFixed(1)}%</div>
          </div>
          <div className="card">
            <div className="kpi-label">Recall / F1 Score</div>
            <div className="kpi-value">{(latest.recall * 100).toFixed(1)}% / {(latest.f1_score * 100).toFixed(1)}%</div>
            <div className="kpi-sub">Missed violation rate: {(latest.missed_violation_rate * 100).toFixed(1)}%</div>
          </div>
          <div className="card">
            <div className="kpi-label">Confusion Matrix (N={latest.total_conversations})</div>
            <div className="kpi-value" style={{ fontSize: 18 }}>
              TP {latest.true_positives} | FP {latest.false_positives} | TN {latest.true_negatives} | FN {latest.false_negatives}
            </div>
            <div className="kpi-sub">Data provenance: {latest.is_simulated ? "SIMULATED" : "MEASURED GROUND-TRUTH"}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Throughput &amp; p95 Latency</div>
            <div className="kpi-value">{latest.throughput_cps.toFixed(1)} cps</div>
            <div className="kpi-sub">p50: {latest.p50_latency_ms} ms | p95: {latest.p95_latency_ms} ms</div>
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title">Detector Configuration Comparison Runs</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Config Label</th>
                <th>Analyzer Mode</th>
                <th>N</th>
                <th>TP / FP / TN / FN</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1</th>
                <th>p95 Latency</th>
                <th>Throughput</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {evaluations.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.config_label}</td>
                  <td className="mono">{e.analyzer_mode}</td>
                  <td>{e.total_conversations}</td>
                  <td className="mono">{e.true_positives}/{e.false_positives}/{e.true_negatives}/{e.false_negatives}</td>
                  <td>{(e.precision * 100).toFixed(1)}%</td>
                  <td>{(e.recall * 100).toFixed(1)}%</td>
                  <td><strong>{(e.f1_score * 100).toFixed(1)}%</strong></td>
                  <td className="mono">{e.p95_latency_ms} ms</td>
                  <td className="mono">{e.throughput_cps.toFixed(1)} cps</td>
                  <td>
                    <span className={`badge ${e.is_simulated ? "WARNING" : "SAFE"}`}>
                      {e.is_simulated ? "SIMULATED" : "MEASURED"}
                    </span>
                  </td>
                </tr>
              ))}
              {evaluations.length === 0 && (
                <tr><td colSpan={10} style={{ color: "var(--muted)" }}>Click one of the Run buttons above to execute a real adversarial evaluation.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {latest?.details?.by_category && (
        <div className="card">
          <div className="card-title">Category Breakdown ({latest.config_label})</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Category</th>
                  <th>TP</th>
                  <th>FP</th>
                  <th>TN</th>
                  <th>FN</th>
                  <th>Precision</th>
                  <th>Recall</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(latest.details.by_category).map(([cat, m]) => (
                  <tr key={cat}>
                    <td className="mono">{cat}</td>
                    <td>{m.tp}</td>
                    <td>{m.fp}</td>
                    <td>{m.tn}</td>
                    <td>{m.fn}</td>
                    <td>{(m.precision * 100).toFixed(1)}%</td>
                    <td>{(m.recall * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
