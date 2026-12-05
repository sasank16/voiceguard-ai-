import React, { useState } from "react";
import { Lock, Plus } from "lucide-react";
import { api } from "../api";
import type { PolicyVersion, Severity } from "../types";

interface Props {
  policies: PolicyVersion[];
  onRefresh: () => Promise<void>;
}

export const PoliciesPage: React.FC<Props> = ({ policies, onRefresh }) => {
  const [newVersion, setNewVersion] = useState("1.1.0");
  const [ruleId, setRuleId] = useState("POL-CUS-007");
  const [title, setTitle] = useState("Unauthorized Fee Waiver Promise");
  const [pattern, setPattern] = useState("\\b(?:waive|erase)\\s+all\\s+future\\s+fees\\b");
  const [severity, setSeverity] = useState<Severity>("HIGH");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const active = policies.find((p) => p.is_active) || policies[0];

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!active) return;
    setError(null);
    setSaving(true);
    try {
      const updatedRules = [
        ...active.rules,
        {
          policy_id: ruleId,
          title,
          category: "unauthorized_refund_promise",
          severity,
          speakers: ["agent"],
          patterns: [pattern],
          anti_patterns: ["\\bcannot\\s+(?:waive|erase)\\b"],
          recommended_action: "Escalate fee waiver request to supervisor.",
          description: "Published via Policy Management Center.",
          enabled: true,
        },
      ];
      await api.createPolicyVersion({
        bundle_id: active.bundle_id,
        version: newVersion,
        description: `Published immutable policy update ${newVersion}`,
        created_by: "dashboard-admin",
        rules: updatedRules,
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to publish policy version");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="header-row">
        <div>
          <h1>Policy Management</h1>
          <p className="subtitle">
            Immutable, versioned deterministic policy packs. Earlier decisions retain exact historical policy references.
          </p>
        </div>
      </div>

      {error && <div className="alert-error">{error}</div>}

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Version History</span>
            <Lock size={14} color="#38bdf8" />
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Status</th>
                  <th>Rules</th>
                  <th>Checksum</th>
                  <th>Author</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.id}>
                    <td className="mono">v{p.version}</td>
                    <td>
                      <span className={`badge ${p.is_active ? "SAFE" : "DISMISSED"}`}>
                        {p.is_active ? "ACTIVE" : "ARCHIVED"}
                      </span>
                    </td>
                    <td>{p.rules.length}</td>
                    <td className="mono">{p.checksum.slice(0, 12)}...</td>
                    <td>{p.created_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Publish New Immutable Policy Version</div>
          <form onSubmit={handlePublish} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <input value={newVersion} onChange={(e) => setNewVersion(e.target.value)} placeholder="Version e.g. 1.1.0" required />
              <input value={ruleId} onChange={(e) => setRuleId(e.target.value)} placeholder="Policy ID" required />
            </div>
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Rule title" required />
            <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="Regex pattern" className="mono" required />
            <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <button className="btn primary" type="submit" disabled={saving || !active}>
              <Plus size={14} /> {saving ? "Publishing..." : "Publish New Immutable Version"}
            </button>
          </form>
        </div>
      </div>

      {active && (
        <div className="card">
          <div className="card-title">Active Rules (v{active.version})</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy ID</th>
                  <th>Title</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Speakers</th>
                  <th>Patterns</th>
                </tr>
              </thead>
              <tbody>
                {active.rules.map((r) => (
                  <tr key={r.policy_id}>
                    <td className="mono">{r.policy_id}</td>
                    <td>{r.title}</td>
                    <td>{r.category}</td>
                    <td><span className={`badge ${r.severity}`}>{r.severity}</span></td>
                    <td className="mono">{r.speakers.join(", ")}</td>
                    <td className="mono">{r.patterns.length} rule(s), {r.anti_patterns.length} guard(s)</td>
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
