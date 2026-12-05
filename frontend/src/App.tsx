import React, { useCallback, useEffect, useState } from "react";
import { BarChart3, FileSearch, LayoutDashboard, RefreshCw, ScrollText, Shield, ShieldAlert } from "lucide-react";
import { api } from "./api";
import { EvaluationsPage } from "./pages/EvaluationsPage";
import { InspectorPage } from "./pages/InspectorPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { ViolationsPage } from "./pages/ViolationsPage";
import type { CallSummary, EvaluationRun, OverviewMetrics, PolicyVersion, ViolationItem } from "./types";

type Tab = "overview" | "violations" | "inspector" | "policies" | "evaluations";

export const App: React.FC = () => {
  const [tab, setTab] = useState<Tab>("overview");
  const [overview, setOverview] = useState<OverviewMetrics | null>(null);
  const [calls, setCalls] = useState<CallSummary[]>([]);
  const [violations, setViolations] = useState<ViolationItem[]>([]);
  const [policies, setPolicies] = useState<PolicyVersion[]>([]);
  const [evaluations, setEvaluations] = useState<EvaluationRun[]>([]);
  const [selectedCallId, setSelectedCallId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [ov, ca, vi, po, ev] = await Promise.all([
        api.getOverview(),
        api.getCalls({ limit: 50 }),
        api.getViolations({ limit: "200" }),
        api.getPolicies(),
        api.getEvaluations(),
      ]);
      setOverview(ov);
      setCalls(ca.items);
      setViolations(vi.items);
      setPolicies(po.items);
      setEvaluations(ev.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach VoiceGuard API");
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleInspectCall = (callId: string) => {
    setSelectedCallId(callId);
    setTab("inspector");
  };

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <Shield size={24} color="#38bdf8" />
          <div>
            <div className="brand-title">VoiceGuard AI</div>
            <div className="brand-sub">Safety &amp; Invariant Platform</div>
          </div>
        </div>

        <button className={`nav-btn ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
          <LayoutDashboard size={16} /> Overview
        </button>
        <button className={`nav-btn ${tab === "violations" ? "active" : ""}`} onClick={() => setTab("violations")}>
          <ShieldAlert size={16} /> Violation Center
        </button>
        <button className={`nav-btn ${tab === "inspector" ? "active" : ""}`} onClick={() => setTab("inspector")}>
          <FileSearch size={16} /> Conversation Inspector
        </button>
        <button className={`nav-btn ${tab === "policies" ? "active" : ""}`} onClick={() => setTab("policies")}>
          <ScrollText size={16} /> Policy Management
        </button>
        <button className={`nav-btn ${tab === "evaluations" ? "active" : ""}`} onClick={() => setTab("evaluations")}>
          <BarChart3 size={16} /> Evaluation Center
        </button>

        <div style={{ marginTop: "auto", paddingTop: 12, borderTop: "1px solid var(--border)" }}>
          <button className="nav-btn" onClick={() => refreshAll()}>
            <RefreshCw size={15} /> Refresh Telemetry
          </button>
        </div>
      </aside>

      <main className="main">
        {error && <div className="alert-error">{error}</div>}
        {tab === "overview" && (
          <OverviewPage
            overview={overview}
            calls={calls}
            violations={violations}
            onRefresh={refreshAll}
            onInspectCall={handleInspectCall}
          />
        )}
        {tab === "violations" && (
          <ViolationsPage
            violations={violations}
            onRefresh={refreshAll}
            onInspectCall={handleInspectCall}
          />
        )}
        {tab === "inspector" && (
          <InspectorPage
            calls={calls}
            selectedCallId={selectedCallId}
            onSelectCall={setSelectedCallId}
          />
        )}
        {tab === "policies" && <PoliciesPage policies={policies} onRefresh={refreshAll} />}
        {tab === "evaluations" && <EvaluationsPage evaluations={evaluations} onRefresh={refreshAll} />}
      </main>
    </div>
  );
};
