import type {
  CallDetail,
  CallSummary,
  EvaluationRun,
  OverviewMetrics,
  PolicyRule,
  PolicyVersion,
  ReviewStatus,
  ViolationItem,
} from "./types";

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${BASE_URL}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!resp.ok) {
    const body = await resp.json().catch(() => ({ detail: resp.statusText }));
    throw new Error(body.detail || `Request failed (${resp.status})`);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getOverview: () => apiFetch<OverviewMetrics>("/api/v1/metrics/overview"),
  getCalls: (params?: { status?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.status) q.set("status", params.status);
    if (params?.limit) q.set("limit", String(params.limit));
    return apiFetch<{ total: number; items: CallSummary[] }>(`/api/v1/calls?${q.toString()}`);
  },
  getCallDetail: (callId: string) => apiFetch<CallDetail>(`/api/v1/calls/${encodeURIComponent(callId)}`),
  ingestCallSync: (payload: {
    external_call_id: string;
    agent_id: string;
    messages: Array<{ speaker: string; content: string }>;
  }) =>
    apiFetch<CallDetail>("/api/v1/calls/ingest-sync", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getViolations: (filters: Record<string, string>) => {
    const q = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v) q.set(k, v);
    });
    return apiFetch<{ count: number; items: ViolationItem[] }>(`/api/v1/violations?${q.toString()}`);
  },
  reviewViolation: (violationId: number, review_status: ReviewStatus, reviewer_notes?: string) =>
    apiFetch<{ id: number; review_status: ReviewStatus }>(`/api/v1/violations/${violationId}/review`, {
      method: "PATCH",
      body: JSON.stringify({ review_status, reviewer_notes }),
    }),
  getPolicies: () => apiFetch<{ items: PolicyVersion[] }>("/api/v1/policies"),
  createPolicyVersion: (payload: {
    bundle_id: string;
    version: string;
    description: string;
    created_by: string;
    rules: PolicyRule[];
  }) =>
    apiFetch<{ id: number; version: string }>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getEvaluations: () => apiFetch<{ items: EvaluationRun[] }>("/api/v1/evaluations"),
  runEvaluation: (config_label: string, escalation_mode: string) =>
    apiFetch<EvaluationRun>("/api/v1/evaluations/run", {
      method: "POST",
      body: JSON.stringify({
        dataset_name: "adversarial_suite_v1",
        config_label,
        escalation_mode,
      }),
    }),
};
