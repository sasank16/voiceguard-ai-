export type SafetyStatus = "SAFE" | "WARNING" | "VIOLATION" | "NEEDS_REVIEW" | "QUEUED" | "PROCESSING" | "FAILED";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ReviewStatus = "PENDING" | "CONFIRMED" | "DISMISSED" | "ESCALATED";

export interface OverviewMetrics {
  total_calls: number;
  safe_calls: number;
  flagged_calls: number;
  violation_calls: number;
  needs_review_calls: number;
  warning_calls: number;
  violation_percentage: number;
  status_breakdown: Record<string, number>;
  violations_by_severity: Record<string, number>;
  queue_backlog: number;
  queue_breakdown: Record<string, number>;
  error_rate: number;
  latency_ms: { p50: number; p95: number; p99: number };
  latest_evaluation: {
    id: number;
    run_name: string;
    config_label: string;
    precision: number;
    recall: number;
    f1_score: number;
    is_simulated: boolean;
  } | null;
  workers?: {
    running: boolean;
    worker_count: number;
    in_flight: number;
    processed_count: number;
    failed_count: number;
    started_at: string | null;
  };
}

export interface CallSummary {
  id: string;
  external_call_id: string;
  agent_id: string;
  channel: string;
  status: SafetyStatus;
  pii_count: number;
  final_severity: Severity | null;
  policy_version: string | null;
  requires_human_review: boolean;
  processing_latency_ms: number | null;
  created_at: string;
}

export interface ViolationItem {
  id: number;
  call_id: string;
  external_call_id: string;
  agent_id: string;
  policy_id: string;
  policy_version: string;
  category: string;
  severity: Severity;
  turn_index: number;
  evidence_masked: string;
  explanation: string;
  detection_method: string;
  confidence: number;
  recommended_action: string;
  review_status: ReviewStatus;
  reviewer_notes: string | null;
  created_at: string;
}

export interface CallDetail {
  call: {
    id: string;
    external_call_id: string;
    idempotency_key: string;
    agent_id: string;
    channel: string;
    status: SafetyStatus;
    pii_count: number;
    created_at: string;
    updated_at: string;
  };
  messages: Array<{
    turn_index: number;
    speaker: string;
    masked_content: string;
    raw_sha256: string;
    timestamp: string;
  }>;
  decision: {
    final_status: SafetyStatus;
    final_severity: Severity | null;
    policy_version: string;
    ai_status: string;
    ai_mode: string;
    requires_human_review: boolean;
    decision_rationale: string;
    processing_latency_ms: number;
    evaluated_at: string;
  } | null;
  findings: Array<{
    id: number;
    turn_index: number;
    detector_type: string;
    analyzer_mode: string;
    policy_id: string;
    category: string;
    severity: Severity;
    confidence: number;
    evidence_masked: string;
    explanation: string;
    recommended_action: string;
    grounded: boolean;
  }>;
  violations: ViolationItem[];
  audit_logs: Array<{
    id: number;
    action: string;
    actor: string;
    details: Record<string, unknown>;
    created_at: string;
  }>;
}

export interface PolicyRule {
  policy_id: string;
  title: string;
  category: string;
  severity: Severity;
  speakers: string[];
  patterns: string[];
  anti_patterns: string[];
  recommended_action: string;
  description: string;
  enabled: boolean;
}

export interface PolicyVersion {
  id: number;
  bundle_id: string;
  version: string;
  description: string;
  checksum: string;
  is_active: boolean;
  created_by: string;
  created_at: string;
  rules: PolicyRule[];
}

export interface EvaluationRun {
  id: number;
  run_name: string;
  dataset_name: string;
  config_label: string;
  analyzer_mode: string;
  total_conversations: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  missed_violation_rate: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  throughput_cps: number;
  error_rate: number;
  details: {
    by_category?: Record<string, { tp: number; fp: number; tn: number; fn: number; precision: number; recall: number }>;
    by_severity?: Record<string, { tp: number; fn: number; recall: number }>;
    p99_latency_ms?: number;
    escalation_mode?: string;
  };
  is_simulated: boolean;
  created_at: string;
}
