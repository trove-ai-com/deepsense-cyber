import { ApiError } from "../api";

// The cyber agent reasons over one host's internet-scan streams (service / tls
// / http / database) against that host's own scan baseline. The optional fleet
// profile (org/ASN scope) runs behind the /reasoning-api-fleet proxy.
export type ReasoningProfile = "cyber";

const PROFILE_BASES: Record<ReasoningProfile, string> = {
  cyber: "/reasoning-api",
};
const MONITORING_BASE = "/monitoring-api";

export interface FanoutCapability {
  capable: boolean;
  forced: boolean;
  reason: string;
  max_scopes: number;
}

export interface ReadyResponse {
  status: string;
  profile: string;
  llm_backend?: string;
  watch_enabled?: boolean;
  reason?: string;
  core_agents?: CoreReasoningAgent[];
  fanout?: FanoutCapability;
  /** True when the server has neither ANTHROPIC_API_KEY nor a local Claude
   *  CLI OAuth login — the operator must supply a per-request key or every
   *  /reason call will fail. */
  requires_api_key?: boolean;
}

export interface CoreReasoningAgent {
  id: string;
  label: string;
  kind: "deterministic" | "llm" | "hybrid";
  responsibility: string;
  conditional: boolean;
}

export type ReasoningStage = "frame" | "plan" | "gather" | "analyze" | "synthesize" | "verify";

export interface ReasoningProgressEvent {
  event_id: string;
  request_id: string;
  stage: ReasoningStage;
  status: "started" | "progress" | "completed" | "skipped" | "failed";
  agent: string;
  agent_kind: "deterministic" | "llm" | "hybrid";
  summary: string;
  details: Record<string, unknown>;
  duration_ms?: number | null;
  timestamp: string;
}

type ReasoningStreamRecord =
  | { type: "progress"; event: ReasoningProgressEvent }
  | { type: "result"; request_id: string; result: ReasonResponse }
  | { type: "error"; request_id: string; error: string };

export interface EvidenceItem {
  type: string;
  id: string;
  description: string;
}

export interface RecommendedActionItem {
  action_type: string;
  urgency?: string;
  rationale?: string;
  autonomy?: string;
}

export interface AnalystTrace {
  scope?: string;
  status?: string;
  evidence_found?: number;
  assessment?: string;
  deviations?: string[];
}

export interface Hypothesis {
  label: string;
  statement: string;
  support_ids: string[];
  contradicting_ids: string[];
  score: number;
  selected: boolean;
}

export interface TimelineEntry {
  event_id: string;
  timestamp: string;
  stream: string;
  event_type: string;
  source_id?: string;
  entity_identifier?: string;
  gap_seconds?: number | null;
  stream_change?: boolean;
}

export interface MotifMatch {
  name: string;
  event_types: string[];
  event_ids: string[];
  streams: string[];
  span_seconds: number;
}

export interface TimelineTrace {
  summary?: string;
  entries?: TimelineEntry[];
  motifs?: MotifMatch[];
}

/** Deterministic attack-surface breakdown (cyber-domain novelty). Computed in
 *  code pre-LLM; every factor cites a verifiable event id. */
export interface ExposureFactor {
  label: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  weight: number;
  event_id: string;
  detail: string;
}

export interface ExposureScore {
  score: number;
  grade: string;
  factors: ExposureFactor[];
}

/** One grounded CVE match derived from a service banner (never model-invented). */
export interface CveMatch {
  cve_id: string;
  product: string;
  version: string;
  severity: "critical" | "high" | "medium" | "low";
  summary: string;
  event_id: string;
}

/** One structured course-correction (spec011) — sent mid-run via
 *  /reason/feedback (live inbox) or post-hoc via /reason/refine (run cache).
 *  target_stage selects the re-entry point; free text rides in guidance. */
export interface FeedbackDirective {
  source: "human" | "self_critique";
  target_stage: "frame" | "gather" | "synthesize";
  reason: string;
  set_entities?: string[] | null;
  set_streams?: string[] | null;
  set_intent?: "qa" | "surveillance" | null;
  time_window_start?: string | null;
  time_window_end?: string | null;
  add_finding_ids?: string[];
  guidance?: string | null;
}

export interface ExecutionTrace {
  plan?: string;
  plan_reason?: string;
  scopes?: string[];
  extraction_method?: string;
  llm_calls?: number;
  llm_retries?: number;
  prompt_chars?: number;
  analysts?: AnalystTrace[];
  timeline?: TimelineTrace;
  /** Cyber-domain deterministic analyzers (present on cyber-profile runs). */
  exposure?: ExposureScore;
  cves?: CveMatch[];
  duration_ms?: number;
  citations_proposed?: number;
  citations_dropped?: number;
  degraded_reason?: string;
  degraded_scopes?: number;
  linked_entities?: string[];
  /** Feedback loop (spec011): how many re-entry rounds ran, and the applied
   *  directives (human corrections + self-critique), in order. */
  refine_rounds?: number;
  directives?: FeedbackDirective[];
  /** Entity ids the answer's own prose mentions that never appeared in the
   *  gathered evidence/timeline (Tier 1 of the claims audit) — the harness
   *  clamps confidence to <=0.6 whenever this is non-empty. */
  unsupported_claims?: string[];
  [key: string]: unknown;
}

export interface ReasonResponse {
  answer: string;
  headline?: string;
  severity_label?: string;
  summary_points?: string[];
  confidence_score: number;
  supporting_evidence: EvidenceItem[];
  entity_identifiers: string[];
  recommended_actions: RecommendedActionItem[];
  reasoning_narrative?: string;
  hypotheses?: Hypothesis[];
  assessment_changers?: string[];
  conclusion_id?: string | null;
  origin?: string;
  built_on_conclusion_ids?: string[];
  revises_conclusion_ids?: string[];
  tension_with?: string[];
  grounded_in_confirmed?: boolean;
  degraded: boolean;
  execution_trace?: ExecutionTrace;
}

export interface Finding {
  finding_id: string;
  finding_type: string;
  entity_identifier: string;
  confidence_score: number;
  severity?: string | null;
  reasoning_narrative: string;
  detected_at: string;
  confirmed?: boolean | null;
  action_status?: string;
  proposed_action?: Record<string, unknown> | null;
  action_outcome?: Record<string, unknown> | null;
  occurrence_count?: number;
  signal_source?: string;
  correlation_group_id?: string | null;
  evidence?: Record<string, unknown> | null;
  source_event_ids?: string[] | null;
  trigger_event_id?: string | null;
  source_ids?: string[] | null;
}

export interface FindingsResponse {
  findings: Finding[];
  total: number;
  next_cursor?: string | null;
}

export interface ConfirmationResponse {
  finding_id: string;
  confirmed: boolean;
  ground_truth_updated: boolean;
  action_triggered: boolean;
}

export interface Detection {
  event_id?: string;
  pod_type?: string;
  source_id?: string;
  timestamp?: string;
  summary?: string;
  [key: string]: unknown;
}

export interface EntityCoreContext {
  first_seen_at?: string;
  last_seen_at?: string;
  seen_in_sources?: string[];
  confirmed_findings_count?: number | string;
  baseline?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface EntityContext {
  entity_id: string;
  // Cyber scan-context fields (folded from pod results — see scenario.py
  // _POD_CONTEXT_FIELDS: banner_grab/tls_probe/db_probe/http_probe/cve_scan/geo).
  latest_banner?: string;
  latest_tls?: string;
  latest_db_probe?: string;
  latest_http?: string;
  latest_cve?: string;
  latest_geo?: string;
  recent_detections?: Detection[];
  sources?: string[];
  first_seen_at?: string;
  last_seen_at?: string;
  core?: EntityCoreContext;
  [key: string]: unknown;
}

/** One scanned host in the fleet inventory (mirrors the raw scan-data table). */
export interface FleetHost {
  entity_id: string;
  ip: string;
  port?: number;
  country?: string;
  city?: string;
  org?: string;
  asn?: string;
  product?: string;
  version?: string;
  exposure_score: number;
  exposure_grade: string;
  top_factor?: string;
  services?: string[];
  last_seen?: string;
}

export interface FleetResponse {
  hosts: FleetHost[];
  total: number;
}

export interface ConclusionRecord {
  conclusion_id?: string;
  answer?: string;
  headline?: string;
  summary_points?: string[];
  reasoning_narrative?: string;
  recommended_actions?: RecommendedActionItem[];
  confidence_score?: number;
  entity_identifiers?: string[];
  created_at?: string;
  intent?: string;
  origin?: string;
  revised_by?: string;
  revised_at?: string;
  grounded_in_confirmed?: boolean;
  built_on_conclusion_ids?: string[];
  tension_with?: string[];
  severity_label?: string;
  degraded?: boolean;
  [key: string]: unknown;
}

export interface ConclusionsResponse {
  conclusions: ConclusionRecord[];
  watermark?: string | null;
  total: number;
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) message = body.detail;
    } catch {
      // Preserve the HTTP status text when the response is not JSON.
    }
    throw new ApiError(response.status, message);
  }
  return response.json() as Promise<T>;
}

export function getReady(profile: ReasoningProfile, signal?: AbortSignal) {
  return request<ReadyResponse>(`${PROFILE_BASES[profile]}/ready`, { signal });
}

export interface ReasoningRunConfig {
  model?: string;
  effort?: string;
  /** Per-request override, only needed when ReadyResponse.requires_api_key
   *  is true. Sent once per call, never persisted server-side or client-side. */
  api_key?: string;
  /** Interim-finding checkpoint: the run holds indefinitely at the
   *  gather→synthesize boundary for operator review — released only by
   *  proceedReasoning (approve) or sendFeedback (correct), never by a timer. */
  checkpoint?: boolean;
}

export function askReasoning(
  profile: ReasoningProfile,
  question: string,
  signal: AbortSignal,
  config?: ReasoningRunConfig,
) {
  return request<ReasonResponse>(`${PROFILE_BASES[profile]}/reason`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, ...config }),
    signal,
  });
}

export interface ReasoningStreamResult {
  /** The backend's per-stream request_id, surfaced to operators as the
   *  "reasoning job id" so a completed run can be saved and reloaded later. */
  jobId: string;
  result: ReasonResponse;
}

/** Shared NDJSON consumer for /reason/stream and /reason/refine (both speak
 *  the same progress/result/error record contract). */
async function consumeReasoningStream(
  response: Response,
  onProgress: (event: ReasoningProgressEvent) => void,
): Promise<ReasoningStreamResult> {
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) message = body.detail;
    } catch {
      // Preserve the HTTP status text when the response is not JSON.
    }
    throw new ApiError(response.status, message);
  }
  if (!response.body) throw new Error("The reasoning response did not include a stream.");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let result: ReasonResponse | null = null;
  let jobId: string | null = response.headers.get("X-Reasoning-Request-ID");

  function consume(line: string) {
    if (!line.trim()) return;
    const record = JSON.parse(line) as ReasoningStreamRecord;
    if (record.type === "progress") {
      jobId = record.event.request_id;
      onProgress(record.event);
    }
    if (record.type === "result") {
      jobId = record.request_id;
      result = record.result;
    }
    if (record.type === "error") throw new Error(record.error);
  }

  while (true) {
    const { value, done } = await reader.read();
    buffer += decoder.decode(value, { stream: !done });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) consume(line);
    if (done) break;
  }
  consume(buffer);
  if (!result || !jobId) throw new Error("The reasoning stream ended before returning an answer.");
  return { jobId, result };
}

export async function askReasoningStream(
  profile: ReasoningProfile,
  question: string,
  signal: AbortSignal,
  onProgress: (event: ReasoningProgressEvent) => void,
  config?: ReasoningRunConfig,
): Promise<ReasoningStreamResult> {
  const response = await fetch(`${PROFILE_BASES[profile]}/reason/stream`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/x-ndjson" },
    body: JSON.stringify({ question, ...config }),
    signal,
  });
  return consumeReasoningStream(response, onProgress);
}

/** Queue a correction onto a LIVE run's inbox; the engine applies it at the
 *  next stage boundary. Rejects with ApiError(404) when the run already
 *  finished — callers fall back to refineReasoning. */
export async function sendFeedback(
  profile: ReasoningProfile,
  requestId: string,
  directive: FeedbackDirective,
): Promise<{ queued: boolean; request_id: string }> {
  return request(`${PROFILE_BASES[profile]}/reason/feedback`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request_id: requestId, directive }),
  });
}

/** Approve a LIVE run's interim-finding checkpoint: releases the review hold
 *  immediately and records the approval as guidance for synthesis. Rejects
 *  with ApiError(404) when the run already finished. */
export async function proceedReasoning(
  profile: ReasoningProfile,
  requestId: string,
): Promise<{ queued: boolean; request_id: string }> {
  return request(`${PROFILE_BASES[profile]}/reason/proceed`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request_id: requestId }),
  });
}

/** Re-enter a FINISHED run at the directive's target stage; streams the
 *  re-run over the same NDJSON contract as askReasoningStream. */
export async function refineReasoning(
  profile: ReasoningProfile,
  requestId: string,
  directive: FeedbackDirective,
  signal: AbortSignal,
  onProgress: (event: ReasoningProgressEvent) => void,
  config?: ReasoningRunConfig,
): Promise<ReasoningStreamResult> {
  const response = await fetch(`${PROFILE_BASES[profile]}/reason/refine`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/x-ndjson" },
    body: JSON.stringify({ request_id: requestId, directive, ...config }),
    signal,
  });
  return consumeReasoningStream(response, onProgress);
}

export function getEntityContext(profile: ReasoningProfile, entityId: string, signal?: AbortSignal) {
  return request<EntityContext>(
    `${PROFILE_BASES[profile]}/entities/${encodeURIComponent(entityId)}/context`,
    { signal }
  );
}

export function getConclusions(profile: ReasoningProfile, signal?: AbortSignal) {
  return request<ConclusionsResponse>(`${PROFILE_BASES[profile]}/conclusions`, { signal });
}

export function getFindings(signal?: AbortSignal) {
  return request<FindingsResponse>(`${MONITORING_BASE}/findings`, { signal });
}

/** The scanned-host fleet inventory (the raw scan-data table + per-host
 *  exposure score/grade from the same exposure.py the reasoning agent uses). */
export function getFleet(signal?: AbortSignal) {
  return request<FleetResponse>(`${MONITORING_BASE}/fleet`, { signal });
}

export function getFinding(findingId: string, signal?: AbortSignal) {
  return request<Finding>(`${MONITORING_BASE}/findings/${encodeURIComponent(findingId)}`, { signal });
}

export interface SimTickResponse {
  emitted: string[];
}

/** Fires the seeded scenario's live-tick events now (Beats 4/5c), so the
 * reasoning agent's watch loop notices new activity without a reseed.
 * `refs` overrides the scenario's default tick set (e.g. the belief-
 * revision demo's benign counter-evidence). */
export function simulateTick(refs?: string[]) {
  return request<SimTickResponse>(`${MONITORING_BASE}/_sim/tick`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(refs ? { refs } : {}),
  });
}

export function confirmFinding(findingId: string, confirmed: boolean) {
  return request<ConfirmationResponse>(
    `${MONITORING_BASE}/findings/${encodeURIComponent(findingId)}/confirm`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirmed }),
    }
  );
}
