// Local history of answered reasoning jobs, keyed by the backend's per-stream
// request_id (surfaced to operators as the "reasoning job id"). Persisted to
// localStorage only — there is no server-side job store, so this is scoped to
// one browser. Reads/writes are fail-soft: a full or disabled localStorage
// degrades the "load a previous job" feature, never the reasoning flow itself.
import type { ReasoningProgressEvent, ReasonResponse } from "./reasoningApi";

const STORAGE_KEY = "deepsense.reasoning.jobs.v1";
const MAX_JOBS = 25;

export interface ReasoningJobRecord {
  jobId: string;
  question: string;
  askedAt: string;
  result: ReasonResponse;
  progress: ReasoningProgressEvent[];
}

export function loadReasoningJobs(): ReasoningJobRecord[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ReasoningJobRecord[]) : [];
  } catch {
    return [];
  }
}

/** Prepends the job (newest first) and trims to MAX_JOBS. */
export function saveReasoningJob(job: ReasoningJobRecord): ReasoningJobRecord[] {
  const next = [job, ...loadReasoningJobs().filter((existing) => existing.jobId !== job.jobId)].slice(
    0,
    MAX_JOBS
  );
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Quota exceeded or storage disabled — the in-memory list still renders
    // for this page view, it just won't survive a reload.
  }
  return next;
}

/** Removes one job by id and returns the remaining list. Fail-soft: a
 *  disabled/full localStorage still yields the trimmed list for this view. */
export function deleteReasoningJob(jobId: string): ReasoningJobRecord[] {
  const next = loadReasoningJobs().filter((job) => job.jobId !== jobId);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Storage unavailable — the in-memory list still updates for this view.
  }
  return next;
}

/** Wipes all stored reasoning jobs from this browser. */
export function clearReasoningJobs(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Nothing persisted to remove; the caller clears in-memory state anyway.
  }
}

/** Exact match, falling back to a prefix match against the short (8-char)
 *  form shown in the UI so operators can paste either. */
export function findReasoningJob(
  jobId: string,
  jobs: ReasoningJobRecord[]
): ReasoningJobRecord | undefined {
  const trimmed = jobId.trim();
  if (!trimmed) return undefined;
  return (
    jobs.find((job) => job.jobId === trimmed) ??
    jobs.find((job) => job.jobId.startsWith(trimmed))
  );
}
