import { forwardRef, useEffect, useImperativeHandle, useState } from "react";
import AnswerCard from "./AnswerCard";
import Collapsible from "./Collapsible";
import ReasoningProgress from "./ReasoningProgress";
import {
  deleteReasoningJob,
  findReasoningJob,
  loadReasoningJobs,
  type ReasoningJobRecord,
} from "../reasoningJobs";
import { confidenceColor, severityStyle } from "../reasoningStyles";
import type { CoreReasoningAgent } from "../reasoningApi";

/** Imperative surface for the page-level "Find job" field in RunConfigBar. */
export interface ReasoningJobHistoryHandle {
  /** Resolve a pasted job id (exact or 8-char prefix), open and scroll to the
   *  matching row. Returns an error message on no match, or null on success. */
  jumpToJob: (jobId: string) => string | null;
}

interface Props {
  /** Bumped by the page whenever AskConsole persists a new or refined job, so
   *  this list reloads from localStorage (the single source of truth now). */
  refreshSignal: number;
  /** Pipeline roles from /agents; enrich a reopened job's trace step cards. */
  coreAgents?: CoreReasoningAgent[];
  onEntitySelect: (entityId: string) => void;
  /** Reports the stored-job count up so RunConfigBar's job-lookup field and the
   *  console band's "Session jobs" tile stay in agreement with this list. */
  onCountChange?: (count: number) => void;
}

function askedLabel(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * The persistent ledger of answered reasoning jobs, lifted out of the Ask
 * console into its own container at the foot of the page. It mirrors the
 * ingestion console's job list — a dense row per job over aligned columns, a
 * severity rail down the left, and per-row delete with an inline Confirm/Cancel
 * — so a single "Clear all" is no longer the only way to prune history.
 *
 * localStorage is the source of truth (there is no server-side reasoning job
 * store); AskConsole writes to it on completion and bumps `refreshSignal`, and
 * this component owns display, reopen, and deletion.
 */
const ReasoningJobHistory = forwardRef<ReasoningJobHistoryHandle, Props>(function ReasoningJobHistory(
  { refreshSignal, coreAgents, onEntitySelect, onCountChange },
  ref,
) {
  const [jobs, setJobs] = useState<ReasoningJobRecord[]>(() => loadReasoningJobs());
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Reload when AskConsole reports a persisted job (newest first already).
  useEffect(() => {
    setJobs(loadReasoningJobs());
  }, [refreshSignal]);

  useEffect(() => {
    onCountChange?.(jobs.length);
  }, [jobs.length, onCountChange]);

  function removeJob(jobId: string) {
    setJobs(deleteReasoningJob(jobId));
    setConfirmDeleteId(null);
    if (expandedId === jobId) setExpandedId(null);
  }

  useImperativeHandle(
    ref,
    () => ({
      jumpToJob(query: string): string | null {
        const found = findReasoningJob(query, jobs);
        if (!found) return "No matching job in this browser's history.";
        setExpandedId(found.jobId);
        requestAnimationFrame(() => {
          document
            .getElementById(`reasoning-job-${found.jobId}`)
            ?.scrollIntoView({ behavior: "smooth", block: "start" });
        });
        return null;
      },
    }),
    [jobs],
  );

  return (
    <section className="panel reasoning-jobs">
      <div className="panel-header">
        <h3>Previous reasoning jobs</h3>
        <span className="chip">{jobs.length}</span>
      </div>
      {jobs.length === 0 ? (
        <p className="muted reasoning-jobs-empty">
          No previous jobs answered in this browser yet — this list fills in as you ask
          questions. Each one can be reopened or deleted from here.
        </p>
      ) : (
        <div className="reasoning-job-rows">
          <div className="reasoning-job-rows-head" aria-hidden="true">
            <span>Job</span>
            <span>Question</span>
            <span>Confidence</span>
            <span>Asked</span>
            <span>Severity</span>
          </div>
          {jobs.map((job) => {
            const severity = job.result.severity_label
              ? severityStyle(job.result.severity_label)
              : null;
            const sevKey = job.result.severity_label?.toLowerCase() ?? "unknown";
            const isOpen = expandedId === job.jobId;
            return (
              <div
                key={job.jobId}
                id={`reasoning-job-${job.jobId}`}
                className={`reasoning-job-row severity-${sevKey}${isOpen ? " is-open" : ""}`}
              >
                <button
                  type="button"
                  className="reasoning-job-row-main"
                  aria-expanded={isOpen}
                  aria-label={`${isOpen ? "Collapse" : "Open"} job ${job.jobId.slice(0, 8)}: ${job.question}`}
                  onClick={() => setExpandedId(isOpen ? null : job.jobId)}
                >
                  <code className="reasoning-job-row-id">{job.jobId.slice(0, 8)}</code>
                  <span className="reasoning-job-row-question" title={job.question}>
                    {job.question}
                  </span>
                  <span
                    className="reasoning-job-row-conf"
                    style={{ color: confidenceColor(job.result.confidence_score) }}
                    title="Confidence"
                  >
                    {Math.round(job.result.confidence_score * 100)}%
                  </span>
                  <span className="reasoning-job-row-time">{askedLabel(job.askedAt)}</span>
                  <span className="reasoning-job-row-sev">
                    {severity ? (
                      <span
                        className="badge reasoning-severity-chip"
                        style={{ color: severity.color, background: severity.bg }}
                      >
                        {severity.label}
                      </span>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </span>
                </button>
                {confirmDeleteId === job.jobId ? (
                  <span className="reasoning-job-row-confirm">
                    <button type="button" onClick={() => removeJob(job.jobId)}>
                      Confirm
                    </button>
                    <button type="button" onClick={() => setConfirmDeleteId(null)}>
                      Cancel
                    </button>
                  </span>
                ) : (
                  <button
                    type="button"
                    className="reasoning-job-row-delete"
                    aria-label={`Delete job ${job.jobId.slice(0, 8)} from this browser`}
                    title="Delete this job from this browser"
                    onClick={() => setConfirmDeleteId(job.jobId)}
                  >
                    Delete
                  </button>
                )}
                {isOpen && (
                  <div className="reasoning-job-row-detail">
                    <AnswerCard answer={job.result} onEntitySelect={onEntitySelect} />
                    {job.progress.length > 0 && (
                      <Collapsible
                        title="Reasoning trace"
                        count={job.progress.length}
                        accent="var(--info)"
                      >
                        <ReasoningProgress
                          events={job.progress}
                          busy={false}
                          coreAgents={coreAgents}
                          jobId={job.jobId}
                        />
                      </Collapsible>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
});

export default ReasoningJobHistory;
