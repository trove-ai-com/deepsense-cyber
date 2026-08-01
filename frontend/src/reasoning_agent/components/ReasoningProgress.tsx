import { Fragment, useEffect, useState } from "react";
import type { CoreReasoningAgent, ReasoningProgressEvent, ReasoningStage } from "../reasoningApi";
import { LINKED_IDENTITIES } from "../reasoningIdentities";
import { chipStyle, confidenceColor, planStyle, severityStyle, streamColor } from "../reasoningStyles";
import { MarkdownView } from "../../components/MarkdownView";
import { StatusIcon } from "./icons";

const STAGES: ReasoningStage[] = ["frame", "plan", "gather", "analyze", "synthesize", "verify"];

/** Which /agents pipeline role runs each trace stage (ids from progress.py's
 *  CORE_REASONING_ROLES) — lets the step cards carry the role's kind badge. */
const STAGE_ROLE_IDS: Record<ReasoningStage, string> = {
  frame: "query-interpreter",
  plan: "reasoning-orchestrator",
  gather: "context-gatherer",
  analyze: "scoped-analyst",
  synthesize: "reasoning-synthesizer",
  verify: "evidence-verifier",
};

const LABELS: Record<ReasoningStage, string> = {
  frame: "Frame query",
  plan: "Plan execution",
  gather: "Gather evidence",
  analyze: "Scoped analysis",
  synthesize: "Synthesize answer",
  verify: "Verify evidence",
};

/** Fallback subtitles for the brief window before /ready resolves and
 *  coreAgents (with the backend's real CORE_REASONING_ROLES.responsibility
 *  text) becomes available; StepCard prefers role.responsibility once loaded
 *  so this text exists in exactly one place (cyber_exposure/reasoning/progress.py). */
const SUBTITLES: Record<ReasoningStage, string> = {
  frame: "Resolve the question's entities, streams, and time window.",
  plan: "Choose SIMPLE or bounded FANOUT execution.",
  gather: "Load findings, context, baselines, timeline, and motifs.",
  analyze: "Scoped analysts assess one entity or stream each (FANOUT only).",
  synthesize: "Draft one grounded answer from all gathered evidence.",
  verify: "Drop unknown citations and clamp confidence to real evidence.",
};

const KIND_LEGEND: { kind: "deterministic" | "hybrid" | "llm"; label: string; blurb: string }[] = [
  { kind: "deterministic", label: "Rule-based", blurb: "Fixed, repeatable logic — no model calls." },
  { kind: "hybrid", label: "Hybrid", blurb: "Rules and model reasoning together." },
  { kind: "llm", label: "Model reasoning", blurb: "An LLM interprets the evidence." },
];

type StepStatus = "pending" | "started" | "completed" | "skipped" | "failed";

/** A scoped analyst's lane label + color tag. For a cyber fan-out the scope key
 *  looks like "entity:HOST-…|stream:database": the host names the lane, the scan
 *  STREAM drives the color tag (service/tls/http/database). Falls back to the
 *  host's own tag, then to the raw key; null for global/unknown scopes. */
function scopedIdentity(agent: string): { label: string; tag: string } | null {
  const scoped = agent.match(/analyst-(.+)$/);
  if (!scoped) return null;
  const entityMatch = scoped[1].match(/entity:([^|]+)/);
  const streamMatch = scoped[1].match(/stream:([^|]+)/);
  const identity = entityMatch
    ? LINKED_IDENTITIES.find((candidate) => candidate.id === entityMatch[1])
    : undefined;
  const label = identity?.label ?? entityMatch?.[1];
  const tag = streamMatch?.[1] ?? identity?.tag;
  if (!label && !tag) return null;
  return { label: label ?? tag!, tag: tag ?? "scope" };
}

/** Turn an internal agent id into a readable, evidence-safe label. A scoped
 *  analyst's row names the entity/host it's scoped to (e.g. "Jordan Vance"),
 *  not an agent's own name, so it's left bare; every other row names one of
 *  the fixed pipeline roles and gets an explicit " Agent" suffix so it always
 *  reads as an agent rather than a person or a generic step name. */
function humanizeAgent(agent: string): string {
  const scoped = agent.match(/analyst-(.+)$/);
  if (scoped) return scopedIdentity(agent)?.label ?? scoped[1];
  const base = agent.replace(/^(cyber|fleet)-/, "");
  const label = base
    .split("-")
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
  return `${label} Agent`;
}

/** Collapse a stage's lifecycle events into a single visible status. */
function stepStatus(events: ReasoningProgressEvent[]): StepStatus {
  if (events.length === 0) return "pending";
  const latestByAgent = new Map<string, ReasoningProgressEvent>();
  for (const event of events) latestByAgent.set(event.agent, event);
  const finals = [...latestByAgent.values()];
  if (finals.some((event) => event.status === "started" || event.status === "progress")) {
    return "started";
  }
  if (finals.every((event) => event.status === "skipped")) return "skipped";
  if (finals.some((event) => event.status === "failed") && !finals.some((event) => event.status === "completed")) {
    return "failed";
  }
  return "completed";
}

function formatDuration(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms} ms`;
}

/** Human-readable value for one details field; hides empty/noise values. */
function formatValue(value: unknown): string | null {
  if (value == null || value === "") return null;
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : null;
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

const PRIMARY_DETAIL_KEYS = new Set(["assessment", "deviations"]);
const HIDDEN_DETAIL_KEYS = new Set(["scope"]);

function DetailBody({ details }: { details: Record<string, unknown> }) {
  const assessment = typeof details.assessment === "string" ? details.assessment : null;
  const deviations = Array.isArray(details.deviations)
    ? (details.deviations as unknown[]).map(String).filter(Boolean)
    : [];
  const rows = Object.entries(details)
    .filter(([key]) => !PRIMARY_DETAIL_KEYS.has(key) && !HIDDEN_DETAIL_KEYS.has(key))
    .map(([key, value]) => [key, formatValue(value)] as const)
    .filter((entry): entry is readonly [string, string] => entry[1] !== null);

  return (
    <div className="reasoning-thinking">
      {assessment && (
        <blockquote className="reasoning-assessment">
          <span className="reasoning-thinking-label">Analyst reasoning</span>
          <MarkdownView source={assessment} />
        </blockquote>
      )}
      {deviations.length > 0 && (
        <div className="reasoning-detail-rows">
          <span className="reasoning-detail-key">deviations vs baseline</span>
          <ul>
            {deviations.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      )}
      {rows.length > 0 && (
        <dl className="reasoning-detail-grid">
          {rows.map(([key, value]) => (
            <div key={key}>
              <dt>{key.replace(/_/g, " ")}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

/** One agent's work within a stage: started + completed collapse into a single row. */
function AgentStep({ events }: { events: ReasoningProgressEvent[] }) {
  const terminal = events[events.length - 1];
  const progressEvents = events.filter((event) => event.status === "progress");
  const merged: Record<string, unknown> = {};
  for (const event of events) Object.assign(merged, event.details);
  const hasDetails = Object.keys(merged).some(
    (key) => !HIDDEN_DETAIL_KEYS.has(key) && formatValue(merged[key]) !== null
  );

  return (
    <div className={`reasoning-agent-step reasoning-agent-step-${terminal.status}`}>
      <span className="reasoning-agent-step-icon"><StatusIcon status={terminal.status} size={11} /></span>
      <div>
        <div className="reasoning-agent-step-title">
          <strong>{humanizeAgent(terminal.agent)}</strong>
          <span className={`badge reasoning-kind reasoning-kind-${terminal.agent_kind}`}>
            {terminal.agent_kind}
          </span>
          {terminal.duration_ms != null && <small>{formatDuration(terminal.duration_ms)}</small>}
        </div>
        <p>{terminal.summary}</p>
        {progressEvents.length > 0 && (
          <ul className="reasoning-substeps">
            {progressEvents.map((event) => (
              <li key={event.event_id}>
                <span><StatusIcon status={event.status} size={9} /></span> {event.summary}
              </li>
            ))}
          </ul>
        )}
        {hasDetails && (
          <details>
            <summary>Reasoning &amp; details</summary>
            <DetailBody details={merged} />
          </details>
        )}
      </div>
    </div>
  );
}

/** A per-scope analyst agent id looks like "cyber-analyst-entity:HOST-…|stream:database". */
function isScopedAnalyst(agent: string): boolean {
  return /-analyst-/.test(agent);
}

/** Parallel-lane body for the Analyze stage: the scoped analysts fan out
 *  concurrently, so render them side by side (not stacked) with a count so the
 *  concurrency — the whole point of scoped analysis — is legible. Non-analyst
 *  agents (the dispatcher, or a "skipped" notice on a SIMPLE plan) render above. */
function AnalyzeBody({ agents, events }: { agents: string[]; events: ReasoningProgressEvent[] }) {
  const analysts = agents.filter(isScopedAnalyst);
  const others = agents.filter((agent) => !isScopedAnalyst(agent));
  const eventsFor = (agent: string) => events.filter((event) => event.agent === agent);
  const running = analysts.filter((agent) => stepStatus(eventsFor(agent)) === "started").length;

  return (
    <div className="reasoning-step-body">
      {others.map((agent) => (
        <AgentStep key={agent} events={eventsFor(agent)} />
      ))}
      {analysts.length > 0 && (
        <>
          <div className="reasoning-analyze-caption">
            <span className="reasoning-analyze-parallel-dot" aria-hidden />
            {analysts.length} scoped analyst{analysts.length === 1 ? "" : "s"} running in parallel
            {running > 0 && ` · ${running} live`}
          </div>
          <div
            className="reasoning-analyze-lanes"
            style={{ gridTemplateColumns: `repeat(${Math.min(analysts.length, 3)}, minmax(0, 1fr))` }}
          >
            {analysts.map((agent) => {
              const identity = scopedIdentity(agent);
              return (
                <div
                  key={agent}
                  className="reasoning-analyze-lane"
                  style={identity ? { borderTopColor: streamColor(identity.tag) } : undefined}
                >
                  {identity && (
                    <span
                      className="reasoning-identity-side"
                      style={{ color: streamColor(identity.tag), background: `${streamColor(identity.tag)}1f` }}
                    >
                      {identity.tag}
                    </span>
                  )}
                  <AgentStep events={eventsFor(agent)} />
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

function StepCard({
  stage,
  index,
  events,
  role,
}: {
  stage: ReasoningStage;
  index: number;
  events: ReasoningProgressEvent[];
  /** Pipeline role metadata for this stage (from /agents), when available. */
  role?: CoreReasoningAgent;
}) {
  // The stepper above already summarizes every stage, so a card's body earns
  // space only while its stage is live (or failed). Completed stages collapse
  // to their header row; a click re-opens them and the choice sticks.
  const [openOverride, setOpenOverride] = useState<boolean | null>(null);
  const status = stepStatus(events);
  const agents: string[] = [];
  for (const event of events) if (!agents.includes(event.agent)) agents.push(event.agent);
  const durations = events
    .filter((event) => event.duration_ms != null)
    .map((event) => event.duration_ms as number);
  const totalMs = durations.length ? Math.max(...durations) : null;
  const isParallel = stage === "analyze" && agents.some(isScopedAnalyst);
  const hasBody = agents.length > 0;
  const open = openOverride ?? (status === "started" || status === "failed");

  return (
    <article className={`reasoning-step reasoning-step-${status}`}>
      <header
        className={`reasoning-step-header${hasBody ? " reasoning-step-header-toggle" : ""}`}
        onClick={hasBody ? () => setOpenOverride(!open) : undefined}
        role={hasBody ? "button" : undefined}
        tabIndex={hasBody ? 0 : undefined}
        onKeyDown={hasBody ? (event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            setOpenOverride(!open);
          }
        } : undefined}
        aria-expanded={hasBody ? open : undefined}
      >
        <span className={`reasoning-step-icon reasoning-step-icon-${status}`}>
          {status === "pending" ? index + 1 : <StatusIcon status={status} size={12} />}
        </span>
        <div className="reasoning-step-heading">
          <div className="reasoning-step-title">
            <strong>{LABELS[stage]}</strong>
            {role && (
              <span className={`badge reasoning-kind reasoning-kind-${role.kind}`}>{role.kind}</span>
            )}
            {role?.conditional && <span className="reasoning-pipeline-optional">Optional</span>}
          </div>
          <p>{role?.responsibility || SUBTITLES[stage]}</p>
        </div>
        <div className="reasoning-step-meta">
          <span className={`badge reasoning-step-badge reasoning-step-badge-${status}`}>{status}</span>
          {totalMs != null && <small>{formatDuration(totalMs)}</small>}
        </div>
        {hasBody && (
          <svg
            className={`reasoning-collapsible-chevron${open ? " is-open" : ""}`}
            viewBox="0 0 24 24"
            width="14"
            height="14"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden
          >
            <path d="M9 6l6 6-6 6" />
          </svg>
        )}
      </header>
      {hasBody && open &&
        (isParallel ? (
          <AnalyzeBody agents={agents} events={events} />
        ) : (
          <div className="reasoning-step-body">
            {agents.map((agent) => (
              <AgentStep key={agent} events={events.filter((event) => event.agent === agent)} />
            ))}
          </div>
        ))}
    </article>
  );
}

interface Props {
  events: ReasoningProgressEvent[];
  busy: boolean;
  /** Pipeline roles from /agents; enriches step cards with kind badges and
   *  the real per-stage responsibility text (replaces the hardcoded SUBTITLES
   *  fallback once loaded), so that text lives in one place. */
  coreAgents?: CoreReasoningAgent[];
  /** The stream's request_id, once known — shown as a copyable chip so an
   *  operator can reference this exact run later via "load a previous job". */
  jobId?: string;
  /** Live-run checkpoint actions (only passed for the streaming turn):
   *  approve the interim finding / jump to the correction composer. */
  onCheckpointProceed?: () => void;
  onCheckpointCorrect?: () => void;
}

export function JobIdChip({ jobId }: { jobId: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="chip reasoning-job-chip"
      title={`Reasoning job id: ${jobId} (click to copy)`}
      onClick={() => {
        void navigator.clipboard?.writeText(jobId).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      Job <code>{jobId.slice(0, 8)}</code>{copied ? " · copied" : ""}
    </button>
  );
}

/** Collapsed-by-default legend for the kind badges scattered across step
 *  cards — folds in what used to be the separate "Core reasoning pipeline"
 *  section's legend, without keeping a whole duplicate stage map on screen. */
function KindLegend() {
  return (
    <details className="reasoning-kind-legend-toggle">
      <summary>What do the kind badges mean?</summary>
      <div className="reasoning-kind-legend">
        {KIND_LEGEND.map(({ kind, label, blurb }) => (
          <div key={kind} className="reasoning-kind-legend-item">
            <span className={`badge reasoning-kind reasoning-kind-${kind}`}>{label}</span>
            <span>{blurb}</span>
          </div>
        ))}
        <div className="reasoning-kind-legend-item">
          <span className="reasoning-pipeline-optional">Optional</span>
          <span>Runs only when fan-out helps the answer.</span>
        </div>
      </div>
    </details>
  );
}

/** One feedback round of the trace (spec011): round 1 is the original pass;
 *  each later round was triggered by a FeedbackDirective (operator correction
 *  or self-critique) whose feedback-router event becomes the round banner. */
interface RoundGroup {
  round: number;
  events: ReasoningProgressEvent[];
  routers: ReasoningProgressEvent[];
  /** Interim-finding checkpoint events (agent "interim-review") — rendered as
   *  a highlighted review card after the Gather step, not as a plain agent row. */
  checkpoints: ReasoningProgressEvent[];
}

function groupRounds(events: ReasoningProgressEvent[]): RoundGroup[] {
  const byRound = new Map<number, ReasoningProgressEvent[]>();
  for (const event of events) {
    const round = typeof event.details.round === "number" ? (event.details.round as number) : 1;
    if (!byRound.has(round)) byRound.set(round, []);
    byRound.get(round)!.push(event);
  }
  return [...byRound.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([round, roundEvents]) => ({
      round,
      routers: roundEvents.filter((event) => event.agent === "feedback-router"),
      checkpoints: roundEvents.filter((event) => event.agent === "interim-review"),
      events: roundEvents.filter(
        (event) => event.agent !== "feedback-router" && event.agent !== "interim-review"
      ),
    }));
}

/** Slim row for a stage a refine round did NOT re-run — the visual echo of
 *  the ingestor repair story ("cheap fix → re-validate only"). */
function ReusedStage({ stage }: { stage: ReasoningStage }) {
  return (
    <div className="reasoning-step reasoning-step-reused">
      <span className="reasoning-step-reused-label">
        {LABELS[stage]} · reused from the previous round
      </span>
    </div>
  );
}

function RoundBanner({ group }: { group: RoundGroup }) {
  const router = group.routers[group.routers.length - 1];
  const source = router?.details.refine_source === "self_critique" ? "Self-critique" : "Operator correction";
  return (
    <div className={`reasoning-round-banner reasoning-round-${router?.details.refine_source ?? "human"}`}>
      <span className="badge reasoning-round-number">Round {group.round}</span>
      <span className="badge reasoning-round-source">{source}</span>
      <p>{router?.summary ?? "Feedback applied — re-running the affected stages."}</p>
    </div>
  );
}

const CHECKPOINT_OUTCOMES: Record<string, { label: string; tone: string }> = {
  approved: { label: "Approved by the operator — recorded as guidance for synthesis", tone: "approved" },
  correction: { label: "Correction received — applied at this boundary", tone: "correction" },
};

/** The operator brief behind the checkpoint one-liner (harness._interim_report).
 *  Every field is optional/defensive — an older run or a partial payload must
 *  degrade to an empty section, never crash the modal. */
interface InterimReportFinding {
  finding_id?: string;
  finding_type?: string;
  severity?: string;
  confidence?: number | null;
  entity?: string;
  narrative?: string;
  trigger_event_id?: string;
}
interface InterimReportTimelineEvent {
  event_id?: string;
  timestamp?: string;
  stream?: string;
  event_type?: string;
  gap?: string;
  stream_change?: boolean;
  in_motif?: boolean;
}
interface InterimReportMotif {
  name?: string;
  chain?: string;
  span?: string;
  streams?: string[];
  event_ids?: string[];
}
interface InterimReport {
  plan?: string;
  entities?: string[];
  streams?: string[];
  linked_entities?: string[];
  findings?: InterimReportFinding[];
  findings_total?: number;
  findings_omitted?: number;
  timeline_summary?: string;
  timeline?: InterimReportTimelineEvent[];
  timeline_total?: number;
  timeline_omitted?: number;
  motifs?: InterimReportMotif[];
}

function asReport(value: unknown): InterimReport | null {
  return value && typeof value === "object" ? (value as InterimReport) : null;
}

/** Click-to-open concise operator brief: the substance the checkpoint's
 *  one-line stats can't carry — scannable finding rows, the cross-stream
 *  timeline highlights, and any detected motif chains — surfaced BEFORE the
 *  synthesis call so a correction lands at its cheapest moment. */
function InterimReportModal({ report, onClose }: { report: InterimReport; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const findings = report.findings ?? [];
  const timeline = report.timeline ?? [];
  const motifs = report.motifs ?? [];
  const entities = report.entities ?? [];
  const linked = report.linked_entities ?? [];
  const streams = report.streams ?? [];
  const plan = planStyle(report.plan);

  return (
    <div className="reasoning-report-overlay" role="presentation" onClick={onClose}>
      <div
        className="reasoning-report-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Interim finding report"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="reasoning-report-head">
          <div>
            <span className="badge reasoning-checkpoint-badge">Interim report</span>
            <h3>Evidence brief — before synthesis</h3>
          </div>
          <button type="button" className="reasoning-report-close" aria-label="Close report" onClick={onClose}>
            ×
          </button>
        </header>

        <div className="reasoning-report-scope">
          <span className="badge" style={chipStyle(plan)}>{plan.label}</span>
          {entities.map((e) => (
            <code key={e} className="reasoning-checkpoint-entity">{e}</code>
          ))}
          {linked.map((e) => (
            <code key={e} className="reasoning-checkpoint-entity is-linked" title="Linked identity followed from a correlation finding">
              ↳ {e}
            </code>
          ))}
          {streams.map((s) => (
            <span key={s} className="reasoning-report-stream" style={{ color: streamColor(s) }}>{s}</span>
          ))}
        </div>

        <div className="reasoning-report-body">
          <section>
            <h4>
              Findings
              <span className="reasoning-report-count">{report.findings_total ?? findings.length}</span>
            </h4>
            {findings.length === 0 ? (
              <p className="reasoning-report-empty">No findings surfaced in the window yet.</p>
            ) : (
              <ul className="reasoning-report-findings">
                {findings.map((f, i) => {
                  const sev = severityStyle(f.severity);
                  const conf = typeof f.confidence === "number" ? f.confidence : null;
                  return (
                    <li key={f.finding_id || i}>
                      <div className="reasoning-report-finding-head">
                        <span className="badge" style={chipStyle(sev)}>{sev.label}</span>
                        <strong>{f.finding_type || "finding"}</strong>
                        {conf !== null && (
                          <span className="reasoning-report-conf" style={{ color: confidenceColor(conf) }}>
                            {Math.round(conf * 100)}%
                          </span>
                        )}
                        {f.entity && <code className="reasoning-report-entity">{f.entity}</code>}
                      </div>
                      {f.narrative && <p className="reasoning-report-narrative">{f.narrative}</p>}
                      {f.trigger_event_id && (
                        <span className="reasoning-report-trigger">trigger {f.trigger_event_id}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {(report.findings_omitted ?? 0) > 0 && (
              <p className="reasoning-report-more">+{report.findings_omitted} more not shown</p>
            )}
          </section>

          {motifs.length > 0 && (
            <section>
              <h4>Motif chains<span className="reasoning-report-count">{motifs.length}</span></h4>
              <ul className="reasoning-report-motifs">
                {motifs.map((m, i) => (
                  <li key={m.name || i}>
                    <strong>{m.name}</strong>
                    <span className="reasoning-report-motif-chain">{m.chain}</span>
                    <span className="reasoning-report-motif-meta">
                      {(m.streams ?? []).length} stream(s) · {m.span}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section>
            <h4>
              Timeline
              <span className="reasoning-report-count">{report.timeline_total ?? timeline.length}</span>
            </h4>
            {report.timeline_summary && (
              <p className="reasoning-report-timeline-summary">{report.timeline_summary}</p>
            )}
            {timeline.length > 0 && (
              <ol className="reasoning-report-timeline">
                {timeline.map((ev, i) => (
                  <li
                    key={ev.event_id || i}
                    className={`${ev.stream_change ? "is-handoff" : ""}${ev.in_motif ? " is-motif" : ""}`.trim()}
                  >
                    <span className="reasoning-report-ts">{ev.timestamp}</span>
                    <span className="reasoning-report-stream" style={{ color: streamColor(ev.stream || "") }}>
                      {ev.stream}
                    </span>
                    <span className="reasoning-report-evtype">{ev.event_type}</span>
                    {ev.gap && <span className="reasoning-report-gap">+{ev.gap}</span>}
                    {ev.stream_change && <span className="reasoning-report-handoff-tag">stream change</span>}
                  </li>
                ))}
              </ol>
            )}
            {(report.timeline_omitted ?? 0) > 0 && (
              <p className="reasoning-report-more">+{report.timeline_omitted} more event(s) not shown</p>
            )}
          </section>
        </div>

        <footer className="reasoning-report-foot">
          Synthesis has not run yet — approve or send a correction from the checkpoint to steer it.
        </footer>
      </div>
    </div>
  );
}

/** The interim-finding review card (operator checkpoint): a concise read of
 *  what was framed and gathered, surfaced BEFORE the expensive synthesis call.
 *  While the run holds for review (indefinitely — no timer) it grows
 *  approve/correct actions; afterwards it keeps the outcome so the trace shows
 *  the review happened. */
function CheckpointCard({
  events,
  live,
  onProceed,
  onCorrect,
}: {
  events: ReasoningProgressEvent[];
  live: boolean;
  onProceed?: () => void;
  onCorrect?: () => void;
}) {
  const [reportOpen, setReportOpen] = useState(false);
  const terminal = events[events.length - 1];
  const details = terminal.details;
  const awaiting = live && terminal.status === "started" && details.awaiting === true;
  const entities = Array.isArray(details.entities) ? (details.entities as string[]) : [];
  const motifs = Array.isArray(details.motifs) ? (details.motifs as string[]) : [];
  const linked = Array.isArray(details.linked_entities) ? (details.linked_entities as string[]) : [];
  const streams = Array.isArray(details.streams) ? (details.streams as string[]) : [];
  // The report can ride any event of the checkpoint (started/awaiting or the
  // completed outcome) — take the freshest one that carries it.
  const report =
    asReport(details.report) ??
    asReport(events.map((e) => e.details.report).filter(Boolean).pop());
  const outcome =
    typeof details.checkpoint_outcome === "string"
      ? CHECKPOINT_OUTCOMES[details.checkpoint_outcome]
      : null;

  return (
    <aside
      className={`reasoning-checkpoint${awaiting ? " is-awaiting" : ""}`}
      aria-label="Interim finding checkpoint"
    >
      <div className="reasoning-checkpoint-header">
        <span className="badge reasoning-checkpoint-badge">Checkpoint</span>
        <strong>Interim finding</strong>
        {awaiting && (
          <span className="badge reasoning-checkpoint-awaiting">Awaiting your review</span>
        )}
      </div>
      <div className="reasoning-checkpoint-body">
        {entities.length > 0 && (
          <div className="reasoning-checkpoint-chips">
            {entities.map((entity) => (
              <code key={entity} className="reasoning-checkpoint-entity">{entity}</code>
            ))}
            {linked.map((entity) => (
              <code key={entity} className="reasoning-checkpoint-entity is-linked" title="Linked identity followed from a correlation finding">
                ↳ {entity}
              </code>
            ))}
          </div>
        )}
        <p className="reasoning-checkpoint-stats">
          {String(details.plan ?? "?")} plan · {String(details.findings ?? 0)} finding(s) ·{" "}
          {String(details.timeline_events ?? 0)} timeline event(s)
          {streams.length > 0 && <> · streams: {streams.join(", ")}</>}
          {motifs.length > 0 && <> · motif: {motifs.join(", ")}</>}
        </p>
        {report && (
          <button
            type="button"
            className="reasoning-checkpoint-report-open"
            onClick={() => setReportOpen(true)}
          >
            View full report →
          </button>
        )}
        {awaiting ? (
          <p className="reasoning-checkpoint-hint">
            The run is holding <em>before</em> the synthesis call — the cheapest moment to steer it.
            Approve to continue, or send a correction below.
          </p>
        ) : (
          !outcome && <p className="reasoning-checkpoint-hint">{terminal.summary}</p>
        )}
      </div>
      {awaiting && (onProceed || onCorrect) && (
        <div className="reasoning-checkpoint-actions">
          {onProceed && (
            <button type="button" className="primary-action" onClick={onProceed}>
              Looks right — continue
            </button>
          )}
          {onCorrect && (
            <button type="button" onClick={onCorrect}>
              Send a correction
            </button>
          )}
        </div>
      )}
      {outcome && (
        <p className={`reasoning-checkpoint-outcome is-${outcome.tone}`}>
          <StatusIcon status={outcome.tone === "correction" ? "progress" : "completed"} size={11} />{" "}
          {outcome.label}
        </p>
      )}
      {reportOpen && report && (
        <InterimReportModal report={report} onClose={() => setReportOpen(false)} />
      )}
    </aside>
  );
}

export default function ReasoningProgress({
  events,
  busy,
  coreAgents,
  jobId,
  onCheckpointProceed,
  onCheckpointCorrect,
}: Props) {
  const [showRaw, setShowRaw] = useState(false);
  if (events.length === 0 && !busy) return null;

  const roleFor = (stage: ReasoningStage): CoreReasoningAgent | undefined =>
    coreAgents?.find((agent) => agent.id === STAGE_ROLE_IDS[stage]);

  const rounds = groupRounds(events);
  const latest = rounds.length ? rounds[rounds.length - 1] : undefined;
  // Stages that ran in SOME earlier round: a later round that skips them
  // "reuses" their output, and the stepper shows them as done.
  const ranEarlier = new Set(
    rounds.slice(0, -1).flatMap((group) => group.events.map((event) => event.stage))
  );

  const stepperStatus = (stage: ReasoningStage): StepStatus => {
    const stageEvents = (latest?.events ?? []).filter((event) => event.stage === stage);
    if (stageEvents.length > 0) return stepStatus(stageEvents);
    if (rounds.length > 1 && ranEarlier.has(stage)) return "completed";
    return "pending";
  };

  return (
    <div className="reasoning-progress" aria-live="polite">
      <div className="panel-header">
        <h3 title="One box per pipeline step, with each agent's work and reasoning. Private model scratchpads are never exposed.">
          Live reasoning trace
        </h3>
        {busy && <span className="badge badge-running">Live</span>}
        {jobId && <JobIdChip jobId={jobId} />}
      </div>
      <KindLegend />

      <ol className="reasoning-stepper" aria-label="Pipeline progress">
        {STAGES.map((stage, index) => {
          const status = stepperStatus(stage);
          return (
            <li key={stage} className={`reasoning-stepper-item is-${status}`} title={SUBTITLES[stage]}>
              <span className="reasoning-stepper-node" aria-hidden>
                {status === "pending" ? index + 1 : <StatusIcon status={status} size={13} />}
              </span>
              <small className="reasoning-stepper-label">{LABELS[stage]}</small>
            </li>
          );
        })}
      </ol>

      {(rounds.length
        ? rounds
        : [{ round: 1, events: [], routers: [], checkpoints: [] } satisfies RoundGroup]
      ).map(
        (group, groupIndex, allRounds) => {
          const isLatestRound = groupIndex === allRounds.length - 1;
          // First stage this round actually re-ran; earlier stages that ran in
          // a previous round render as "reused".
          const firstRunIdx = STAGES.findIndex((stage) =>
            group.events.some((event) => event.stage === stage)
          );
          return (
            <div key={group.round} className="reasoning-round">
              {group.round > 1 && <RoundBanner group={group} />}
              {group.round === 1 &&
                group.routers.map((router) => (
                  <p key={router.event_id} className="muted reasoning-round-steer-note">
                    {router.summary}
                  </p>
                ))}
              <div className="reasoning-steps">
                {STAGES.map((stage, index) => {
                  const stageEvents = group.events.filter((event) => event.stage === stage);
                  if (stageEvents.length === 0) {
                    if (
                      group.round > 1 &&
                      ranEarlier.has(stage) &&
                      (firstRunIdx === -1 || index < firstRunIdx)
                    ) {
                      return <ReusedStage key={stage} stage={stage} />;
                    }
                    if (!(busy && isLatestRound)) return null;
                  }
                  const card = (
                    <StepCard stage={stage} index={index} events={stageEvents} role={roleFor(stage)} />
                  );
                  if (stage === "gather" && group.checkpoints.length > 0) {
                    return (
                      <Fragment key={stage}>
                        {card}
                        <CheckpointCard
                          events={group.checkpoints}
                          live={busy && isLatestRound}
                          onProceed={onCheckpointProceed}
                          onCorrect={onCheckpointCorrect}
                        />
                      </Fragment>
                    );
                  }
                  return <Fragment key={stage}>{card}</Fragment>;
                })}
                {busy && isLatestRound && (
                  <div className="reasoning-live-tail">
                    <span /> Waiting for the next step…
                  </div>
                )}
              </div>
            </div>
          );
        }
      )}

      {events.length > 0 && (
        <details className="reasoning-raw-log" open={showRaw} onToggle={(e) => setShowRaw((e.target as HTMLDetailsElement).open)}>
          <summary>Raw event log ({events.length})</summary>
          <pre>{JSON.stringify(events, null, 2)}</pre>
        </details>
      )}
    </div>
  );
}
