import { Fragment, useRef, useState } from "react";
import Collapsible from "./Collapsible";
import { MarkdownView } from "../../components/MarkdownView";
import {
  getFinding,
  type CveMatch,
  type ExposureScore,
  type Finding,
  type Hypothesis,
  type ReasonResponse,
  type TimelineEntry,
  type TimelineTrace,
} from "../reasoningApi";
import { chipStyle, confidenceColor, gradeStyle, minutesAgo, planStyle, severityStyle, streamColor } from "../reasoningStyles";
import { IconArrowRight, IconBuildsOn, IconCheck, IconDiamond, IconRevise, IconShield, IconZap } from "./icons";

interface Props {
  answer: ReasonResponse;
  onEntitySelect: (entityId: string) => void;
}

const ISO_RE = /\d{4}-\d{2}-\d{2}T[0-9:.]+(?:[+-]\d{2}:?\d{2}|Z)?/;

function conclusionAge(answer: ReasonResponse, conclusionId: string): string | null {
  const ref = answer.supporting_evidence.find(
    (item) => item.type === "conclusion" && item.id === conclusionId
  );
  const iso = ref?.description.match(ISO_RE)?.[0];
  return minutesAgo(iso ?? null);
}

function axisTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function StreamTimeline({ timeline }: { timeline: TimelineTrace }) {
  const entries = timeline.entries ?? [];
  if (entries.length === 0) return null;
  const times = entries
    .map((entry) => Date.parse(entry.timestamp))
    .filter((value) => !Number.isNaN(value));
  if (times.length === 0) return null;
  const start = Math.min(...times);
  const end = Math.max(...times);
  const range = Math.max(end - start, 1);
  const motifIds = new Set((timeline.motifs ?? []).flatMap((motif) => motif.event_ids));
  const streams: string[] = [];
  for (const entry of entries) if (!streams.includes(entry.stream)) streams.push(entry.stream);

  function position(entry: TimelineEntry): number | null {
    const t = Date.parse(entry.timestamp);
    if (Number.isNaN(t)) return null;
    return ((t - start) / range) * 100;
  }

  return (
    <>
      {(timeline.motifs ?? []).length > 0 && (
        <div className="reasoning-chips reasoning-timeline-motifs">
          {(timeline.motifs ?? []).map((motif) => (
            <span
              key={motif.name}
              className="chip chip-info"
              title={`${motif.event_types.join(" → ")} across ${motif.streams.join(", ")} (${motif.event_ids.join(", ")})`}
            >
              <IconDiamond /> Motif: {motif.name}
            </span>
          ))}
        </div>
      )}
      <div className="reasoning-timeline">
        {streams.map((stream) => (
          <div key={stream} className="reasoning-timeline-row">
            <span className="reasoning-timeline-stream" style={{ color: streamColor(stream) }}>
              {stream}
            </span>
            <div className="reasoning-timeline-rail">
              {entries
                .filter((entry) => entry.stream === stream)
                .map((entry) => {
                  const left = position(entry);
                  if (left === null) return null;
                  const inMotif = motifIds.has(entry.event_id);
                  const size = inMotif ? 10 : 7;
                  return (
                    <span
                      key={entry.event_id}
                      data-evidence-id={entry.event_id}
                      className="reasoning-timeline-dot"
                      title={`${entry.event_type} · ${entry.timestamp} · ${entry.event_id}`}
                      style={{
                        left: `${left}%`,
                        width: size,
                        height: size,
                        marginLeft: -size / 2,
                        background: streamColor(stream),
                        boxShadow: inMotif ? `0 0 0 2px ${streamColor(stream)}55` : "none",
                      }}
                    />
                  );
                })}
            </div>
          </div>
        ))}
        <div className="reasoning-timeline-row reasoning-timeline-axis-row">
          <span className="reasoning-timeline-stream" aria-hidden />
          <div className="reasoning-timeline-axis">
            <span title={new Date(start).toISOString()}>{axisTime(start)}</span>
            <span className="reasoning-timeline-span">
              {end > start ? `${((end - start) / 60000).toFixed(1)} min window` : ""}
            </span>
            <span title={new Date(end).toISOString()}>{axisTime(end)}</span>
          </div>
        </div>
      </div>
      {timeline.summary && <p className="muted reasoning-timeline-summary">{timeline.summary}</p>}
    </>
  );
}

/** Deterministic attack-surface breakdown: a grade meter + the factor list,
 *  each factor citing the event id it was derived from. The grade chip, meter
 *  and severity badges all draw from the audited severity/accent tokens via
 *  gradeStyle/severityStyle + chipStyle — no hardcoded colour. */
function ExposureBreakdown({ exposure, onEvidenceClick, linkableIds }: {
  exposure: ExposureScore;
  onEvidenceClick: (id: string) => void;
  linkableIds: Set<string>;
}) {
  const grade = gradeStyle(exposure.grade);
  return (
    <div className="reasoning-exposure">
      <div className="reasoning-exposure-head">
        <span className="reasoning-exposure-grade" style={chipStyle(grade)}>
          {exposure.grade}
        </span>
        <div className="reasoning-exposure-meter" aria-label={`Attack-surface score ${exposure.score} of 100`}>
          <div className="reasoning-exposure-meter-fill" style={{ width: `${exposure.score}%`, background: grade.color }} />
        </div>
        <strong className="reasoning-exposure-score">{exposure.score}/100</strong>
      </div>
      <table className="reasoning-table reasoning-exposure-table">
        <thead><tr><th>Severity</th><th>Factor</th><th>Weight</th></tr></thead>
        <tbody>
          {exposure.factors.map((factor, index) => {
            const linkable = linkableIds.has(factor.event_id);
            return (
              <tr key={`${factor.category}-${index}`}>
                <td><span className="badge" style={chipStyle(severityStyle(factor.severity))}>{factor.severity}</span></td>
                <td>
                  {linkable ? (
                    <button type="button" className="reasoning-evidence-link" onClick={() => onEvidenceClick(factor.event_id)} title="Jump to this event in the timeline">
                      {factor.label}
                    </button>
                  ) : factor.label}
                  <span className="muted reasoning-exposure-detail"> — {factor.detail}</span>
                </td>
                <td className="reasoning-exposure-weight">+{factor.weight}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Grounded CVE matches derived from service banners (never model-invented). */
function CveList({ cves, onEvidenceClick, linkableIds }: {
  cves: CveMatch[];
  onEvidenceClick: (id: string) => void;
  linkableIds: Set<string>;
}) {
  return (
    <table className="reasoning-table reasoning-cve-table">
      <thead><tr><th>Severity</th><th>CVE</th><th>Component</th><th>Summary</th></tr></thead>
      <tbody>
        {cves.map((cve) => {
          const linkable = linkableIds.has(cve.event_id);
          return (
            <tr key={cve.cve_id}>
              <td><span className="badge" style={chipStyle(severityStyle(cve.severity))}>{cve.severity}</span></td>
              <td>
                {linkable ? (
                  <button type="button" className="reasoning-evidence-link mono" onClick={() => onEvidenceClick(cve.event_id)} title="Jump to the banner event in the timeline">
                    {cve.cve_id}
                  </button>
                ) : <code>{cve.cve_id}</code>}
              </td>
              <td><code>{cve.product} {cve.version}</code></td>
              <td className="muted">{cve.summary}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function HypothesesTable({
  hypotheses,
  linkableIds,
  onEvidenceClick,
}: {
  hypotheses: Hypothesis[];
  /** Ids with a matching data-evidence-id row on this page (evidence table or timeline). */
  linkableIds: Set<string>;
  onEvidenceClick: (id: string) => void;
}) {
  const sorted = [...hypotheses].sort(
    (a, b) => Number(b.selected) - Number(a.selected) || b.score - a.score
  );
  return (
    <div className="table-container"><div className="table-scroll">
      <table className="reasoning-table">
        <thead><tr><th>Verdict</th><th>Hypothesis</th><th>Score</th><th>Contradicted by</th></tr></thead>
        <tbody>
          {sorted.map((hypothesis, index) => (
            <tr key={`${hypothesis.label}-${index}`} style={{ opacity: hypothesis.selected ? 1 : 0.6 }}>
              <td>
                {hypothesis.selected
                  ? <span className="badge badge-success reasoning-verdict-chip"><IconCheck /> selected</span>
                  : <span className="chip reasoning-verdict-chip">rejected</span>}
              </td>
              <td>
                <strong>{hypothesis.label || "hypothesis"}</strong>
                <p className="reasoning-cell-detail">{hypothesis.statement}</p>
              </td>
              <td>
                <div className="reasoning-conf-cell">
                  <span>{Math.round(hypothesis.score * 100)}%</span>
                  <div className="reasoning-meter">
                    <span
                      style={{
                        width: `${Math.round(hypothesis.score * 100)}%`,
                        background: hypothesis.selected ? "var(--success)" : "var(--queued)",
                      }}
                    />
                  </div>
                </div>
              </td>
              <td className="muted">
                {hypothesis.contradicting_ids.length > 0
                  ? hypothesis.contradicting_ids.map((id, position) => (
                      <Fragment key={id}>
                        {position > 0 && ", "}
                        {linkableIds.has(id) ? (
                          <button
                            type="button"
                            className="reasoning-link"
                            title={`${id} — jump to this evidence`}
                            onClick={() => onEvidenceClick(id)}
                          >
                            {id.slice(0, 8)}
                          </button>
                        ) : (
                          <span title={id}>{id.slice(0, 8)}</span>
                        )}
                      </Fragment>
                    ))
                  : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div></div>
  );
}

export default function AnswerCard({ answer, onEntitySelect }: Props) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [finding, setFinding] = useState<Finding | null>(null);
  const [findingError, setFindingError] = useState<string | null>(null);
  const [evidenceOpenSignal, setEvidenceOpenSignal] = useState(0);
  const [timelineOpenSignal, setTimelineOpenSignal] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const trace = answer.execution_trace ?? {};
  const plan = planStyle(trace.plan);
  const hypotheses = answer.hypotheses ?? [];
  const changers = answer.assessment_changers ?? [];
  const builtOn = answer.built_on_conclusion_ids ?? [];
  const revises = answer.revises_conclusion_ids ?? [];
  const proposed = trace.citations_proposed;
  const dropped = trace.citations_dropped ?? 0;
  const headline = answer.headline?.trim();
  const summaryPoints = (answer.summary_points ?? []).filter((point) => point.trim());
  const severity = answer.severity_label ? severityStyle(answer.severity_label) : null;
  const linkedEntities = trace.linked_entities ?? [];
  const degradedScopes = trace.degraded_scopes ?? 0;
  const tensionWith = answer.tension_with ?? [];
  const unsupportedClaims = trace.unsupported_claims ?? [];
  const hasMetaChips =
    answer.grounded_in_confirmed || answer.degraded || degradedScopes > 0 || dropped > 0 ||
    builtOn.length > 0 || revises.length > 0 || tensionWith.length > 0 ||
    unsupportedClaims.length > 0;

  async function toggleFinding(id: string) {
    if (expandedId === id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(id);
    setFinding(null);
    setFindingError(null);
    try {
      setFinding(await getFinding(id));
    } catch (caught) {
      setFindingError(caught instanceof Error ? caught.message : "Finding detail could not be loaded.");
    }
  }

  // Ids that have a data-evidence-id target on this card: the supporting-evidence
  // rows and the cross-stream timeline dots. Contradicted-by ids outside these
  // sets render as plain text — there is nothing on the page to pan to.
  const evidenceRowIds = new Set(answer.supporting_evidence.map((item) => item.id));
  const timelineEntryIds = new Set((trace.timeline?.entries ?? []).map((entry) => entry.event_id));
  const linkableIds = new Set([...evidenceRowIds, ...timelineEntryIds]);

  /** Open the section holding the evidence row, then scroll to it and flash it. */
  function panToEvidence(id: string) {
    if (evidenceRowIds.has(id)) setEvidenceOpenSignal((value) => value + 1);
    else if (timelineEntryIds.has(id)) setTimelineOpenSignal((value) => value + 1);
    else return;
    // The target may sit inside a just-opened <details>; wait a tick for the
    // re-render before querying. Scoped to this card so history cards with the
    // same ids never steal the scroll.
    window.setTimeout(() => {
      const target = rootRef.current?.querySelector(`[data-evidence-id="${CSS.escape(id)}"]`);
      if (!(target instanceof HTMLElement)) return;
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.classList.add("reasoning-evidence-flash");
      window.setTimeout(() => target.classList.remove("reasoning-evidence-flash"), 1600);
    }, 120);
  }

  return (
    <div className="reasoning-answer" ref={rootRef}>
      <div className="panel-header">
        <h3>Answer</h3>
      </div>
      {/* The verdict leads: severity + headline + key bullets are the payoff. */}
      {(headline || summaryPoints.length > 0) && (
        <div
          className="reasoning-verdict"
          style={severity ? { borderLeftColor: severity.color } : undefined}
        >
          <div className="reasoning-verdict-head">
            {severity && (
              <span
                className="badge reasoning-severity-chip"
                style={chipStyle(severity)}
              >
                {severity.label}
              </span>
            )}
            {headline && <p className="reasoning-verdict-headline">{headline}</p>}
          </div>
          {summaryPoints.length > 0 && (
            <ul className="reasoning-verdict-points">
              {summaryPoints.map((point) => <li key={point}>{point}</li>)}
            </ul>
          )}
          {linkedEntities.length > 0 && (
            <div className="reasoning-chips reasoning-verdict-links">
              {linkedEntities.map((id) => (
                <span
                  key={id}
                  className="chip chip-info"
                  title="Followed via a correlation finding linking this identity to the queried entity"
                >
                  <IconArrowRight /> Linked identity {id}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
      {/* Trust + lineage signals, demoted to one quiet row under the verdict. */}
      {hasMetaChips && (
        <div className="reasoning-chips reasoning-answer-meta">
          {answer.grounded_in_confirmed && (
            <span className="chip" title="Cites operator-confirmed ground truth">
              <IconShield /> Operator-confirmed evidence
            </span>
          )}
          {answer.degraded && <span className="badge badge-paused">Degraded</span>}
          {degradedScopes > 0 && (
            <span
              className="badge badge-paused"
              title="One or more scoped analysts failed and fell back to a deterministic summary for that scope"
            >
              {degradedScopes} degraded scope{degradedScopes === 1 ? "" : "s"}
            </span>
          )}
          {dropped > 0 && (
            <span
              className="chip chip-accent"
              title="Model-proposed citations that were not in the evidence registry and were removed before display"
            >
              <IconShield /> Verifier caught {dropped} citation{dropped === 1 ? "" : "s"}
            </span>
          )}
          {builtOn.map((id) => {
            const age = conclusionAge(answer, id);
            return (
              <span key={id} className="chip" title={id}>
                <IconBuildsOn /> Builds on {id.slice(0, 8)}{age ? ` (${age})` : ""}
              </span>
            );
          })}
          {revises.map((id) => (
            <span key={id} className="chip" title={id}>
              <IconRevise /> Revises {id.slice(0, 8)}
            </span>
          ))}
          {tensionWith.map((id) => (
            <span
              key={id}
              className="chip chip-error"
              title={`Shares an entity with conclusion ${id} but diverges sharply in severity`}
            >
              <IconZap /> Contradicts {id.slice(0, 8)}
            </span>
          ))}
          {unsupportedClaims.length > 0 && (
            <span
              className="chip chip-error"
              title={
                `Answer mentions ${unsupportedClaims.join(", ")}, which never appeared in ` +
                "the gathered evidence or timeline — confidence clamped to <=60%."
              }
            >
              <IconZap /> Unsupported claim: {unsupportedClaims[0]}
              {unsupportedClaims.length > 1 ? ` +${unsupportedClaims.length - 1}` : ""}
            </span>
          )}
        </div>
      )}
      <div className="reasoning-metrics-strip">
        <span>
          <strong style={{ color: confidenceColor(answer.confidence_score) }}>
            {Math.round(answer.confidence_score * 100)}%
          </strong>{" "}
          confidence
        </span>
        <span className="reasoning-metrics-plan" title="How the question was executed, and why this path was chosen">
          <span className="badge" style={chipStyle(plan)}>{plan.label} plan</span>
          {trace.plan_reason && (
            <span className="reasoning-metrics-plan-reason">{trace.plan_reason}</span>
          )}
        </span>
        <span title="Number of model invocations made to answer this question">
          {trace.llm_calls ?? "—"} model call{trace.llm_calls === 1 ? "" : "s"}
        </span>
        <span title="Wall-clock time to produce this answer">
          {trace.duration_ms != null ? `${(trace.duration_ms / 1000).toFixed(1)}s` : "—"}
        </span>
        <span title="How the structured answer was parsed from the model output">
          parsed: {trace.extraction_method ?? "—"}
        </span>
      </div>
      {answer.degraded && (
        <p className="reasoning-warning">
          Graceful fallback: {String(trace.degraded_reason ?? "the configured LLM path was unavailable")}
        </p>
      )}

      {answer.entity_identifiers.length > 0 && (
        <div className="reasoning-section reasoning-entities-row">
          <strong>Entities</strong>
          <div className="reasoning-chips">
            {answer.entity_identifiers.map((id) => (
              <button type="button" className="back-btn" key={id} onClick={() => onEntitySelect(id)}>{id}</button>
            ))}
          </div>
        </div>
      )}

      <div className="reasoning-accordion">
        <Collapsible
          title="Supporting evidence"
          count={answer.supporting_evidence.length}
          defaultOpen
          forceOpenSignal={evidenceOpenSignal}
          meta={dropped > 0 ? <span className="chip chip-accent">{dropped} caught</span> : undefined}
        >
          {proposed != null && (
            <p className={`reasoning-verify-line${dropped > 0 ? " reasoning-verify-line-flagged" : ""}`}>
              Verifier: {proposed} proposed → {answer.supporting_evidence.length} verified
              {dropped > 0
                ? ` · ${dropped} hallucinated id${dropped === 1 ? "" : "s"} dropped before you saw this`
                : " · none dropped"}
              .
            </p>
          )}
          {answer.supporting_evidence.length === 0 ? <p className="muted">No supporting evidence returned.</p> : (
            <div className="table-container"><div className="table-scroll">
              <table className="reasoning-table">
                <thead><tr><th>Source</th><th>What it shows</th></tr></thead>
                <tbody>
                  {answer.supporting_evidence.map((item) => (
                    <Fragment key={`${item.type}:${item.id}`}>
                      <tr data-evidence-id={item.id}>
                        <td>
                          {item.type === "finding" ? (
                            <button
                              type="button"
                              className="reasoning-link"
                              title={`${item.id} — click for the full narrative`}
                              onClick={() => toggleFinding(item.id)}
                            >
                              {item.type}: {item.id.slice(0, 8)}
                            </button>
                          ) : (
                            <span
                              className="reasoning-evidence-label"
                              title={`${item.id} — ${item.type} evidence has no drill-down; see the cross-stream timeline`}
                            >
                              {item.type}: {item.id.slice(0, 8)}
                            </span>
                          )}
                        </td>
                        <td>{item.description}</td>
                      </tr>
                      {expandedId === item.id && (
                        <tr>
                          <td colSpan={2}>
                            <div className="reasoning-expanded">
                              {finding?.finding_id === item.id && <p>{finding.reasoning_narrative}</p>}
                              {!finding && !findingError && <p className="muted">Loading narrative…</p>}
                              {findingError && <p className="error">{findingError}</p>}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div></div>
          )}
        </Collapsible>

        {answer.recommended_actions.length > 0 && (
          <Collapsible title="Recommended actions" count={answer.recommended_actions.length} defaultOpen>
            <div className="table-container"><div className="table-scroll">
              <table className="reasoning-table reasoning-actions-table">
                <thead><tr><th>Urgency</th><th>Action</th><th>Rationale</th><th>Autonomy</th></tr></thead>
                <tbody>
                  {answer.recommended_actions.map((action, index) => {
                    const urgency = severityStyle(action.urgency ?? "medium");
                    return (
                      <tr key={`${action.action_type}-${index}`}>
                        <td>
                          <span
                            className="badge reasoning-severity-chip"
                            style={chipStyle(urgency)}
                          >
                            {action.urgency ?? "medium"}
                          </span>
                        </td>
                        <td><strong>{action.action_type}</strong></td>
                        <td>{action.rationale || "No rationale supplied"}</td>
                        <td>
                          <span className="chip" title="Autonomy level for this action">
                            {action.autonomy ?? "recommend_only"}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div></div>
          </Collapsible>
        )}

        {hypotheses.length > 0 && (
          <Collapsible title="Competing hypotheses" count={hypotheses.length}>
            <p className="muted reasoning-collapsible-lede">
              The engine argued against itself; every citation below was machine-verified.
            </p>
            <HypothesesTable
              hypotheses={hypotheses}
              linkableIds={linkableIds}
              onEvidenceClick={panToEvidence}
            />
          </Collapsible>
        )}

        {trace.timeline?.entries?.length ? (
          <Collapsible
            title="Cross-stream timeline"
            count={(trace.timeline.motifs ?? []).length || undefined}
            defaultOpen
            forceOpenSignal={timelineOpenSignal}
            meta={(trace.timeline.motifs ?? []).length > 0 ? <span className="muted">motifs</span> : undefined}
          >
            <StreamTimeline timeline={trace.timeline} />
          </Collapsible>
        ) : null}

        {trace.exposure?.factors?.length ? (
          <Collapsible
            title="Attack-surface score"
            count={trace.exposure.factors.length}
            defaultOpen
            meta={<span className="muted">grade {trace.exposure.grade}</span>}
          >
            <ExposureBreakdown exposure={trace.exposure} onEvidenceClick={panToEvidence} linkableIds={linkableIds} />
          </Collapsible>
        ) : null}

        {trace.cves?.length ? (
          <Collapsible title="Matched CVEs" count={trace.cves.length}>
            <CveList cves={trace.cves} onEvidenceClick={panToEvidence} linkableIds={linkableIds} />
          </Collapsible>
        ) : null}

        {changers.length > 0 && (
          <Collapsible title="What would change this assessment" count={changers.length}>
            <ul className="reasoning-changers-list">
              {changers.map((item) => <li key={item}>{item}</li>)}
            </ul>
          </Collapsible>
        )}

        {trace.plan === "FANOUT" && (trace.analysts?.length ?? 0) > 0 && (
          <Collapsible title="Scoped analysts" count={trace.analysts?.length}>
            <p className="muted reasoning-collapsible-lede">
              Each analyst reasoned over one entity or stream in parallel.
            </p>
            <div className="reasoning-analyst-list">
              {trace.analysts?.map((analyst, index) => (
                <div className="reasoning-analyst-card" key={`${analyst.scope}-${index}`}>
                  <div className="reasoning-analyst-head">
                    <strong>{analyst.scope}</strong>
                    <span
                      className={`badge ${analyst.status === "ok" ? "badge-success" : "badge-paused"}`}
                    >
                      {analyst.status}
                    </span>
                    <small>{analyst.evidence_found ?? 0} evidence</small>
                  </div>
                  {analyst.assessment && <MarkdownView source={analyst.assessment} />}
                  {(analyst.deviations?.length ?? 0) > 0 && (
                    <div className="reasoning-chips reasoning-analyst-deviations">
                      {analyst.deviations?.map((deviation) => (
                        <span key={deviation} className="chip chip-warn">
                          {deviation}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </Collapsible>
        )}

        {answer.reasoning_narrative && (
          <Collapsible title="How this answer was reached" accent="var(--text-subtle)">
            <div className="reasoning-narrative-text">
              <MarkdownView source={answer.reasoning_narrative} />
            </div>
          </Collapsible>
        )}

        <Collapsible
          title="Full analysis"
          accent="var(--text-subtle)"
          defaultOpen={summaryPoints.length === 0}
        >
          <MarkdownView source={answer.answer} />
        </Collapsible>

        <Collapsible title="Raw execution trace" accent="var(--text-subtle)">
          <pre className="reasoning-raw-pre">{JSON.stringify(trace, null, 2)}</pre>
        </Collapsible>
      </div>
    </div>
  );
}
