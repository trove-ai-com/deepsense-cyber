import { useCallback, useEffect, useRef, useState } from "react";
import Collapsible from "./Collapsible";
import { MarkdownView } from "../../components/MarkdownView";
import { getConclusions, simulateTick, type ConclusionRecord, type ReasoningProfile } from "../reasoningApi";
import { chipStyle, minutesAgo, severityStyle } from "../reasoningStyles";
import { IconAuto, IconBuildsOn, IconKeyboard, IconPlay, IconShield, IconZap } from "./icons";

interface Props { profile: ReasoningProfile; }

/** How long a conclusion keeps its "New" badge + arrival glow before it fades
 *  into a normal feed entry. */
const ARRIVAL_HIGHLIGHT_MS = 15000;

interface Chain {
  key: string;
  /** Chronological, oldest first. Single-item chains render unwrapped. */
  members: ConclusionRecord[];
}

/** Groups conclusions into belief-revision chains via revises_conclusion_ids
 *  / built_on_conclusion_ids / revised_by edges (finding 11) — no backend
 *  change, the records already carry these ids. Unrelated conclusions that
 *  merely share an entity are NOT merged; only an explicit edge does. */
function buildChains(conclusions: ConclusionRecord[]): Chain[] {
  const byId = new Map<string, ConclusionRecord>();
  for (const c of conclusions) if (c.conclusion_id) byId.set(c.conclusion_id, c);

  const parent = new Map<string, string>();
  const find = (id: string): string => {
    let root = id;
    while (parent.get(root) !== root) root = parent.get(root) ?? root;
    return root;
  };
  const union = (a: string, b: string) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };
  for (const id of byId.keys()) parent.set(id, id);
  for (const c of conclusions) {
    if (!c.conclusion_id) continue;
    const edges = [
      ...(c.built_on_conclusion_ids ?? []),
      ...((c.revises_conclusion_ids as string[] | undefined) ?? []),
      ...(c.revised_by ? [c.revised_by] : []),
    ];
    for (const otherId of edges) if (byId.has(otherId)) union(c.conclusion_id, otherId);
  }

  const groups = new Map<string, ConclusionRecord[]>();
  let soloIndex = 0;
  for (const c of conclusions) {
    const key = c.conclusion_id ? find(c.conclusion_id) : `solo-${soloIndex++}`;
    const list = groups.get(key) ?? [];
    list.push(c);
    groups.set(key, list);
  }

  const chains: Chain[] = [];
  for (const [key, members] of groups) {
    members.sort((a, b) => (a.created_at ?? "").localeCompare(b.created_at ?? ""));
    chains.push({ key, members });
  }
  // Most recently active chain (by its newest member) first.
  chains.sort((a, b) => {
    const aLast = a.members[a.members.length - 1]?.created_at ?? "";
    const bLast = b.members[b.members.length - 1]?.created_at ?? "";
    return bLast.localeCompare(aLast);
  });
  return chains;
}

/** Renders recommended actions as markdown bullets so they go through the
 *  same MarkdownView styling as "Full analysis" / "How this was reached" —
 *  one consistent font size and list format across every section. */
function actionsMarkdown(actions: ConclusionRecord["recommended_actions"]): string {
  return (actions ?? [])
    .map((action) => {
      const rationale = action.rationale ? `: ${action.rationale}` : "";
      return `- **${action.action_type}** (${action.urgency ?? "medium"})${rationale}`;
    })
    .join("\n");
}

/** Renders a conclusion's structured verdict (headline + scannable bullets,
 *  the same fields AnswerCard leads with) plus the full LLM text folded into
 *  collapsible, markdown-rendered sections — instead of dumping `answer` as
 *  one unformatted paragraph. */
function ConclusionBody({ conclusion }: { conclusion: ConclusionRecord }) {
  const headline = conclusion.headline?.trim();
  const summaryPoints = (conclusion.summary_points ?? []).filter((point) => point.trim());
  const narrative = conclusion.reasoning_narrative?.trim();
  const answer = conclusion.answer ?? "Conclusion record received.";
  const actions = conclusion.recommended_actions ?? [];

  return (
    <>
      {(headline || summaryPoints.length > 0) && (
        <div className="reasoning-verdict reasoning-conclusion-verdict">
          {headline && <p className="reasoning-verdict-headline">{headline}</p>}
          {summaryPoints.length > 0 && (
            <ul className="reasoning-verdict-points">
              {summaryPoints.map((point) => <li key={point}>{point}</li>)}
            </ul>
          )}
        </div>
      )}
      <div className="reasoning-accordion">
        <Collapsible title="Full analysis" accent="var(--text-subtle)" defaultOpen={summaryPoints.length === 0}>
          <MarkdownView source={answer} />
        </Collapsible>
        {narrative && (
          <Collapsible title="How this was reached" accent="var(--text-subtle)">
            <MarkdownView source={narrative} />
          </Collapsible>
        )}
        {actions.length > 0 && (
          <Collapsible title="Recommended actions" count={actions.length}>
            <MarkdownView source={actionsMarkdown(actions)} />
          </Collapsible>
        )}
      </div>
    </>
  );
}

function ConclusionHeader({ conclusion, isNew }: { conclusion: ConclusionRecord; isNew: boolean }) {
  const tensionWith = conclusion.tension_with ?? [];
  const severity = conclusion.severity_label ? severityStyle(conclusion.severity_label) : null;
  return (
    <div className="panel-header reasoning-conclusion-header">
      {severity && (
        <span
          className="badge reasoning-severity-chip"
          style={chipStyle(severity)}
        >
          {severity.label}
        </span>
      )}
      <code>{conclusion.conclusion_id?.slice(0, 8) ?? "conclusion"}</code>
      {isNew && <span className="badge badge-running">New</span>}
      {conclusion.origin === "interactive"
        ? <span className="chip" title="You asked this question directly"><IconKeyboard /> Interactive</span>
        : <span className="chip" title="Reached autonomously by the background watch loop"><IconAuto /> Auto · watch</span>}
      {conclusion.revised_by && (
        <span className="badge badge-paused" title={`Superseded by ${conclusion.revised_by}`}>
          Revised
        </span>
      )}
      {tensionWith.length > 0 && (
        <span
          className="chip chip-error"
          title={`Shares an entity with ${tensionWith.join(", ")} but diverges sharply in severity`}
        >
          <IconZap /> Contradicts earlier conclusion
        </span>
      )}
      {conclusion.grounded_in_confirmed && (
        <span className="chip" title="Cites operator-confirmed ground truth"><IconShield /> Confirmed evidence</span>
      )}
    </div>
  );
}

function ConclusionMeta({ conclusion }: { conclusion: ConclusionRecord }) {
  return (
    <>
      {(conclusion.built_on_conclusion_ids?.length ?? 0) > 0 && (
        <p className="muted reasoning-builds-on">
          <IconBuildsOn size={11} /> builds on {conclusion.built_on_conclusion_ids?.map((prior) => prior.slice(0, 8)).join(", ")}
        </p>
      )}
      <p className="muted reasoning-conclusion-meta">
        <span title={conclusion.created_at ?? undefined}>{(conclusion.created_at && minutesAgo(conclusion.created_at)) || conclusion.created_at || "Timestamp unavailable"}</span>
        {" · "}{conclusion.entity_identifiers?.join(", ") || "No entity"}
      </p>
    </>
  );
}

/** Compact one-line delta between a superseded belief and the one that
 *  followed it — confidence/severity deltas are the point of a revision. */
function DeltaLine({ from, to }: { from: ConclusionRecord; to: ConclusionRecord }) {
  const fromConf = from.confidence_score;
  const toConf = to.confidence_score;
  const fromSev = from.severity_label ?? "—";
  const toSev = to.severity_label ?? "—";
  return (
    <p className="muted reasoning-lineage-delta">
      {fromConf != null && toConf != null && (
        <span>conf {Math.round(fromConf * 100)}% → {Math.round(toConf * 100)}%</span>
      )}
      {fromSev !== toSev && (
        <span>
          {" · "}severity{" "}
          <span style={{ color: severityStyle(fromSev).color }}>{fromSev}</span>
          {" → "}
          <span style={{ color: severityStyle(toSev).color }}>{toSev}</span>
        </span>
      )}
    </p>
  );
}

function ChainCard({
  chain,
  newIds,
  registerRef,
}: {
  chain: Chain;
  newIds: Set<string>;
  registerRef: (id: string, el: HTMLElement | null) => void;
}) {
  const head = chain.members[chain.members.length - 1];
  const ancestors = chain.members.slice(0, -1);
  const headId = head.conclusion_id ?? chain.key;
  const isNew = newIds.has(headId);
  const severity = head.severity_label ? severityStyle(head.severity_label) : null;

  const classNames = [
    ancestors.length > 0 ? "reasoning-lineage-chain" : undefined,
    isNew ? "reasoning-conclusion-arrived" : undefined,
  ].filter(Boolean).join(" ") || undefined;

  return (
    <article
      className={classNames}
      style={severity ? { borderLeftColor: severity.color } : undefined}
      ref={(el) => registerRef(headId, el)}
    >
      <ConclusionHeader conclusion={head} isNew={isNew} />
      <ConclusionBody conclusion={head} />
      <ConclusionMeta conclusion={head} />
      {ancestors.length > 0 && (
        <details className="reasoning-lineage-history">
          <summary>Belief history ({ancestors.length} superseded)</summary>
          {[...ancestors].reverse().map((ancestor, index) => {
            const next = index === 0 ? head : ancestors[ancestors.length - index];
            const ancestorId = ancestor.conclusion_id ?? `${chain.key}-${index}`;
            return (
              <div key={ancestorId} className="reasoning-lineage-ancestor" style={{ opacity: 0.65 }}>
                <ConclusionHeader conclusion={ancestor} isNew={false} />
                <ConclusionBody conclusion={ancestor} />
                <DeltaLine from={ancestor} to={next} />
                <ConclusionMeta conclusion={ancestor} />
              </div>
            );
          })}
        </details>
      )}
    </article>
  );
}

export default function ConclusionsFeed({ profile }: Props) {
  const [conclusions, setConclusions] = useState<ConclusionRecord[]>([]);
  const [watermark, setWatermark] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [newIds, setNewIds] = useState<Set<string>>(new Set());
  const [tickBusy, setTickBusy] = useState(false);
  const [tickResult, setTickResult] = useState<string | null>(null);
  const seen = useRef<Set<string>>(new Set());
  const initialized = useRef(false);
  const arrivalTimers = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const cardRefs = useRef<Map<string, HTMLElement | null>>(new Map());
  const awaitingTickArrival = useRef(false);

  const registerCardRef = useCallback((id: string, el: HTMLElement | null) => {
    cardRefs.current.set(id, el);
  }, []);

  // Beat 4/5c: fire the seeded scenario's live-tick events from inside the
  // panel where their effect (a new unprompted conclusion) will appear.
  async function triggerTick() {
    setTickBusy(true);
    setTickResult(null);
    try {
      const response = await simulateTick();
      if (response.emitted.length > 0) {
        awaitingTickArrival.current = true;
        setTickResult(`Emitted ${response.emitted.length} live event(s) — watch for a new conclusion below.`);
      } else {
        setTickResult("No live-tick events are configured for this scenario.");
      }
    } catch (caught) {
      setTickResult(caught instanceof Error ? caught.message : "Could not simulate live activity.");
    } finally {
      setTickBusy(false);
    }
  }

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await getConclusions(profile, signal);
      const ids = response.conclusions.flatMap((item) => item.conclusion_id ? [item.conclusion_id] : []);
      if (initialized.current) {
        const arrived = ids.filter((id) => !seen.current.has(id));
        if (arrived.length) {
          setNewIds((current) => new Set([...current, ...arrived]));
          arrived.forEach((id) => {
            const existingTimer = arrivalTimers.current.get(id);
            if (existingTimer) clearTimeout(existingTimer);
            arrivalTimers.current.set(
              id,
              setTimeout(() => {
                setNewIds((current) => {
                  const next = new Set(current);
                  next.delete(id);
                  return next;
                });
                arrivalTimers.current.delete(id);
              }, ARRIVAL_HIGHLIGHT_MS)
            );
          });
          if (awaitingTickArrival.current) {
            awaitingTickArrival.current = false;
            setTickResult("New conclusion arrived — highlighted below.");
            const target = arrived[0];
            requestAnimationFrame(() => {
              cardRefs.current.get(target)?.scrollIntoView({ behavior: "smooth", block: "center" });
            });
          }
        }
      } else {
        initialized.current = true;
      }
      ids.forEach((id) => seen.current.add(id));
      setConclusions(response.conclusions);
      setWatermark(response.watermark ?? null);
      setError(null);
    } catch (caught) {
      if (!signal?.aborted) setError(caught instanceof Error ? caught.message : "Conclusions could not be loaded.");
    }
  }, [profile]);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    const timer: ReturnType<typeof setInterval> = setInterval(() => void refresh(controller.signal), 5000);
    return () => {
      controller.abort();
      clearInterval(timer);
      arrivalTimers.current.forEach((t) => clearTimeout(t));
      arrivalTimers.current.clear();
    };
  }, [refresh]);

  const chains = buildChains(conclusions);

  return (
    <section className="panel">
      <div className="panel-header">
        <h3>Autonomous conclusions</h3>
        <span className="reasoning-feed-tools">
          <span className="chip">{conclusions.length}</span>
          <button type="button" className="reasoning-sim-btn" disabled={tickBusy} onClick={() => void triggerTick()}>
            {tickBusy ? "Simulating…" : <><IconPlay size={11} /> Simulate live activity</>}
          </button>
        </span>
      </div>
      {tickResult && <p className="muted reasoning-tick-result">{tickResult}</p>}
      {error && <p className="error">{error}</p>}
      {conclusions.length === 0 && !error && <p className="muted">No conclusions yet. The watch loop is still polling for scenario changes.</p>}
      <div className="reasoning-conclusions">
        {chains.map((chain) => (
          <ChainCard
            key={chain.key}
            chain={chain}
            newIds={newIds}
            registerRef={registerCardRef}
          />
        ))}
      </div>
      <p className="muted reasoning-watermark" title="Conclusions-feed watermark: the last scenario position the watch loop has processed">
        Synced through: {(watermark && minutesAgo(watermark)) || watermark || "not yet established"}
      </p>
    </section>
  );
}
