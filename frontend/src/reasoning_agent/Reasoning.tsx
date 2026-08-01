import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import AskConsole, { type AskConsoleHandle } from "./components/AskConsole";
import ConclusionsFeed from "./components/ConclusionsFeed";
import EntityContextCard from "./components/EntityContextCard";
import FindingsBoard from "./components/FindingsBoard";
import ReasoningJobHistory, { type ReasoningJobHistoryHandle } from "./components/ReasoningJobHistory";
import RunConfigBar from "./components/RunConfigBar";
import HeroMark from "../components/HeroMark";
import { getReady, type ReadyResponse } from "./reasoningApi";
import { DEFAULT_EFFORT, DEFAULT_MODEL } from "./reasoningConfig";
import { LINKED_IDENTITIES } from "./reasoningIdentities";

const PROFILE = "cyber" as const;

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export default function Reasoning() {
  const [searchParams] = useSearchParams();
  const [ready, setReady] = useState<ReadyResponse | null>(null);
  const [readyError, setReadyError] = useState(false);
  // A ?host=HOST-… param (e.g. from a Fleet-view row click) pre-loads that host
  // into the entity-context panel.
  const [entityId, setEntityId] = useState<string>(
    searchParams.get("host") || LINKED_IDENTITIES[0].id
  );
  const [contextBump, setContextBump] = useState(0);
  const [model, setModel] = useState(DEFAULT_MODEL);
  const [effort, setEffort] = useState(DEFAULT_EFFORT);
  const [apiKey, setApiKey] = useState("");
  const [runBusy, setRunBusy] = useState(false);
  const [jobLookupInput, setJobLookupInput] = useState("");
  const [jobLookupError, setJobLookupError] = useState<string | null>(null);
  const [jobHistoryCount, setJobHistoryCount] = useState(0);
  // Bumped whenever AskConsole persists a job, so the history container at the
  // foot of the page reloads from localStorage.
  const [historyRefresh, setHistoryRefresh] = useState(0);
  const askConsoleRef = useRef<AskConsoleHandle>(null);
  const historyRef = useRef<ReasoningJobHistoryHandle>(null);

  function jumpToJob() {
    const query = jobLookupInput.trim();
    if (!query) return;
    setJobLookupError(historyRef.current?.jumpToJob(query) ?? null);
  }

  useEffect(() => {
    const controller = new AbortController();
    const check = () => getReady(PROFILE, controller.signal)
      .then((response) => { setReady(response); setReadyError(false); })
      .catch(() => { if (!controller.signal.aborted) { setReady(null); setReadyError(true); } });
    void check();
    const timer: ReturnType<typeof setInterval> = setInterval(() => void check(), 10_000);
    return () => { controller.abort(); clearInterval(timer); };
  }, []);

  // The band's live readout: the one conclusion about the agent's state, plus
  // the tone that colours its dot. Ready pulses (tone-low); unreachable is
  // critical; anything mid-handshake reads as unknown.
  const tone = readyError ? "critical" : ready?.status === "ready" ? "low" : "unknown";
  const conclusion = readyError
    ? "Reasoning agent unavailable"
    : ready?.status === "ready"
      ? "Agent ready"
      : ready?.status
        ? capitalize(ready.status)
        : "Connecting to agent…";

  return (
    <div className="job-detail reasoning-page">
      {/* The console band is the page's single ink anchor — the same cockpit
          surface the ingestion console carries: a measured graticule, the
          animated mark whose four signals converge on one core (the reasoning
          thesis, drawn), the live agent readout, and an instrument foot. */}
      <section className="console-band reasoning-band">
        {/* Tier 1 — identity. What the product is, stated once, at the top. */}
        <div className="console-band-top">
          <div className="hero-copy">
            <p className="eyebrow">Attack-surface reasoning console</p>
            <h2>Ask once. See every exposure.</h2>
            <p className="hero-sub">
              One question sets the agent in motion across a host's scan streams —
              correlating service, TLS, HTTP, and database signals against the
              host's own baseline, scoring its attack surface, and matching known
              CVEs. The result: one clear, cited exposure verdict you can act on.
            </p>
          </div>
          <HeroMark />
        </div>

        {/* Tier 2 — the live conclusion about the agent, and the action that
            answers it (jump to the question box). */}
        <div className="band-readout">
          <div className="band-readout-state">
            <p className="band-readout-conclusion">
              <i className={`state-dot tone-${tone}`} aria-hidden="true" />
              {conclusion}
            </p>
            {readyError && (
              <p className="band-readout-detail">
                The console could not reach the reasoning API — the readout below
                is stale until the backend responds.
              </p>
            )}
          </div>
          <div className="band-actions">
            <button
              type="button"
              className="band-action band-action-primary"
              onClick={() => askConsoleRef.current?.focusComposer()}
            >
              Ask a question
            </button>
          </div>
        </div>

        {/* Tier 3 — the instrument foot: the standing facts the agent reasons
            over, in the same hairline-divided readout the ingestion band uses. */}
        <div className="status-strip" role="group" aria-label="Reasoning agent readout">
          <div className="status-tile">
            <span className="status-tile-label">
              <i className="state-dot tone-low" aria-hidden="true" />
              Linked identities
            </span>
            <strong>{String(LINKED_IDENTITIES.length).padStart(2, "0")}</strong>
          </div>
          <div className="status-tile">
            <span className="status-tile-label">
              <i className="state-dot tone-info" aria-hidden="true" />
              Core agents
            </span>
            <strong data-zero={(ready?.core_agents?.length ?? 0) === 0}>
              {String(ready?.core_agents?.length ?? 0).padStart(2, "0")}
            </strong>
          </div>
          <div className="status-tile">
            <span className="status-tile-label">
              <i className="state-dot tone-medium" aria-hidden="true" />
              Session jobs
            </span>
            <strong data-zero={jobHistoryCount === 0}>
              {String(jobHistoryCount).padStart(2, "0")}
            </strong>
          </div>
        </div>
      </section>
      {ready?.fanout && !ready.fanout.capable && (
        <p className="reasoning-fanout-hint muted">{ready.fanout.reason}</p>
      )}

      <RunConfigBar
        model={model}
        effort={effort}
        onModelChange={setModel}
        onEffortChange={setEffort}
        disabled={runBusy}
        requiresApiKey={ready?.requires_api_key}
        apiKey={apiKey}
        onApiKeyChange={setApiKey}
        jobLookupValue={jobLookupInput}
        onJobLookupChange={(value) => { setJobLookupInput(value); setJobLookupError(null); }}
        onJobLookupSubmit={jumpToJob}
        jobLookupError={jobLookupError}
        jobLookupDisabled={jobHistoryCount === 0}
      />

      <div className="job-detail-grid">
        <div className="reasoning-column">
          <AskConsole
            ref={askConsoleRef}
            profile={PROFILE}
            onEntitySelect={setEntityId}
            fanoutCapable={ready?.fanout?.capable}
            coreAgents={ready?.core_agents}
            model={model}
            effort={effort}
            apiKey={apiKey}
            onBusyChange={setRunBusy}
            onJobPersisted={() => setHistoryRefresh((value) => value + 1)}
          />
          <FindingsBoard onEntitySelect={setEntityId} onConfirmed={() => setContextBump((value) => value + 1)} />
        </div>
        <aside className="reasoning-column">
          <EntityContextCard
            profile={PROFILE}
            entityId={entityId.trim()}
            contextBump={contextBump}
            onEntityChange={setEntityId}
          />
          <ConclusionsFeed profile={PROFILE} />
        </aside>
      </div>

      {/* The persistent job ledger sits at the foot of the page, full width and
          under the monitoring findings — its own container, styled like the
          ingestion console's job list, with per-row delete instead of a single
          "Clear all". */}
      <ReasoningJobHistory
        ref={historyRef}
        refreshSignal={historyRefresh}
        coreAgents={ready?.core_agents}
        onEntitySelect={setEntityId}
        onCountChange={setJobHistoryCount}
      />
    </div>
  );
}
