import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from "react";
import { ApiError } from "../../api";
import {
  askReasoningStream,
  proceedReasoning,
  refineReasoning,
  sendFeedback,
  type CoreReasoningAgent,
  type FeedbackDirective,
  type ReasoningProgressEvent,
  type ReasonResponse,
  type ReasoningProfile,
} from "../reasoningApi";
import { saveReasoningJob } from "../reasoningJobs";
import AnswerCard from "./AnswerCard";
import Collapsible from "./Collapsible";
import ReasoningProgress, { JobIdChip } from "./ReasoningProgress";

/** One entry in the current conversation thread (spec011): the question turn,
 *  then any corrections. A "live" correction steered the in-flight run (its
 *  new round streams into the question turn's trace); a "refine" correction
 *  re-ran a finished job and carries its own trace + revised answer. */
interface Turn {
  id: string;
  kind: "question" | "correction";
  text: string;
  stage?: FeedbackDirective["target_stage"];
  mode?: "live" | "refine";
  progress: ReasoningProgressEvent[];
  answer: ReasonResponse | null;
}

interface ExampleQuestion {
  text: string;
  /** "fanout" questions name ≥2 streams so plan_execution dispatches parallel
   *  scoped analysts; "simple" questions stay single-pass; "memory" is the
   *  compounding-memory follow-up (Beat 5b — builds on a prior conclusion). */
  mode: "simple" | "fanout" | "memory";
}

// The fan-out questions deliberately NAME ≥2 scan streams (service / tls / http
// / database) — plan_execution dispatches one parallel scoped analyst per named
// stream for a single host. The headline question asks about HOST-198.51.100.23,
// the flagship "exposed database" scenario. Wording is aligned with the seeded
// cyber_exposure_v1 scenario so these chips reproduce the rehearsed demo.
const EXAMPLES: Record<ReasoningProfile, ExampleQuestion[]> = {
  cyber: [
    {
      text: "How critically exposed is HOST-198.51.100.23 right now, and how serious is it?",
      mode: "simple",
    },
    {
      text: "Correlate HOST-198.51.100.23 across its service, database, and tls scan streams — is the newly-exposed MongoDB reachable without authentication, and what is the exposure?",
      mode: "fanout",
    },
    {
      text: "Compare HOST-198.51.100.23 against its scan baseline — which ports and services are new, and does anything match a known CVE?",
      mode: "fanout",
    },
    {
      text: "Given the latest scan, has the exposure assessment for HOST-198.51.100.23 changed?",
      mode: "memory",
    },
  ],
};

/** The human picks the re-entry stage explicitly (a keyword classifier is
 *  brittle — "reconsider the network stream" carries both a synthesize and a
 *  gather signal); free text rides along as guidance for the chosen stage. */
const CORRECTION_CHIPS: {
  stage: FeedbackDirective["target_stage"];
  label: string;
  hint: string;
}[] = [
  {
    stage: "frame",
    label: "Wrong entity / window",
    hint: "Re-frames the question (name the right entity id in your note), then re-gathers and re-answers.",
  },
  {
    stage: "gather",
    label: "Missing evidence / new info",
    hint: "Re-gathers evidence from scratch — stale citations are discarded — then re-answers.",
  },
  {
    stage: "synthesize",
    label: "Reconsider the answer",
    hint: "Re-runs only the synthesis and verification with your note as guidance (cheapest).",
  },
];

/** Entity ids the cyber demo uses look like HOST-198.51.100.23 — pull them out
 *  of a "wrong entity" note so the directive is structured, not just prose. The
 *  tail must start with a hyphen (the PREFIX-… id convention) but may then carry
 *  dots, so a dotted-IP host id is captured whole; a bare "U.S." is not (no
 *  hyphen). Trailing sentence punctuation is dropped by the \b backtrack. */
function extractEntityIds(text: string): string[] {
  return [...new Set(text.match(/\b[A-Z][A-Z0-9]*(?:-[A-Z0-9.]+)+\b/g) ?? [])];
}

function buildDirective(
  stage: FeedbackDirective["target_stage"],
  text: string,
): FeedbackDirective {
  const directive: FeedbackDirective = {
    source: "human",
    target_stage: stage,
    reason: text,
    guidance: text,
  };
  if (stage === "frame") {
    const ids = extractEntityIds(text);
    if (ids.length) directive.set_entities = ids;
  }
  return directive;
}

interface Props {
  profile: ReasoningProfile;
  onEntitySelect: (entityId: string) => void;
  /** When false, fan-out questions will run single-pass on this backend. */
  fanoutCapable?: boolean;
  /** Pipeline roles from /agents; enriches the live trace's step cards. */
  coreAgents?: CoreReasoningAgent[];
  /** Operator-selected model + effort from the page's RunConfigBar. */
  model?: string;
  effort?: string;
  /** Per-request Anthropic API key override from the page's RunConfigBar;
   *  only meaningful when /ready reports requires_api_key. */
  apiKey?: string;
  /** Lets the page disable the run-config bar while a question is in flight. */
  onBusyChange?: (busy: boolean) => void;
  /** Fires after a job is persisted to localStorage (a fresh answer or a
   *  refine), so the page's job-history container can reload. */
  onJobPersisted?: () => void;
}

/** Imperative surface for the console band's "Ask a question" primary action. */
export interface AskConsoleHandle {
  /** Scrolls the question composer into view and puts the cursor in it. */
  focusComposer: () => void;
}

const AskConsole = forwardRef<AskConsoleHandle, Props>(function AskConsole({
  profile,
  onEntitySelect,
  fanoutCapable,
  coreAgents,
  model,
  effort,
  apiKey,
  onBusyChange,
  onJobPersisted,
}, ref) {
  const [question, setQuestion] = useState("");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [correctionStage, setCorrectionStage] =
    useState<FeedbackDirective["target_stage"]>("synthesize");
  // Interim-finding checkpoint (opt-in per question): the run holds at the
  // gather→synthesize boundary until the operator approves or corrects.
  const [reviewCheckpoint, setReviewCheckpoint] = useState(false);
  const [currentJobId, setCurrentJobId] = useState<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const answerRef = useRef<HTMLDivElement>(null);
  const composerRef = useRef<HTMLTextAreaElement>(null);
  // Mutable mirrors of the thread, so streaming callbacks never depend on
  // stale closure state.
  const turnsRef = useRef<Turn[]>([]);
  const questionTextRef = useRef("");
  const turnSeq = useRef(0);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const latestAnswer = [...turns].reverse().find((turn) => turn.answer)?.answer ?? null;

  // Bring a freshly-produced answer into view instead of leaving the
  // operator scrolled down at the bottom of an ever-growing trace.
  useEffect(() => {
    if (latestAnswer) answerRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [latestAnswer]);

  useEffect(() => {
    onBusyChange?.(busy);
  }, [busy, onBusyChange]);

  useEffect(() => {
    if (!busy) return;
    const started = Date.now();
    const timer: ReturnType<typeof setInterval> = setInterval(
      () => setElapsed(Math.floor((Date.now() - started) / 1000)),
      1000
    );
    return () => clearInterval(timer);
  }, [busy]);

  function syncTurns(next: Turn[]) {
    turnsRef.current = next;
    setTurns([...next]);
  }

  function updateTurn(turnId: string, patch: (turn: Turn) => Turn) {
    turnsRef.current = turnsRef.current.map((turn) =>
      turn.id === turnId ? patch(turn) : turn
    );
    setTurns([...turnsRef.current]);
  }

  /** Persist the finished conversation to localStorage, then notify the page so
   *  the job-history container at the foot of the page reloads. That container
   *  now owns display, reopen and deletion — this component only records. */
  function persistJob(jobId: string) {
    const allEvents = turnsRef.current.flatMap((turn) => turn.progress);
    const finalAnswer =
      [...turnsRef.current].reverse().find((turn) => turn.answer)?.answer ?? null;
    if (!finalAnswer) return;
    saveReasoningJob({
      jobId,
      question: questionTextRef.current,
      askedAt: new Date().toISOString(),
      result: finalAnswer,
      progress: allEvents,
    });
    onJobPersisted?.();
  }

  /** Shared streaming shell (idle/total timeouts, elapsed timer, error
   *  mapping) for both a fresh question and a post-hoc refine turn. */
  async function streamTurn(
    turnId: string,
    start: (
      signal: AbortSignal,
      onProgress: (event: ReasoningProgressEvent) => void,
    ) => Promise<{ jobId: string; result: ReasonResponse }>,
  ) {
    const controller = new AbortController();
    controllerRef.current = controller;

    // Fan-out answers stream progress per stage/analyst and can legitimately
    // run well past any fixed deadline. Instead of a hard total timeout, abort
    // only when the stream goes *silent*: the idle window sits above the
    // backend's 240s per-LLM-call ceiling so a single slow analyst never trips
    // it, while a truly stalled run still fails fast. A generous absolute cap
    // backstops a stream that dribbles progress forever without finishing.
    const IDLE_TIMEOUT_MS = 300_000; // 5 min of no progress = stalled
    const MAX_TOTAL_MS = 1_200_000; // 20 min absolute backstop
    let stalledOut = false;
    let cappedOut = false;
    let idleTimer: ReturnType<typeof setTimeout> | undefined;
    let totalTimer: ReturnType<typeof setTimeout> | undefined;
    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        stalledOut = true;
        controller.abort();
      }, IDLE_TIMEOUT_MS);
    };
    const armTotal = () => {
      clearTimeout(totalTimer);
      totalTimer = setTimeout(() => {
        cappedOut = true;
        controller.abort();
      }, MAX_TOTAL_MS);
    };
    // The interim-finding checkpoint holds the run for operator review with no
    // time limit (server-side). Neither the idle nor the absolute cap may
    // count that review time against the run, or "indefinite" becomes "5
    // minutes". While it holds, both timers are suspended; the next event
    // (the operator's approval/correction) rearms a fresh window.
    let held = false;
    armTotal();
    resetIdle();

    setBusy(true);
    setElapsed(0);
    setError(null);
    try {
      const { jobId, result } = await start(controller.signal, (event) => {
        const holding =
          event.agent === "interim-review" &&
          event.status === "started" &&
          event.details?.awaiting === true;
        if (holding) {
          held = true;
          clearTimeout(idleTimer);
          clearTimeout(totalTimer);
        } else {
          if (held) {
            held = false;
            armTotal();
          }
          resetIdle();
        }
        setCurrentJobId(event.request_id);
        updateTurn(turnId, (turn) => ({ ...turn, progress: [...turn.progress, event] }));
      });
      setCurrentJobId(jobId);
      updateTurn(turnId, (turn) => ({ ...turn, answer: result }));
      persistJob(jobId);
    } catch (caught) {
      if (controller.signal.aborted) {
        if (stalledOut) setError("Reasoning stalled: no progress for 5 minutes. The backend may be stuck — try again.");
        else if (cappedOut) setError("The request exceeded the 20-minute limit and was stopped.");
        else setError(null);
      } else if (caught instanceof ApiError && caught.status === 404) {
        setError("This run is no longer cached on the server (it restarted or evicted the run) — ask the question again.");
      } else {
        setError(caught instanceof Error ? caught.message : "Reasoning request failed.");
      }
    } finally {
      clearTimeout(idleTimer);
      clearTimeout(totalTimer);
      if (controllerRef.current === controller) controllerRef.current = null;
      setBusy(false);
    }
  }

  async function submit() {
    const trimmed = question.trim();
    if (!trimmed || busy) return;
    questionTextRef.current = trimmed;
    setQuestion("");
    setCurrentJobId(null);
    const turnId = `turn-${++turnSeq.current}`;
    syncTurns([
      { id: turnId, kind: "question", text: trimmed, progress: [], answer: null },
    ]);
    await streamTurn(turnId, (signal, onProgress) =>
      askReasoningStream(profile, trimmed, signal, onProgress, {
        model,
        effort,
        api_key: apiKey?.trim() || undefined,
        checkpoint: reviewCheckpoint || undefined,
      })
    );
  }

  /** Approve the interim-finding checkpoint on the live run. A 404 means the
   *  run finished (or timed out past the hold) while clicking — harmless. */
  async function approveCheckpoint() {
    if (!currentJobId) return;
    try {
      await proceedReasoning(profile, currentJobId);
    } catch {
      // The hold already resolved; the trace shows what happened.
    }
  }

  /** "Send a correction" from the checkpoint card: preselect the gather
   *  re-entry (new info / missing evidence) and put the cursor in the box. */
  function focusCorrection() {
    setCorrectionStage("gather");
    composerRef.current?.focus();
  }

  /** Post-hoc correction: re-enter the finished run on the server and stream
   *  the re-run as its own turn. */
  async function runRefine(directive: FeedbackDirective, text: string) {
    if (!currentJobId) return;
    const jobId = currentJobId;
    const turnId = `turn-${++turnSeq.current}`;
    syncTurns([
      ...turnsRef.current,
      {
        id: turnId,
        kind: "correction",
        mode: "refine",
        stage: directive.target_stage,
        text,
        progress: [],
        answer: null,
      },
    ]);
    await streamTurn(turnId, (signal, onProgress) =>
      refineReasoning(profile, jobId, directive, signal, onProgress, {
        model,
        effort,
        api_key: apiKey?.trim() || undefined,
      })
    );
  }

  async function submitCorrection() {
    const text = question.trim();
    if (!text || !currentJobId) return;
    const directive = buildDirective(correctionStage, text);
    if (busy) {
      // Steer the live run: the directive lands at the next stage boundary
      // and its new round streams into the current trace.
      try {
        await sendFeedback(profile, currentJobId, directive);
        setQuestion("");
        syncTurns([
          ...turnsRef.current,
          {
            id: `turn-${++turnSeq.current}`,
            kind: "correction",
            mode: "live",
            stage: correctionStage,
            text,
            progress: [],
            answer: null,
          },
        ]);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 404) {
          // The run finished while typing — fall through to a post-hoc refine.
          setQuestion("");
          await runRefine(directive, text);
        } else {
          setError(caught instanceof Error ? caught.message : "Could not send the correction.");
        }
      }
    } else {
      setQuestion("");
      await runRefine(directive, text);
    }
  }

  function cancel() {
    controllerRef.current?.abort();
  }

  function focusComposer() {
    const el = composerRef.current;
    if (!el) return;
    el.scrollIntoView({ behavior: "smooth", block: "center" });
    el.focus({ preventScroll: true });
  }

  useImperativeHandle(ref, () => ({ focusComposer }), []);

  // A correction can be sent while a run streams (live steer) or after it
  // answered (post-hoc refine re-entry).
  const correctionAvailable = currentJobId !== null && (busy || latestAnswer !== null);
  const chipHint = CORRECTION_CHIPS.find((chip) => chip.stage === correctionStage)?.hint;
  // The turn whose stream is live: the last question/refine turn ("live"
  // corrections ride the question turn's stream, so they never own one).
  const activeStreamTurnId =
    [...turns].reverse().find((turn) => turn.kind === "question" || turn.mode === "refine")?.id ?? null;
  // The live run is holding at the interim-finding checkpoint: the last
  // interim-review event is a "started" that no "completed" has resolved yet.
  const awaitingCheckpoint = (() => {
    if (!busy) return false;
    const activeTurn = turns.find((turn) => turn.id === activeStreamTurnId);
    const checkpointEvents = activeTurn?.progress.filter((event) => event.agent === "interim-review") ?? [];
    const last = checkpointEvents[checkpointEvents.length - 1];
    return !!last && last.status === "started";
  })();

  return (
    <section className="panel reasoning-ask">
      <div className="panel-header">
        <h3>Ask the reasoning agent</h3>
        <div className="reasoning-ask-header-badges">
          {busy && <span className="badge badge-running">Reasoning… {elapsed}s</span>}
          {/* Rendered here (not just inside the live-trace panel below) so the
             id is visible even for a run that streamed zero progress events. */}
          {currentJobId && <JobIdChip jobId={currentJobId} />}
        </div>
      </div>
      <textarea
        ref={composerRef}
        rows={3}
        className={`reasoning-composer${busy ? " is-steerable" : ""}${
          awaitingCheckpoint ? " is-checkpoint" : ""
        }`}
        value={question}
        onChange={(event) => setQuestion(event.target.value)}
        placeholder={
          awaitingCheckpoint
            ? "The run is holding for your review — approve the interim finding in the trace below, or type a correction here…"
            : busy
              ? "Chat with the running agent: correct the entity, add info, or say what to reconsider…"
              : correctionAvailable
                ? "Ask a new question, or type a correction and pick what it should change…"
                : "Ask a question about the active scenario…"
        }
        aria-label="Reasoning question"
      />
      {!busy && (
        <div className="reasoning-chips" aria-label="Example questions">
          {EXAMPLES[profile].map((example) => (
            <button
              key={example.text}
              type="button"
              className={`back-btn reasoning-example reasoning-example-${example.mode}`}
              title={example.text}
              onClick={() => setQuestion(example.text)}
            >
              <span className="reasoning-example-tag">
                {example.mode === "fanout" ? "Fan-out" : example.mode === "memory" ? "Memory" : "Single-pass"}
              </span>
              <span className="reasoning-example-text">{example.text}</span>
            </button>
          ))}
        </div>
      )}
      {correctionAvailable && (
        <div
          className={`reasoning-correction-bar${busy ? " is-live" : ""}`}
          aria-label="Correction target"
        >
          <span className="reasoning-correction-label">
            {busy && <span className="reasoning-live-dot" aria-hidden />}
            {busy ? "Steer the live run:" : "Correct the agent:"}
          </span>
          <div className="reasoning-correction-chips" role="radiogroup">
            {CORRECTION_CHIPS.map((chip) => (
              <button
                key={chip.stage}
                type="button"
                role="radio"
                aria-checked={correctionStage === chip.stage}
                className={`chip reasoning-correction-chip${
                  correctionStage === chip.stage ? " is-selected" : ""
                }`}
                title={chip.hint}
                onClick={() => setCorrectionStage(chip.stage)}
              >
                {chip.label}
              </button>
            ))}
          </div>
          {chipHint && <p className="muted reasoning-correction-hint">{chipHint}</p>}
        </div>
      )}
      {fanoutCapable === false && !busy && (
        <p className="reasoning-fanout-note muted">
          This backend runs single-pass by default — fan-out questions will still answer, but
          the scoped analysts won't run in parallel unless the stack is started with{" "}
          <code>DEEPSENSE_REASONING_FANOUT=1</code>.
        </p>
      )}
      {!busy && (
        <label
          className="reasoning-checkpoint-toggle"
          title="The run pauses after evidence gathering with a concise interim finding — approve it or send a correction before the synthesis call. Auto-continues if you don't respond."
        >
          <input
            type="checkbox"
            checked={reviewCheckpoint}
            onChange={(event) => setReviewCheckpoint(event.target.checked)}
          />
          Pause for review after evidence gathering
          <span className="badge reasoning-checkpoint-toggle-badge">Checkpoint</span>
        </label>
      )}
      <div className="button-row">
        <button className="primary-action" type="button" disabled={!question.trim() || busy} onClick={submit}>
          Ask
        </button>
        {correctionAvailable && (
          <button
            type="button"
            className="reasoning-correction-send"
            disabled={!question.trim()}
            title={busy ? "Applies mid-run at the next stage boundary" : "Re-runs the finished job from the chosen stage"}
            onClick={submitCorrection}
          >
            Send correction
          </button>
        )}
        {busy && <button type="button" onClick={cancel}>Cancel</button>}
      </div>
      {busy && (
        <p className="muted">
          Corrections land at the next stage boundary — a note sent during evidence gathering
          redirects the run before the expensive synthesis call. Long fan-out stages finish first.
        </p>
      )}
      {error && <div className="error-banner">{error}</div>}
      <div className="reasoning-turns">
        {turns.map((turn, index) => {
          const isLast = index === turns.length - 1;
          const streaming = busy && turn.id === activeStreamTurnId;
          return (
            <div key={turn.id} className={`reasoning-turn reasoning-turn-${turn.kind}`}>
              <div className="reasoning-turn-bubble">
                <span className={`badge reasoning-turn-kind reasoning-turn-kind-${turn.mode ?? turn.kind}`}>
                  {turn.kind === "question"
                    ? "Question"
                    : turn.mode === "live"
                      ? "Steered mid-run"
                      : "Correction"}
                </span>
                {turn.stage && (
                  <span className="badge reasoning-turn-stage">
                    {CORRECTION_CHIPS.find((chip) => chip.stage === turn.stage)?.label ?? turn.stage}
                  </span>
                )}
                <span className="reasoning-turn-text">{turn.text}</span>
              </div>
              {turn.mode === "live" && (
                <p className="muted reasoning-turn-note">
                  Queued to the running agent — it applies at the next stage boundary and appears
                  as a new round in the live trace above.
                </p>
              )}
              {(turn.progress.length > 0 || streaming) &&
                (streaming || !turn.answer ? (
                  <ReasoningProgress
                    events={turn.progress}
                    busy={streaming}
                    coreAgents={coreAgents}
                    jobId={currentJobId ?? undefined}
                    onCheckpointProceed={streaming ? approveCheckpoint : undefined}
                    onCheckpointCorrect={streaming ? focusCorrection : undefined}
                  />
                ) : (
                  <Collapsible
                    title="Reasoning trace"
                    count={turn.progress.length}
                    meta={<span className="muted">{traceSummary(turn.answer)}</span>}
                    accent="var(--info)"
                  >
                    <ReasoningProgress
                      events={turn.progress}
                      busy={false}
                      coreAgents={coreAgents}
                      jobId={currentJobId ?? undefined}
                    />
                  </Collapsible>
                ))}
              {turn.answer && (
                <div ref={isLast || turn.answer === latestAnswer ? answerRef : undefined}>
                  <AnswerCard answer={turn.answer} onEntitySelect={onEntitySelect} />
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
});

export default AskConsole;

function traceSummary(answer: ReasonResponse): string {
  const trace = answer.execution_trace;
  if (!trace) return "";
  const calls = trace.llm_calls ?? "—";
  const duration = trace.duration_ms != null ? `${(trace.duration_ms / 1000).toFixed(1)}s` : "—";
  const rounds = trace.refine_rounds ? ` · ${trace.refine_rounds + 1} round(s)` : "";
  return `${calls} model call(s) · ${duration}${rounds}`;
}
