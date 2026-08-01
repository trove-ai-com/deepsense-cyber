import { EFFORT_OPTIONS, MODEL_OPTIONS } from "../reasoningConfig";

interface Props {
  model: string;
  effort: string;
  onModelChange: (model: string) => void;
  onEffortChange: (effort: string) => void;
  disabled?: boolean;
  /** True when /ready reports no server-side ANTHROPIC_API_KEY and no local
   *  Claude CLI OAuth login — every /reason call will otherwise fail. */
  requiresApiKey?: boolean;
  apiKey: string;
  onApiKeyChange: (apiKey: string) => void;
  /** Paste a previous job id (exact or short-prefix) to reopen it in
   *  AskConsole's "Previous reasoning jobs" list below. */
  jobLookupValue: string;
  onJobLookupChange: (value: string) => void;
  onJobLookupSubmit: () => void;
  jobLookupError?: string | null;
  /** Disabled until at least one job has been answered in this browser. */
  jobLookupDisabled?: boolean;
}

export default function RunConfigBar({
  model,
  effort,
  onModelChange,
  onEffortChange,
  disabled,
  requiresApiKey,
  apiKey,
  onApiKeyChange,
  jobLookupValue,
  onJobLookupChange,
  onJobLookupSubmit,
  jobLookupError,
  jobLookupDisabled,
}: Props) {
  return (
    <div className="reasoning-run-config">
      <label>
        Model
        <select
          value={model}
          disabled={disabled}
          onChange={(event) => onModelChange(event.target.value)}
        >
          {MODEL_OPTIONS.map((option) => (
            <option key={option.id} value={option.id}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
      <label>
        Effort
        <select
          value={effort}
          disabled={disabled}
          onChange={(event) => onEffortChange(event.target.value)}
        >
          {EFFORT_OPTIONS.map((option) => (
            <option key={option.id} value={option.id}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
      {requiresApiKey && (
        <label className="reasoning-api-key-field">
          Anthropic API key
          <input
            type="password"
            value={apiKey}
            disabled={disabled}
            onChange={(event) => onApiKeyChange(event.target.value)}
            placeholder="sk-ant-…"
            autoComplete="off"
            aria-label="Anthropic API key"
          />
          <span className="muted reasoning-api-key-hint">
            No Claude CLI login or ANTHROPIC_API_KEY found on the server — sent with each
            question, never stored server-side.
          </span>
        </label>
      )}
      <div className="reasoning-job-lookup-field">
        <label>
          Find job
          <input
            type="text"
            value={jobLookupValue}
            disabled={jobLookupDisabled}
            onChange={(event) => onJobLookupChange(event.target.value)}
            onKeyDown={(event) => { if (event.key === "Enter") onJobLookupSubmit(); }}
            placeholder="Paste a job id…"
            aria-label="Find a previous reasoning job by id"
          />
        </label>
        <button type="button" onClick={onJobLookupSubmit} disabled={!jobLookupValue.trim() || jobLookupDisabled}>
          Load job
        </button>
        {jobLookupError && <span className="muted reasoning-job-lookup-error">{jobLookupError}</span>}
      </div>
    </div>
  );
}
