// Model + effort options for the reasoning demo's run-config bar. Kept in its
// own module (mirrors reasoningIdentities.ts) so RunConfigBar, AskConsole, and
// Reasoning.tsx can all import it without a circular dependency.
export const MODEL_OPTIONS = [
  { id: "claude-opus-4-8", label: "Opus 4.8 (recommended)" },
  { id: "claude-sonnet-5", label: "Sonnet 5" },
  { id: "claude-haiku-4-5", label: "Haiku 4.5 (quicker results)" },
  { id: "claude-fable-5", label: "Fable 5 (high intensity)" },
] as const;

export const EFFORT_OPTIONS = [
  { id: "low", label: "Low" },
  { id: "medium", label: "Medium" },
  { id: "high", label: "High" },
  { id: "max", label: "Max" },
] as const;

export const DEFAULT_MODEL = "claude-opus-4-8";
export const DEFAULT_EFFORT = "medium";
