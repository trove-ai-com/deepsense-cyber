// Hosts of interest for the cyber attack-surface demo. Shared by Reasoning.tsx
// (quick-select identity chips) and ReasoningProgress.tsx (scoped-analyst lane
// labels) — kept in its own module so neither imports the other. `tag` is a
// free-text service-class label used only for a color accent (via streamColor),
// no longer a fixed physical/cyber binary.
export const LINKED_IDENTITIES = [
  { id: "HOST-198.51.100.23", label: "HOST-198.51.100.23", tag: "database" },
  { id: "HOST-203.0.113.44", label: "HOST-203.0.113.44", tag: "web" },
] as const;
