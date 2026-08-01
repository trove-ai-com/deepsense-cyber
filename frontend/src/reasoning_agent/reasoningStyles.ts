// Colors are read from the CSS custom properties in styles.css (:root) —
// that stylesheet is the single source of truth for the palette, not this
// file.
//
// These tokens are NOT theme-invariant: styles/tokens.css redefines
// --ds-severity-*, --ds-status-partial, --ds-stage-* and --accent under
// :root[data-theme="dark"], and every token below resolves through one of them.
// The cache is therefore keyed on the active theme — caching unconditionally
// meant that after a light→dark toggle every severity chip, confidence readout
// and stream-coloured rail kept its light-plane hue (#8F1F1F text on #8F1F1F20
// over a dark card is ~1.5:1).
export interface CategoryStyle {
  color: string;
  label: string;
  bg: string;
}

function cssVar(name: string, fallback: string): string {
  if (typeof document === "undefined") return fallback;
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

interface Palette {
  error: string;
  warning: string;
  high: string;
  accent: string;
  info: string;
  queued: string;
  vizPurple: string;
  vizTeal: string;
}

let cached: Palette | null = null;
let cachedTheme: string | null = null;

function activeTheme(): string {
  if (typeof document === "undefined") return "light";
  return document.documentElement.dataset.theme ?? "light";
}

function palette(): Palette {
  const theme = activeTheme();
  if (!cached || cachedTheme !== theme) {
    cachedTheme = theme;
    cached = {
      // DeepSense design-system fallbacks (light-plane values); the live CSS
      // custom properties override these whenever the DOM is present.
      error: cssVar("--error", "#8F1F1F"),
      warning: cssVar("--warning", "#9C6C00"),
      high: cssVar("--high", "#B4531B"),
      accent: cssVar("--accent", "#0F6E56"),
      info: cssVar("--info", "#1D4ED8"),
      queued: cssVar("--queued", "#6B6A65"),
      vizPurple: cssVar("--viz-purple", "#6D28D9"),
      vizTeal: cssVar("--viz-teal", "#0F6E56"),
    };
  }
  return cached;
}

/** Same color + ~12% alpha, for chip backgrounds.
 *
 * This appends a hex alpha pair to the token's own value, which is only safe
 * because getComputedStyle preserves the *authored* text of a custom property —
 * it does not normalise `#RRGGBB` into `rgb(...)` the way it does for real
 * colour properties. A future token authored as `rgb()`/`hsl()` would silently
 * produce a malformed colour here and render the chip transparent.
 *
 * The alpha is capped at ~12%: a chip renders its hue as text on this fill, so
 * every point of alpha lightens the background and costs text contrast on the
 * dark plane. The dark severity hues in tokens.css are chosen to hold 4.5:1
 * against exactly this fill over --ds-panel; raising it here breaks that. */
function withAlpha(hex: string): string {
  return `${hex}20`;
}

/** Chip presentation: hue text on a ~12% tint of itself, plus a hue border.
 *
 * The border is what makes the chip a distinct object. It carries no text, so it
 * can run at full hue strength — unlike the fill, which is bounded from above by
 * the text contrast it has to preserve. On the dark plane the fill is only
 * 1.2–1.3:1 off the card, so without the border the chip has no edge at all. */
export function chipStyle(style: CategoryStyle): {
  color: string;
  background: string;
  border: string;
} {
  return { color: style.color, background: style.bg, border: `1px solid ${style.color}` };
}

export function severityStyle(severity?: string | null): CategoryStyle {
  const p = palette();
  const unknown: CategoryStyle = { color: p.queued, label: "Unknown", bg: withAlpha(p.queued) };
  if (!severity) return unknown;
  const styles: Record<string, CategoryStyle> = {
    critical: { color: p.error, label: "Critical", bg: withAlpha(p.error) },
    high: { color: p.high, label: "High", bg: withAlpha(p.high) },
    medium: { color: p.warning, label: "Medium", bg: withAlpha(p.warning) },
    low: { color: p.queued, label: "Low", bg: withAlpha(p.queued) },
    informational: { color: p.info, label: "Informational", bg: withAlpha(p.info) },
  };
  return styles[severity.toLowerCase()] ?? { ...unknown, label: severity };
}

/** Exposure/fleet letter grade → a CategoryStyle drawn from the WCAG-audited
 *  severity/accent hues, so the A–F chips and the exposure meter reuse the same
 *  tokens the contrast gate already verifies (never a hardcoded colour):
 *  A/B good → accent (teal), C → medium/partial gold, D → high orange,
 *  F → critical red. Resolves to a real hex via palette(), so a chip's inline
 *  tint (color + withAlpha bg + full-hue border via chipStyle) renders. */
export function gradeStyle(grade?: string | null): CategoryStyle {
  const p = palette();
  const g = (grade ?? "").toUpperCase();
  const styles: Record<string, CategoryStyle> = {
    A: { color: p.accent, label: "A", bg: withAlpha(p.accent) },
    B: { color: p.accent, label: "B", bg: withAlpha(p.accent) },
    C: { color: p.warning, label: "C", bg: withAlpha(p.warning) },
    D: { color: p.high, label: "D", bg: withAlpha(p.high) },
    F: { color: p.error, label: "F", bg: withAlpha(p.error) },
  };
  return styles[g] ?? { color: p.warning, label: g || "?", bg: withAlpha(p.warning) };
}

export function planStyle(plan?: string): CategoryStyle {
  const p = palette();
  const unknown: CategoryStyle = { color: p.queued, label: "Unknown", bg: withAlpha(p.queued) };
  if (!plan) return unknown;
  const styles: Record<string, CategoryStyle> = {
    FANOUT: { color: p.info, label: "Fanout", bg: withAlpha(p.info) },
    SIMPLE: { color: p.accent, label: "Simple", bg: withAlpha(p.accent) },
    FALLBACK: { color: p.warning, label: "Fallback", bg: withAlpha(p.warning) },
  };
  return styles[plan.toUpperCase()] ?? { ...unknown, label: plan };
}

export function confidenceColor(score: number): string {
  const p = palette();
  if (score >= 0.8) return p.accent;
  if (score >= 0.6) return p.warning;
  return p.error;
}

/** Deterministic color per stream name (stable across renders). */
export function streamColor(stream: string): string {
  const p = palette();
  const streamPalette = [p.info, p.accent, p.warning, p.vizPurple, p.vizTeal, p.error];
  let hash = 0;
  for (let i = 0; i < stream.length; i += 1) hash = (hash * 31 + stream.charCodeAt(i)) >>> 0;
  return streamPalette[hash % streamPalette.length];
}

/** "Nm ago" label from an ISO timestamp; null when unparseable. */
export function minutesAgo(iso?: string | null): string | null {
  if (!iso) return null;
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return null;
  const minutes = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.round(minutes / 60)}h ago`;
}
