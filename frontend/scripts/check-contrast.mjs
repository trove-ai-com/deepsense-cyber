#!/usr/bin/env node
/**
 * Contrast gate for the reasoning console's two colour planes.
 *
 * Parses the real `:root` / `:root[data-theme="dark"]` declaration blocks out of
 * styles/tokens.css and styles.css, resolves var() chains and rgba(var(--x-rgb), a)
 * composites, then asserts every row of the acceptance table:
 *
 *   adjacent nested surfaces                              >= 1.4:1
 *   neutral card edge, vs its fill and vs its container   >= 2.2:1
 *   accent rail / active edge / focus ring                >= 3:1
 *   --text-muted on every surface it lands on             >= 4.5:1
 *   severity/status hue as chip text, on whatever it sits on >= 4.5:1
 *   light plane                                           token-identical
 *
 * Exits non-zero on any failure. `node scripts/check-contrast.mjs --verbose`
 * prints the resolved colour for every check.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve as resolvePath } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = resolvePath(HERE, "../src");
const VERBOSE = process.argv.includes("--verbose");

/* ---------------------------------------------------------------- parsing -- */

/** Strip /* … *\/ comments so declaration splitting can't trip over them. */
function decomment(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

/** Brace-balanced extraction of every block whose selector matches `selector`. */
function blocks(css, selector) {
  const out = [];
  let i = 0;
  while (i < css.length) {
    const at = css.indexOf(selector, i);
    if (at === -1) break;
    // Must be a statement boundary, and `{` must follow (allowing whitespace).
    const before = css.slice(0, at).trimEnd();
    const boundaryOk = before === "" || /[};]$/.test(before);
    let j = at + selector.length;
    while (j < css.length && /\s/.test(css[j])) j += 1;
    if (!boundaryOk || css[j] !== "{") {
      i = at + selector.length;
      continue;
    }
    let depth = 0;
    let k = j;
    for (; k < css.length; k += 1) {
      if (css[k] === "{") depth += 1;
      else if (css[k] === "}") {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    out.push(css.slice(j + 1, k));
    i = k + 1;
  }
  return out;
}

/** Split a declaration list on top-level `;` (parens may contain `;`-free commas). */
function declarations(body) {
  const map = new Map();
  let depth = 0;
  let buf = "";
  const flush = () => {
    const decl = buf.trim();
    buf = "";
    if (!decl) return;
    const colon = decl.indexOf(":");
    if (colon === -1) return;
    const name = decl.slice(0, colon).trim();
    if (!name.startsWith("--")) return;
    map.set(name, decl.slice(colon + 1).trim());
  };
  for (const ch of body) {
    if (ch === "(") depth += 1;
    else if (ch === ")") depth -= 1;
    if (ch === ";" && depth === 0) flush();
    else buf += ch;
  }
  flush();
  return map;
}

const files = {
  tokens: decomment(readFileSync(resolvePath(SRC, "styles/tokens.css"), "utf8")),
  styles: decomment(readFileSync(resolvePath(SRC, "styles.css"), "utf8")),
};

/* Cascade order. tokens.css is @imported first, so styles.css's `:root` wins for
   same-name light declarations. `:root[data-theme="dark"]` is (0,2,0) and beats
   every `:root` (0,1,0) block regardless of file order; within the dark tier the
   later file (styles.css) wins. */
function merge(...maps) {
  const out = new Map();
  for (const m of maps) for (const [k, v] of m) out.set(k, v);
  return out;
}
const collect = (css, sel) => merge(...blocks(css, sel).map(declarations));

const LIGHT = merge(collect(files.tokens, ":root"), collect(files.styles, ":root"));
const DARK = merge(
  LIGHT,
  collect(files.tokens, ':root[data-theme="dark"]'),
  collect(files.styles, ':root[data-theme="dark"]'),
);

/* -------------------------------------------------------------- resolving -- */

/** Expand var() chains (with fallbacks) to a literal value. */
function resolveValue(value, vars, seen = new Set()) {
  let out = value;
  for (let pass = 0; pass < 12 && out.includes("var("); pass += 1) {
    out = out.replace(/var\(\s*(--[\w-]+)\s*(?:,\s*([^()]*(?:\([^()]*\)[^()]*)*))?\)/g, (_m, name, fallback) => {
      if (seen.has(name)) throw new Error(`circular var: ${name}`);
      if (vars.has(name)) return vars.get(name);
      if (fallback !== undefined) return fallback;
      throw new Error(`undefined var: ${name}`);
    });
  }
  if (out.includes("var(")) throw new Error(`unresolved var chain: ${value}`);
  return out.trim();
}

const token = (name, vars) => {
  if (!vars.has(name)) throw new Error(`missing token: ${name}`);
  return resolveValue(vars.get(name), vars);
};

/* ----------------------------------------------------------------- colour -- */

function parseColor(input, vars) {
  const value = resolveValue(String(input), vars);
  let m = /^#([0-9a-f]{6})$/i.exec(value);
  if (m) {
    const n = parseInt(m[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
  }
  m = /^#([0-9a-f]{3})$/i.exec(value);
  if (m) {
    const [r, g, b] = [...m[1]].map((c) => parseInt(c + c, 16));
    return [r, g, b, 1];
  }
  m = /^rgba?\(([^)]+)\)$/i.exec(value);
  if (m) {
    const parts = m[1].split(",").map((p) => Number(p.trim()));
    if (parts.length === 4) return parts;
    if (parts.length === 3) return [...parts, 1];
  }
  throw new Error(`unparseable colour: ${input} -> ${value}`);
}

/** Alpha-composite `fg` over opaque `bg`. */
function over(fg, bg) {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
    1,
  ];
}

/** WCAG relative luminance. */
function luminance([r, g, b]) {
  const lin = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
}

function contrast(a, b) {
  const [la, lb] = [luminance(a), luminance(b)];
  const [hi, lo] = la > lb ? [la, lb] : [lb, la];
  return (hi + 0.05) / (lo + 0.05);
}

const hex = ([r, g, b]) =>
  `#${[r, g, b].map((c) => Math.round(c).toString(16).padStart(2, "0")).join("").toUpperCase()}`;

/* ------------------------------------------------------------- assertions -- */

const results = [];
let GATE = true;
function check(group, label, actual, min, detail) {
  results.push({ group, label, actual, min, pass: actual + 1e-9 >= min, detail, gate: GATE });
}

/** A translucent tint of `hue` at token-alpha `alpha`, over surface token `base`. */
function tint(hue, alpha, base, vars) {
  const c = parseColor(hue, vars);
  return over([c[0], c[1], c[2], Number(token(alpha, vars))], parseColor(token(base, vars), vars));
}

function planeChecks(planeName, vars) {
  const c = (name) => parseColor(token(name, vars), vars);
  const g = (label) => `${planeName} · ${label}`;

  const field = c("--ds-field");
  const panel = c("--ds-panel");
  const recessed = c("--ds-recessed");
  const surfaces = { "--ds-field": field, "--ds-panel": panel, "--ds-recessed": recessed };

  /* 1 — adjacent nested surfaces >= 1.4:1. These are the only two adjacencies the
     reasoning UI actually paints: page/panel, and panel/recessed alternating. */
  check(g("surfaces"), "--ds-field ↔ --ds-panel", contrast(field, panel), 1.4, `${hex(field)} / ${hex(panel)}`);
  check(g("surfaces"), "--ds-panel ↔ --ds-recessed", contrast(panel, recessed), 1.4, `${hex(panel)} / ${hex(recessed)}`);

  /* 2 — neutral card edge >= 2.2:1 against every surface it can border. */
  const edge = c("--ds-edge");
  for (const [name, s] of Object.entries(surfaces)) {
    check(g("card edge"), `--ds-edge on ${name}`, contrast(edge, s), 2.2, `${hex(edge)} on ${hex(s)}`);
  }

  /* 3 — rails, active edges and the focus ring >= 3:1. */
  for (const line of ["--ds-edge-strong", "--accent"]) {
    const lc = c(line);
    for (const [name, s] of Object.entries(surfaces)) {
      check(g("rail / active edge"), `${line} on ${name}`, contrast(lc, s), 3, `${hex(lc)} on ${hex(s)}`);
    }
  }
  const ringRgba = /rgba?\([^)]+\)/.exec(token("--ds-focus-ring", vars));
  if (!ringRgba) throw new Error("--ds-focus-ring has no rgba() component");
  const ring = over(parseColor(ringRgba[0], vars), panel);
  check(g("rail / active edge"), "--ds-focus-ring over --ds-panel", contrast(ring, panel), 3, `${hex(ring)} on ${hex(panel)}`);

  /* 4 — --text-muted holds AA (4.5) on every surface AND every neutral wash it
     lands on. This is the constraint that caps the dark plane: the wash alphas
     cannot exceed what keeps this row green. */
  const muted = c("--text-muted");
  const mutedOn = {
    "--ds-field": field,
    "--ds-panel": panel,
    "--ds-recessed": recessed,
    "--ds-surface-active": c("--ds-surface-active"),
    "--wash-a1 over --ds-panel": tint(`rgb(${token("--wash-rgb", vars)})`, "--wash-a1", "--ds-panel", vars),
    "--wash-a2 over --ds-panel": tint(`rgb(${token("--wash-rgb", vars)})`, "--wash-a2", "--ds-panel", vars),
    "--wash-a4 over --ds-panel": tint(`rgb(${token("--wash-rgb", vars)})`, "--wash-a4", "--ds-panel", vars),
    // a3 is the meter track (no text) and the collapsible count chip, which sits
    // on --ds-recessed inside .reasoning-collapsible — never on --ds-panel.
    "--wash-a3 over --ds-recessed": tint(`rgb(${token("--wash-rgb", vars)})`, "--wash-a3", "--ds-recessed", vars),
    "--tint-a teal over --ds-panel": tint(`rgb(${token("--ds-teal-rgb", vars)})`, "--tint-a", "--ds-panel", vars),
  };
  for (const [name, bg] of Object.entries(mutedOn)) {
    check(g("--text-muted"), `on ${name}`, contrast(muted, bg), 4.5, `${hex(muted)} on ${hex(bg)}`);
  }

  /* 5 — every severity/status hue as chip text: on the bare panel, on its own
     12% chip tint, and on its own --ds-wash-* semantic fill. The chip tint is
     the binding case — withAlpha() in reasoningStyles.ts appends 0x20 (12.5%). */
  const CHIP_A = 0x20 / 255;
  const hues = [
    ["--ds-severity-critical", "--ds-wash-critical"],
    ["--ds-severity-high", "--ds-wash-high"],
    ["--ds-severity-medium", "--ds-wash-medium"],
    ["--ds-severity-low", "--ds-teal-wash"],
    ["--ds-severity-info", "--ds-wash-info"],
    ["--ds-status-partial", "--ds-wash-partial"],
    ["--info", null],
    ["--viz-purple", null],
    ["--viz-teal", null],
    ["--queued", null],
  ];
  for (const [hue, wash] of hues) {
    const h = c(hue);
    check(g("chip text"), `${hue} on --ds-panel`, contrast(h, panel), 4.5, `${hex(h)} on ${hex(panel)}`);
    const own = over([h[0], h[1], h[2], CHIP_A], panel);
    check(g("chip text"), `${hue} on its 12.5% chip tint`, contrast(h, own), 4.5, `${hex(h)} on ${hex(own)}`);
    if (wash) {
      const washFill = over(parseColor(token(wash, vars), vars), panel);
      check(g("chip text"), `${hue} on ${wash}`, contrast(h, washFill), 4.5, `${hex(h)} on ${hex(washFill)}`);
    }
  }

  /* 6 — elevation substitute: the inset top highlight must read as a line. */
  const liftValue = token("--ds-edge-lift", vars);
  if (liftValue !== "none") {
    const liftRgba = /rgba?\([^)]+\)/.exec(liftValue);
    if (!liftRgba) throw new Error("--ds-edge-lift has no rgba() component");
    const lift = over(parseColor(liftRgba[0], vars), panel);
    check(g("elevation"), "--ds-edge-lift over --ds-panel", contrast(lift, panel), 1.4, `${hex(lift)} on ${hex(panel)}`);
  }

  /* 7 — the modal scrim has to separate the modal from the page under it. */
  const scrimmed = over(parseColor(token("--ds-scrim", vars), vars), field);
  check(g("elevation"), "--ds-panel over scrimmed --ds-field", contrast(panel, scrimmed), 1.4, `${hex(panel)} / ${hex(scrimmed)}`);
}

planeChecks("dark", DARK);

/* The light plane is held to "unchanged", not to the same numbers — its edge
   tokens resolve to --ds-gray-200 by construction (that IS the guarantee), so
   asserting >= 2.2 against it would assert something this change deliberately
   does not deliver. Light ratios are therefore reported but not gated: the rows
   that fail here failed before this change too, and correcting any of them means
   moving the light plane. They are listed so the gap is on the record. */
GATE = false;
planeChecks("light", LIGHT);
GATE = true;

/* 8 — light plane provability: the new tokens must resolve to exactly what the
   rules they replace resolve to today, so light cannot move by construction. */
const gray200 = token("--ds-gray-200", LIGHT);
for (const name of ["--ds-edge", "--ds-edge-soft", "--ds-edge-strong", "--ds-surface-active"]) {
  const actual = token(name, LIGHT);
  results.push({
    group: "light · token identity",
    label: `${name} === --ds-gray-200`,
    actual: actual === gray200 ? 1 : 0,
    min: 1,
    pass: actual === gray200,
    detail: `${actual} vs ${gray200}`,
    gate: true,
  });
}
for (const [name, want] of [["--ds-edge-lift", "none"], ["--ds-scrim", "rgba(5, 7, 25, 0.55)"]]) {
  const actual = token(name, LIGHT);
  results.push({
    group: "light · token identity",
    label: `${name} === ${want}`,
    actual: actual === want ? 1 : 0,
    min: 1,
    pass: actual === want,
    detail: actual,
    gate: true,
  });
}

/* 9 — source hygiene: the specific mis-typed values §6 removes must be gone. */
const styles = files.styles;
const hygiene = [
  ["--surface-3 is never a background", !/background:\s*var\(--surface-3\)/.test(styles)],
  ["no rgba(0, 0, 0, 0.16) code well", !/rgba\(0,\s*0,\s*0,\s*0\.16\)/.test(styles)],
  ["no literal report-overlay scrim", !/rgba\(5,\s*7,\s*25,\s*0\.55\)/.test(styles)],
  ["--reasoning-wash is retired", !/--reasoning-wash/.test(styles)],
  ["panel shadow is tokenised", /--reasoning-panel-shadow:\s*var\(--ds-elevation-panel\)/.test(styles)],
];
for (const [label, ok] of hygiene) {
  results.push({ group: "source hygiene", label, actual: ok ? 1 : 0, min: 1, pass: ok, detail: "", gate: true });
}

/* ---------------------------------------------------------------- report -- */

let failures = 0;
let ungated = 0;
let group = "";
for (const r of results) {
  if (r.group !== group) {
    group = r.group;
    console.log(`\n${group}`);
  }
  if (!r.pass && r.gate) failures += 1;
  if (!r.pass && !r.gate) ungated += 1;
  const mark = r.pass ? "  ok " : r.gate ? "FAIL " : "info ";
  const ratio = r.min === 1 && !r.detail.includes("#") ? "" : `${r.actual.toFixed(2)}:1`.padStart(8);
  const target = r.min === 1 && !r.detail.includes("#") ? "" : ` (min ${r.min})`;
  const detail = VERBOSE && r.detail ? `   ${r.detail}` : "";
  console.log(`${mark}${ratio}${target}  ${r.label}${detail}`);
}

const gated = results.filter((r) => r.gate);
console.log(
  `\n${gated.length - failures}/${gated.length} gated checks passed` +
    (failures ? ` — ${failures} FAILING` : "") +
    (ungated ? `\n${ungated} ungated light-plane rows below target (pre-existing; see note in source)` : ""),
);
process.exit(failures ? 1 : 0);
