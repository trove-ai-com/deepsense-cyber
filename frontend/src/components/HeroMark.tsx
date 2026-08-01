import { useState, type CSSProperties } from "react";

/**
 * The DeepSense mark, inlined so it can animate. On the reasoning console band
 * it renders well above 96 px, so it takes the guides variant (§2.3) reversed
 * for the ink surface (§2.6): guides in mint at 50%, signal lines at 60%, core
 * in pure white so the resolved point is the brightest element.
 *
 * The entrance animates the brand thesis literally — four disconnected sources
 * fire signals that converge on a single resolved core, which is exactly what
 * the reasoning agent does: many streams of evidence → one cited conclusion. It
 * plays once on mount and settles, then replays on demand: hovering the mark
 * bumps `play`, which re-keys the <svg> so React remounts it and every CSS
 * animation restarts from its first frame. It is NOT a loop, so it stays clear
 * of §2.5's "no loading spinner" rule. All motion is CSS (see styles.css "Mark
 * convergence") and is neutralised by the reduced-motion guard, which leaves the
 * fully-resolved mark on screen.
 *
 * Geometry is copied verbatim from mark-reversed.svg — §2.1's radii and fan
 * angles must not be altered, and animating opacity/transform/dash does not
 * alter them.
 */
export default function HeroMark() {
  // Bumped on hover to re-key the <svg> and replay the convergence sequence.
  const [play, setPlay] = useState(0);
  // Fan order, outer-to-inner, so the stagger reads as a sweep.
  const sources = [
    { x: -53.7, y: 31.0 },
    { x: -61.1, y: 10.8 },
    { x: -61.1, y: -10.8 },
    { x: -53.7, y: -31.0 },
  ];
  const signals = [
    { x1: -48.5, y1: 28.0, x2: -20.8, y2: 12.0 },
    { x1: -55.2, y1: 9.7, x2: -23.6, y2: 4.2 },
    { x1: -55.2, y1: -9.7, x2: -23.6, y2: -4.2 },
    { x1: -48.5, y1: -28.0, x2: -20.8, y2: -12.0 },
  ];
  return (
    <svg
      key={play}
      onMouseEnter={() => setPlay((n) => n + 1)}
      className="hero-mark"
      viewBox="-82 -77 164 154"
      width="164"
      height="154"
      aria-hidden="true"
      focusable="false"
    >
      <g
        className="mk-guides"
        stroke="#7FC3AC"
        strokeWidth="0.7"
        fill="none"
        strokeDasharray="2 2.7"
      >
        <circle cx="0" cy="0" r="62" />
        <circle cx="0" cy="0" r="24" />
        <line x1="-78" y1="0" x2="78" y2="0" />
        <line x1="0" y1="-73" x2="0" y2="73" />
        <line x1="0" y1="0" x2="-53.7" y2="31.0" />
        <line x1="0" y1="0" x2="-61.1" y2="10.8" />
        <line x1="0" y1="0" x2="-61.1" y2="-10.8" />
        <line x1="0" y1="0" x2="-53.7" y2="-31.0" />
      </g>

      {signals.map((s, i) => (
        <line
          key={`sig-${i}`}
          className="mk-signal"
          style={{ "--i": i } as CSSProperties}
          x1={s.x1}
          y1={s.y1}
          x2={s.x2}
          y2={s.y2}
          stroke="#7FC3AC"
          strokeWidth="2.4"
          pathLength={100}
        />
      ))}

      {sources.map((s, i) => (
        <circle
          key={`src-${i}`}
          className="mk-source"
          style={{ "--i": i } as CSSProperties}
          cx={s.x}
          cy={s.y}
          r="5.5"
          fill="#7FC3AC"
        />
      ))}

      <circle className="mk-ring" cx="0" cy="0" r="18" fill="none" stroke="#7FC3AC" strokeWidth="2.4" />
      <circle className="mk-core" cx="0" cy="0" r="9.5" fill="#FFFFFF" />
    </svg>
  );
}
