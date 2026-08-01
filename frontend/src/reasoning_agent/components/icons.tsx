// Shared inline SVG icons for the reasoning UI. One consistent set (stroke 2,
// 24-unit viewBox, currentColor) instead of platform-dependent unicode glyphs.

import type { ReactNode } from "react";

interface IconProps {
  size?: number;
}

function Svg({ size = 13, filled = false, children }: IconProps & { filled?: boolean; children: ReactNode }) {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill={filled ? "currentColor" : "none"}
      stroke={filled ? "none" : "currentColor"}
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden
      focusable="false"
    >
      {children}
    </svg>
  );
}

export function IconCheck({ size }: IconProps) {
  return <Svg size={size}><path d="M5 13l4 4L19 7" /></Svg>;
}

export function IconBang({ size }: IconProps) {
  return <Svg size={size}><path d="M12 5v9" /><path d="M12 18h.01" /></Svg>;
}

export function IconDash({ size }: IconProps) {
  return <Svg size={size}><path d="M6 12h12" /></Svg>;
}

export function IconDot({ size }: IconProps) {
  return <Svg size={size} filled><circle cx="12" cy="12" r="5" /></Svg>;
}

export function IconCircle({ size }: IconProps) {
  return <Svg size={size}><circle cx="12" cy="12" r="8" /></Svg>;
}

/** Corner-down-right arrow: "builds on" lineage. */
export function IconBuildsOn({ size }: IconProps) {
  return <Svg size={size}><path d="M5 4v7a4 4 0 004 4h10" /><path d="M15 11l4 4-4 4" /></Svg>;
}

/** Pencil: "revises" lineage. */
export function IconRevise({ size }: IconProps) {
  return <Svg size={size}><path d="M17 3a2.85 2.85 0 114 4L7.5 20.5 2 22l1.5-5.5z" /></Svg>;
}

/** Lightning bolt: contradiction / tension. */
export function IconZap({ size }: IconProps) {
  return <Svg size={size}><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z" /></Svg>;
}

export function IconArrowRight({ size }: IconProps) {
  return <Svg size={size}><path d="M5 12h14" /><path d="M13 6l6 6-6 6" /></Svg>;
}

/** Diamond: timeline motif marker. */
export function IconDiamond({ size }: IconProps) {
  return <Svg size={size}><path d="M12 3l9 9-9 9-9-9z" /></Svg>;
}

/** Keyboard: interactive (operator-asked) origin. */
export function IconKeyboard({ size }: IconProps) {
  return (
    <Svg size={size}>
      <rect x="2" y="6" width="20" height="12" rx="2" />
      <path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M8 14h8" />
    </Svg>
  );
}

/** Target: autonomous watch-loop origin. */
export function IconAuto({ size }: IconProps) {
  return (
    <Svg size={size}>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="2.5" fill="currentColor" stroke="none" />
    </Svg>
  );
}

export function IconPlay({ size }: IconProps) {
  return <Svg size={size} filled><path d="M8 5v14l11-7z" /></Svg>;
}

/** Shield: verifier / operator-confirmed trust signals. */
export function IconShield({ size }: IconProps) {
  return <Svg size={size}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></Svg>;
}

/** Map a reasoning lifecycle status to its icon. */
export function StatusIcon({ status, size }: { status: string; size?: number }) {
  if (status === "completed") return <IconCheck size={size} />;
  if (status === "failed") return <IconBang size={size} />;
  if (status === "skipped") return <IconDash size={size} />;
  if (status === "started" || status === "progress") return <IconDot size={size} />;
  return <IconCircle size={size} />;
}
