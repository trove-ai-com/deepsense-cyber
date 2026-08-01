import { useEffect, useState, type CSSProperties, type ReactNode } from "react";

interface Props {
  title: string;
  /** Count shown as a chip in the summary so its size reads while collapsed. */
  count?: number;
  /** Right-aligned status chip (e.g. a badge). */
  badge?: ReactNode;
  /** Right-aligned muted hint next to the badge. */
  meta?: ReactNode;
  /** Left accent-bar + chevron color; defaults to the theme accent. */
  accent?: string;
  defaultOpen?: boolean;
  /** Bump this counter to force the section open (e.g. before scrolling to a
   *  row inside it); the user can still close it again afterwards. */
  forceOpenSignal?: number;
  children: ReactNode;
}

/**
 * A styled, accessible disclosure built on native <details> — keyboard support
 * and open/close state come for free. Used to fold the AnswerCard's many
 * secondary sections into a scannable accordion with count badges.
 */
export default function Collapsible({
  title, count, badge, meta, accent, defaultOpen, forceOpenSignal, children,
}: Props) {
  const [open, setOpen] = useState(Boolean(defaultOpen));
  useEffect(() => {
    if (forceOpenSignal) setOpen(true);
  }, [forceOpenSignal]);
  const style = accent ? ({ "--section-accent": accent } as CSSProperties) : undefined;
  return (
    <details
      className="reasoning-collapsible"
      open={open}
      onToggle={(event) => {
        // Nested <details> (e.g. history items) fire toggle too — only track our own.
        if (event.target === event.currentTarget) {
          setOpen((event.target as HTMLDetailsElement).open);
        }
      }}
      style={style}
    >
      <summary className="reasoning-collapsible-summary">
        <svg
          className="reasoning-collapsible-chevron"
          viewBox="0 0 24 24"
          width="14"
          height="14"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden
        >
          <path d="M9 6l6 6-6 6" />
        </svg>
        <span className="reasoning-collapsible-title">{title}</span>
        {count != null && <span className="reasoning-collapsible-count">{count}</span>}
        {(badge || meta) && (
          <span className="reasoning-collapsible-meta">
            {meta}
            {badge}
          </span>
        )}
      </summary>
      <div className="reasoning-collapsible-body">{children}</div>
    </details>
  );
}
