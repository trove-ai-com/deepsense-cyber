/**
 * Parse inline markdown tokens (`code`, **bold**, *italic*) in a string and
 * return a mixed array of strings and JSX elements for inline rendering.
 */
function renderInline(text: string): (string | JSX.Element)[] {
  const out: (string | JSX.Element)[] = [];
  const re = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let key = 0;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith("`")) {
      out.push(
        <code key={key++} className="overview-inline-code">
          {tok.slice(1, -1)}
        </code>
      );
    } else if (tok.startsWith("**")) {
      out.push(
        <strong key={key++} className="overview-inline-strong">
          {tok.slice(2, -2)}
        </strong>
      );
    } else {
      out.push(<em key={key++}>{tok.slice(1, -1)}</em>);
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map((cell) => cell.trim());
}

function isTableSeparatorRow(line: string): boolean {
  const cells = splitTableRow(line);
  return cells.length > 0 && cells.every((cell) => /^:?-+:?$/.test(cell));
}

function tableAlign(separatorCell: string): "left" | "right" | "center" | undefined {
  const left = separatorCell.startsWith(":");
  const right = separatorCell.endsWith(":");
  if (left && right) return "center";
  if (right) return "right";
  if (left) return "left";
  return undefined;
}

const HEADING_RE = /^(#{1,6})\s+/;
const BULLET_RE = /^[-*]\s+/;
const ORDERED_RE = /^(\d+)\.\s+/;

function isTableStart(line: string, nextLine: string | undefined): boolean {
  return line.includes("|") && nextLine != null && isTableSeparatorRow(nextLine);
}

/**
 * Lightweight markdown renderer. Handles headings (# through ######), bullet
 * and numbered lists, GFM pipe tables, and paragraphs. Heading levels are
 * offset by +2 so # -> h3 and ## -> h4 to fit the surrounding UI hierarchy.
 *
 * Extracted verbatim from the deepsense-core-engine frontend's
 * OverviewMarkdown.tsx (the pure MarkdownView function).
 */
export function MarkdownView({ source }: { source: string }) {
  const blocks: JSX.Element[] = [];
  const lines = source.split("\n");
  let i = 0;
  let key = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (!line.trim()) {
      i++;
      continue;
    }

    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      const level = h[1].length;
      const Tag = (`h${Math.min(level + 2, 6)}` as unknown) as keyof JSX.IntrinsicElements;
      blocks.push(
        <Tag key={key++} className="overview-heading">
          {renderInline(h[2])}
        </Tag>
      );
      i++;
      continue;
    }

    if (BULLET_RE.test(line)) {
      const items: string[] = [];
      while (i < lines.length && BULLET_RE.test(lines[i])) {
        items.push(lines[i].replace(BULLET_RE, ""));
        i++;
      }
      blocks.push(
        <ul key={key++} className="overview-list">
          {items.map((it, k) => (
            <li key={k}>{renderInline(it)}</li>
          ))}
        </ul>
      );
      continue;
    }

    const ol = ORDERED_RE.exec(line);
    if (ol) {
      const start = parseInt(ol[1], 10);
      const items: string[] = [];
      while (i < lines.length && ORDERED_RE.test(lines[i])) {
        items.push(lines[i].replace(ORDERED_RE, ""));
        i++;
      }
      blocks.push(
        <ol key={key++} className="overview-list overview-list-ordered" start={Number.isNaN(start) ? undefined : start}>
          {items.map((it, k) => (
            <li key={k}>{renderInline(it)}</li>
          ))}
        </ol>
      );
      continue;
    }

    if (isTableStart(line, lines[i + 1])) {
      const headerCells = splitTableRow(line);
      const aligns = splitTableRow(lines[i + 1]).map(tableAlign);
      i += 2;
      const rows: string[][] = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        lines[i].includes("|") &&
        !HEADING_RE.test(lines[i]) &&
        !BULLET_RE.test(lines[i]) &&
        !ORDERED_RE.test(lines[i])
      ) {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      blocks.push(
        <div key={key++} className="overview-table-container">
          <table className="overview-table">
            <thead>
              <tr>
                {headerCells.map((cell, ci) => (
                  <th key={ci} style={aligns[ci] ? { textAlign: aligns[ci] } : undefined}>
                    {renderInline(cell)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, ri) => (
                <tr key={ri}>
                  {row.map((cell, ci) => (
                    <td key={ci} style={aligns[ci] ? { textAlign: aligns[ci] } : undefined}>
                      {renderInline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !HEADING_RE.test(lines[i]) &&
      !BULLET_RE.test(lines[i]) &&
      !ORDERED_RE.test(lines[i]) &&
      !isTableStart(lines[i], lines[i + 1])
    ) {
      para.push(lines[i]);
      i++;
    }
    if (para.length) {
      blocks.push(<p key={key++}>{renderInline(para.join(" "))}</p>);
    }
  }

  return <div className="overview-markdown">{blocks}</div>;
}