import { useMemo, useState } from "react";
import type { FleetHost } from "../reasoningApi";
import { chipStyle, gradeStyle } from "../reasoningStyles";

interface Props {
  hosts: FleetHost[];
  onInspect: (entityId: string) => void;
}

/** The scanned-host inventory table (mirrors the raw scan-data table): one row
 *  per host, filterable, with a per-host exposure grade/score from the same
 *  scorer the reasoning agent uses. A row → loads that host into the console. */
export default function FleetInventory({ hosts, onInspect }: Props) {
  const [filter, setFilter] = useState("");

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter((h) =>
      [h.ip, h.org, h.asn, h.country, h.city, h.product, h.version, h.exposure_grade, h.top_factor]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [hosts, filter]);

  const atRisk = hosts.filter((h) => h.exposure_score >= 45).length;

  return (
    <section className="panel">
      <div className="panel-header">
        <h3>Fleet inventory</h3>
        <span className="chip">{filtered.length} of {hosts.length} hosts</span>
      </div>
      <p className="muted reasoning-collapsible-lede">
        {atRisk} host{atRisk === 1 ? "" : "s"} at grade C or worse. Each row is scored by the same
        deterministic attack-surface engine the reasoning agent uses — click a host to reason over it.
      </p>
      <input
        className="reasoning-fleet-filter"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="Filter hosts by ip, org, ASN, product, grade…"
        aria-label="Filter hosts"
      />
      <div className="reasoning-fleet-scroll">
        <table className="reasoning-table reasoning-fleet-table">
          <thead>
            <tr>
              <th>Exposure</th><th>IP</th><th>Port</th><th>Product</th><th>Version</th>
              <th>Org</th><th>ASN</th><th>Geo</th><th>Top factor</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((h) => (
              <tr key={h.entity_id} className="reasoning-fleet-row" onClick={() => onInspect(h.entity_id)} title="Reason over this host">
                <td>
                  <span className="reasoning-fleet-grade" style={chipStyle(gradeStyle(h.exposure_grade))}>
                    {h.exposure_grade}
                  </span>
                  <span className="muted reasoning-fleet-score">{h.exposure_score}</span>
                </td>
                <td><code>{h.ip}</code></td>
                <td>{h.port ?? "—"}</td>
                <td>{h.product ?? "—"}</td>
                <td><code>{h.version ?? "—"}</code></td>
                <td>{h.org ?? "—"}</td>
                <td>{h.asn ?? "—"}</td>
                <td className="muted">{[h.city, h.country].filter(Boolean).join(", ") || "—"}</td>
                <td className="muted reasoning-fleet-factor">{h.top_factor ?? "—"}</td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr><td colSpan={9} className="muted">No hosts match “{filter}”.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
