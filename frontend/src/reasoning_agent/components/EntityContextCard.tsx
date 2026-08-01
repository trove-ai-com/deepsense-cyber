import { useEffect, useState } from "react";
import { ApiError } from "../../api";
import { getEntityContext, type EntityContext, type ReasoningProfile } from "../reasoningApi";
import { minutesAgo, streamColor } from "../reasoningStyles";
import { LINKED_IDENTITIES } from "../reasoningIdentities";

interface Props {
  profile: ReasoningProfile;
  entityId: string;
  contextBump: number;
  /** The identity chips + free-text input live in this panel's header so the
   *  control sits next to the card it drives. */
  onEntityChange: (entityId: string) => void;
}

function display(value: unknown): string {
  if (value == null || value === "") return "—";
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

const DETECTIONS_PREVIEW = 4;
const REFRESH_MS = 30_000;

export default function EntityContextCard({ profile, entityId, contextBump, onEntityChange }: Props) {
  const [context, setContext] = useState<EntityContext | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [showAllDetections, setShowAllDetections] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const load = (quiet: boolean) => {
      if (!quiet) {
        setContext(null);
        setError(null);
        setNotFound(false);
        setShowAllDetections(false);
      }
      getEntityContext(profile, entityId, controller.signal)
        .then((next) => { setContext(next); setError(null); setNotFound(false); })
        .catch((caught) => {
          if (controller.signal.aborted || quiet) return;
          if (caught instanceof ApiError && caught.status === 404) setNotFound(true);
          else setError(caught instanceof Error ? caught.message : "Entity context could not be loaded.");
        });
    };
    load(false);
    // Quiet refresh keeps "Nm ago" labels and detection lists live without
    // flashing the panel back to its loading state.
    const timer: ReturnType<typeof setInterval> = setInterval(() => load(true), REFRESH_MS);
    return () => { controller.abort(); clearInterval(timer); };
  }, [profile, entityId, contextBump]);

  const core = context?.core ?? {};
  const firstSeen = context?.first_seen_at ?? (core.first_seen_at as unknown);
  const lastSeen = context?.last_seen_at ?? (core.last_seen_at as unknown);
  const detections = context?.recent_detections ?? [];
  return (
    <>
    <section className="panel">
      <div className="panel-header"><h3>Entity context</h3><code>{entityId}</code></div>
      <div className="reasoning-entity-controls" aria-label="Hosts of interest">
        {LINKED_IDENTITIES.map((identity) => (
          <button
            key={identity.id}
            type="button"
            className={`reasoning-identity-chip ${entityId === identity.id ? "active" : ""}`}
            style={{ borderColor: `${streamColor(identity.tag)}66` }}
            onClick={() => onEntityChange(identity.id)}
          >
            <span
              className="reasoning-identity-side"
              style={{ color: streamColor(identity.tag), background: `${streamColor(identity.tag)}1f` }}
            >
              {identity.tag}
            </span>
            {identity.label}
          </button>
        ))}
        <label className="reasoning-entity-input">
          <span>Inspect</span>
          <input
            value={entityId}
            onChange={(event) => onEntityChange(event.target.value)}
            placeholder="Entity identifier…"
          />
        </label>
      </div>
      {error && <p className="error">{error}</p>}
      {notFound && <p className="muted">No context exists for this entity yet. This is normal before its scenario data is seeded.</p>}
      {!context && !error && !notFound && <p className="muted">Loading context…</p>}
      {context && (
        <>
          <div className="metric-grid reasoning-context-metrics">
            <div><strong>{display(context.sources ?? core.seen_in_sources)}</strong><span>Sources</span></div>
            <div><strong title={typeof firstSeen === "string" ? firstSeen : undefined}>{(typeof firstSeen === "string" && minutesAgo(firstSeen)) || display(firstSeen)}</strong><span>First seen</span></div>
            <div><strong title={typeof lastSeen === "string" ? lastSeen : undefined}>{(typeof lastSeen === "string" && minutesAgo(lastSeen)) || display(lastSeen)}</strong><span>Last seen</span></div>
            <div><strong>{display(core.confirmed_findings_count ?? 0)}</strong><span>Confirmed findings</span></div>
          </div>
          {context.latest_banner && <p><strong>Service banner:</strong> {context.latest_banner}</p>}
          {context.latest_db_probe && <p><strong>Database probe:</strong> {context.latest_db_probe}</p>}
          {context.latest_tls && <p><strong>TLS:</strong> {context.latest_tls}</p>}
          {context.latest_http && <p><strong>HTTP:</strong> {context.latest_http}</p>}
          {context.latest_cve && <p><strong>CVE scan:</strong> {context.latest_cve}</p>}
          {context.latest_geo && <p><strong>Geo/ASN:</strong> {context.latest_geo}</p>}
        </>
      )}
    </section>
    {/* Own panel (like Autonomous conclusions below it) — the detections are
       the sidebar's live signal feed, not a footnote of the context card. */}
    <section className="panel">
      <div className="panel-header">
        <h3>Recent detections</h3>
        <span className="chip">{detections.length}</span>
      </div>
      {!context && !error && !notFound && <p className="muted">Loading detections…</p>}
      {(notFound || (context && detections.length === 0)) && (
        <p className="muted">No recent detections for this entity yet.</p>
      )}
      {detections.length > 0 && (
        <>
          <div className="reasoning-detections">{(showAllDetections
            ? detections
            : detections.slice(0, DETECTIONS_PREVIEW)
          ).map((detection, index) => {
            const podType = detection.pod_type ?? "event";
            const color = streamColor(podType);
            return (
              <div
                key={`${detection.event_id ?? "detection"}-${index}`}
                style={{ borderLeftColor: color }}
              >
                <div className="reasoning-detection-head">
                  <span
                    className="chip reasoning-detection-type"
                    style={{ color, borderColor: `${color}59`, background: `${color}1f` }}
                  >
                    {podType.replace(/_/g, " ")}
                  </span>
                  <small className="reasoning-detection-time" title={detection.timestamp ?? undefined}>
                    {(detection.timestamp && minutesAgo(detection.timestamp)) || detection.timestamp || ""}
                  </small>
                </div>
                <p className="reasoning-detection-summary">{detection.summary ?? display(detection)}</p>
              </div>
            );
          })}</div>
          {detections.length > DETECTIONS_PREVIEW && (
            <button
              type="button"
              className="reasoning-more-btn"
              onClick={() => setShowAllDetections((value) => !value)}
            >
              {showAllDetections
                ? "Show fewer"
                : `Show ${detections.length - DETECTIONS_PREVIEW} more`}
            </button>
          )}
        </>
      )}
    </section>
    </>
  );
}
