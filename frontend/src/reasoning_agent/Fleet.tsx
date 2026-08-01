import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import FleetInventory from "./components/FleetInventory";
import { getFleet, type FleetHost } from "./reasoningApi";

const REFRESH_MS = 15_000;

/** Fleet view: the scanned-host inventory (the raw scan-data table) with a
 *  per-host exposure grade. Clicking a host hands it to the reasoning console. */
export default function Fleet() {
  const [hosts, setHosts] = useState<FleetHost[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const controller = new AbortController();
    const load = () => getFleet(controller.signal)
      .then((res) => { setHosts(res.hosts); setError(null); })
      .catch((caught) => { if (!controller.signal.aborted) setError(caught instanceof Error ? caught.message : "Fleet inventory could not be loaded."); });
    void load();
    const timer = setInterval(load, REFRESH_MS);
    return () => { controller.abort(); clearInterval(timer); };
  }, []);

  const gradeF = hosts?.filter((h) => h.exposure_grade === "F").length ?? 0;

  return (
    <div className="job-detail reasoning-page">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Attack-surface inventory</p>
          <h2>The whole fleet, ranked by exposure.</h2>
          <p className="muted reasoning-intro">
            Every scanned host, scored by the same deterministic engine that powers the
            reasoning console. {gradeF > 0 && <><strong>{gradeF} host{gradeF === 1 ? "" : "s"}</strong> at grade F. </>}
            Click any host to reason over its scan streams.
          </p>
        </div>
      </div>
      {error && <p className="error">{error}</p>}
      {!hosts && !error && <p className="muted">Loading fleet inventory…</p>}
      {hosts && (
        <FleetInventory
          hosts={hosts}
          onInspect={(entityId) => navigate(`/reasoning?host=${encodeURIComponent(entityId)}`)}
        />
      )}
    </div>
  );
}
