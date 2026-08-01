import { useCallback, useEffect, useState } from "react";
import { confirmFinding, getFindings, type Finding } from "../reasoningApi";
import { confidenceColor, severityStyle } from "../reasoningStyles";

interface Props {
  onEntitySelect: (entityId: string) => void;
  onConfirmed: () => void;
}

export default function FindingsBoard({ onEntitySelect, onConfirmed }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [updating, setUpdating] = useState<string | null>(null);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await getFindings(signal);
      setFindings(response.findings);
      setError(null);
    } catch (caught) {
      if (!signal?.aborted) setError(caught instanceof Error ? caught.message : "Findings could not be loaded.");
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    const timer: ReturnType<typeof setInterval> = setInterval(() => void refresh(controller.signal), 5000);
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [refresh]);

  async function setConfirmation(finding: Finding, confirmed: boolean) {
    setUpdating(finding.finding_id);
    setError(null);
    try {
      await confirmFinding(finding.finding_id, confirmed);
      setFindings((rows) => rows.map((row) => row.finding_id === finding.finding_id ? { ...row, confirmed } : row));
      if (confirmed) onConfirmed();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Finding could not be updated.");
    } finally {
      setUpdating(null);
    }
  }

  return (
    <section className="panel reasoning-findings">
      <div className="panel-header">
        <h3>Monitoring findings</h3>
        <span className="chip">{findings.length}</span>
      </div>
      {error && <p className="error">{error}</p>}
      {findings.length === 0 && !error ? (
        <p className="muted">No findings yet. Seed a scenario; this board will continue polling.</p>
      ) : (
        <div className="table-container"><div className="table-scroll">
          <table>
            <thead><tr><th>Severity</th><th>Finding</th><th>Entity</th><th>Confidence</th><th>Status</th></tr></thead>
            <tbody>{findings.map((finding) => {
              const style = severityStyle(finding.severity);
              const isExpanded = expanded === finding.finding_id;
              return (
                <tr key={finding.finding_id}>
                  <td><span className="badge reasoning-severity-chip" style={{ color: style.color, background: style.bg }}>{style.label}</span></td>
                  <td>
                    <button type="button" className="reasoning-link" onClick={() => setExpanded(isExpanded ? null : finding.finding_id)}>
                      {finding.finding_type} · {finding.finding_id.slice(0, 8)}
                    </button>
                    {isExpanded && (
                      <div className="reasoning-expanded">
                        <p>{finding.reasoning_narrative}</p>
                        <p className="muted">
                          Provenance: {[...(finding.source_event_ids ?? []), ...(finding.source_ids ?? []), ...(finding.trigger_event_id ? [finding.trigger_event_id] : [])].join(", ") || "not supplied"}
                        </p>
                        <div className="button-row">
                          <button type="button" disabled={updating === finding.finding_id} onClick={() => void setConfirmation(finding, true)}>Confirm</button>
                          <button type="button" disabled={updating === finding.finding_id} onClick={() => void setConfirmation(finding, false)}>Reject</button>
                        </div>
                      </div>
                    )}
                  </td>
                  <td><button type="button" className="reasoning-link" onClick={() => onEntitySelect(finding.entity_identifier)}>{finding.entity_identifier}</button></td>
                  <td>
                    <div className="reasoning-conf-cell">
                      <span>{Math.round(finding.confidence_score * 100)}%</span>
                      <div className="reasoning-meter">
                        <span style={{ width: `${Math.round(finding.confidence_score * 100)}%`, background: confidenceColor(finding.confidence_score) }} />
                      </div>
                    </div>
                  </td>
                  <td>{finding.confirmed === true ? <span className="badge badge-success">Confirmed</span> : finding.confirmed === false ? <span className="badge badge-error">Rejected</span> : <span className="badge badge-pending">Pending</span>}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div></div>
      )}
    </section>
  );
}
