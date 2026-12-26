import { useMemo, useState } from 'react';
import { when } from '../lib';
import { Empty } from '../ui';

const label = (value) => ({
  connected: 'Online',
  connecting: 'Connecting',
  pending: 'Connecting',
  disconnected: 'Offline',
  revoked: 'Revoked',
  authentication_failed: 'Auth failed',
  error: 'Error',
  not_connected: 'Not connected',
}[value] || value || 'Not connected');

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const STATUSES = ['open', 'investigating', 'resolved', 'accepted_risk'];

export default function Monitoring({ projects, states, go, act, busy }) {
  const [selectedId, setSelectedId] = useState(null);
  const active = projects.filter((project) => project.runtime_status === 'connected').length;
  const findings = useMemo(() => projects.flatMap((project) => (
    (states[project.id]?.runtime_findings || []).map((finding) => ({
      ...finding,
      project_id: project.id,
      project_name: project.name,
    }))
  )).sort((a, b) => b.last_seen - a.last_seen), [projects, states]);
  const open = findings.filter((finding) => ['open', 'investigating'].includes(finding.status));
  const selected = open.find((finding) => finding.id === selectedId) || open[0];
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [
    severity,
    open.filter((finding) => finding.severity === severity).length,
  ]));
  const newCount = findings.filter((finding) => finding.first_seen >= Date.now() / 1000 - 86400).length;
  const statusText = (status) => status.replaceAll('_', ' ');

  return (
    <>
      <section className="page-heading">
        <div><h1>Threat monitoring</h1><p>{active} of {projects.length} runtime agents online · {open.length} active threats</p></div>
        <button className="btn" onClick={() => go('Log Inspection')}>Open logs</button>
      </section>

      <section className="runtime-threat-summary" aria-label="Runtime threat summary">
        <div><span>Active threats</span><strong>{open.length}</strong></div>
        <div><span>New suspicious activity · 24h</span><strong>{newCount}</strong></div>
        {SEVERITIES.map((severity) => (
          <div key={severity}><span className={`severity-label ${severity}`}>{severity}</span><strong>{counts[severity]}</strong></div>
        ))}
      </section>

      <section className="section-block runtime-threat-section">
        <div className="section-title"><h2>Detection timeline</h2><span className="muted">{findings.length} persisted findings</span></div>
        {open.length === 0 ? <Empty title="No active threats">Phoenix has not correlated any suspicious runtime activity yet.</Empty> : (
          <div className="runtime-threat-layout">
            <div className="runtime-finding-list" aria-label="Active runtime findings">
              {open.map((finding) => (
                <button
                  type="button"
                  className={`runtime-finding-row ${selected?.id === finding.id ? 'selected' : ''}`}
                  key={`${finding.project_id}-${finding.id}`}
                  onClick={() => setSelectedId(finding.id)}
                >
                  <span className={`severity-dot ${finding.severity}`} />
                  <span className="runtime-finding-primary">
                    <strong>{finding.title}</strong>
                    <small>{finding.project_name} · {finding.route || 'Route not reported'} · {finding.observation_count} observations</small>
                  </span>
                  <time>{when(finding.last_seen)}</time>
                </button>
              ))}
            </div>

            {selected && (
              <article className="runtime-finding-detail">
                <div className="detail-topline">
                  <span className={`level-pill ${selected.severity === 'high' ? 'error' : selected.severity === 'critical' ? 'critical' : 'warning'}`}>{selected.severity}</span>
                  <time>First observed {when(selected.first_seen)}</time>
                </div>
                {selected.simulated && <p className="simulation-label">SIMULATED TELEMETRY · Indicator detected, not a confirmed attack</p>}
                <h2>{selected.title}</h2>
                <p className="runtime-rule">{selected.rule} · Finding #{selected.id}</p>
                <dl className="metadata-list">
                  <div><dt>Project</dt><dd>{selected.project_name}</dd></div>
                  <div><dt>Affected route</dt><dd>{selected.route || '—'}</dd></div>
                  <div><dt>Observations</dt><dd>{selected.observation_count}</dd></div>
                  <div><dt>Confidence</dt><dd>{selected.confidence}</dd></div>
                  <div><dt>Analysis</dt><dd>{selected.analysis_type === 'statistical_anomaly' ? 'Statistical anomaly · baseline established' : 'Heuristic rule'}</dd></div>
                  {selected.scenario_id && <div><dt>Scenario</dt><dd>{selected.scenario_id}</dd></div>}
                </dl>
                <h3>Why Phoenix flagged this</h3>
                <p>{selected.explanation}</p>
                <h3>Recommended remediation</h3>
                <p>{selected.remediation}</p>
                <h3>Correlated evidence</h3>
                <ul className="runtime-evidence-list">
                  {selected.events.map((event) => (
                    <li key={event.id}>
                      <time>{when(event.ts)}</time>
                      <strong>{event.event_type}</strong>
                      <span>{event.message}</span>
                      {selected.simulated && <small>Simulated source: {(() => {
                        try {
                          return JSON.parse(event.details).simulated_source || 'not reported';
                        } catch {
                          return 'not reported';
                        }
                      })()}</small>}
                    </li>
                  ))}
                </ul>
                <label className="runtime-status-control">Finding status
                  <select
                    value={selected.status}
                    disabled={busy}
                    onChange={(event) => act(
                      (api) => api(`/projects/${selected.project_id}/runtime/findings/${selected.id}/status`, {
                        method: 'POST',
                        body: { status: event.target.value },
                      }),
                      'Runtime finding status updated.',
                    )}
                  >
                    {STATUSES.map((status) => <option value={status} key={status}>{statusText(status)}</option>)}
                  </select>
                </label>
              </article>
            )}
          </div>
        )}
      </section>

      <section className="section-block">
        <div className="section-title"><h2>Runtime agents</h2><span className="muted">{active} online</span></div>
        {projects.length === 0 ? <Empty title="No projects">Connect a backend to see runtime status.</Empty> : (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Project</th><th>Runtime</th><th>Backend</th><th>Last heartbeat</th><th>Last event</th><th>Source</th><th>Last scan</th></tr></thead>
              <tbody>{projects.map((project) => (
                <tr key={project.id}>
                  <td><strong>{project.name}</strong></td>
                  <td><span className={`status-label ${project.runtime_status === 'connected' ? 'healthy' : 'idle'}`}><i className={`status-dot ${project.runtime_status === 'connected' ? 'healthy' : 'idle'}`} />{label(project.runtime_status)}</span></td>
                  <td className="mono">{project.runtime_backend_url || '—'}</td>
                  <td>{when(project.runtime_last_heartbeat_at)}</td>
                  <td>{when(project.runtime_last_event_at)}</td>
                  <td>{label(project.source_connection?.status)}</td>
                  <td>{when(project.source_connection?.last_scan_at)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
        <p className="table-note">Heartbeat confirms agent connectivity; only analyzed events create findings.</p>
      </section>
    </>
  );
}
