import { useCallback, useEffect, useMemo, useState } from 'react';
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
const STATUSES = ['open', 'investigating', 'resolved', 'false_positive', 'accepted_risk'];

export default function Monitoring({ projects, states, go, act, busy, api }) {
  const [selectedId, setSelectedId] = useState(null);
  const [activity, setActivity] = useState([]);
  const [activityError, setActivityError] = useState('');
  const [activityLoading, setActivityLoading] = useState(true);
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
  const refreshActivity = useCallback(async () => {
    if (!projects.length) {
      setActivity([]);
      setActivityLoading(false);
      return;
    }
    try {
      const results = await Promise.all(projects.map(async (project) => ({
        project,
        response: await api(`/projects/${project.id}/runtime/events?limit=50`),
      })));
      setActivity(results.flatMap(({ project, response }) => (
        (response.events || []).map((event) => ({ ...event, project_id: project.id, project_name: project.name }))
      )).sort((a, b) => b.ts - a.ts || b.id - a.id).slice(0, 60));
      setActivityError('');
    } catch (error) {
      setActivityError(error.message || 'Live runtime activity could not be refreshed.');
    } finally {
      setActivityLoading(false);
    }
  }, [api, projects]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      if (!active || document.hidden) return;
      await refreshActivity();
    };
    load();
    const timer = setInterval(load, 1500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [refreshActivity]);

  return (
    <>
      <section className="page-heading">
        <div><h1>Threat monitoring</h1><p>{active} of {projects.length} runtime agents online · {open.length} active runtime findings</p></div>
        <button className="btn" onClick={() => go('Log Inspection')}>Open logs</button>
      </section>

      <section className="runtime-threat-summary" aria-label="Runtime threat summary">
        <div><span>Active runtime findings</span><strong>{open.length}</strong></div>
        <div><span>New suspicious activity · 24h</span><strong>{newCount}</strong></div>
        {SEVERITIES.map((severity) => (
          <div key={severity}><span className={`severity-label ${severity}`}>{severity}</span><strong>{counts[severity]}</strong></div>
        ))}
      </section>

      <section className="section-block live-activity-section" aria-label="Live security activity">
        <div className="section-title">
          <div><h2>Live security activity</h2><p className="muted">Runtime telemetry only · source-code findings are in Findings</p></div>
          <span className="live-activity-indicator"><i className="live-dot" />Polling every 1.5 seconds</span>
        </div>
        {activityError && <div className="notice bad" role="alert">{activityError}</div>}
        {activityLoading && activity.length === 0
          ? <Empty title="Loading runtime activity">Fetching persisted events from Phoenix.</Empty>
          : activity.length === 0
            ? <Empty title="No runtime events received">Website telemetry and simulator events will appear here after Phoenix stores them.</Empty>
            : (
              <ol className="live-activity-list">
                {activity.map((event) => {
                  const simulated = event.activity_kind === 'simulated_security_event';
                  const behavioral = event.finding_classification === 'Unusual Activity';
                  const detected = Boolean(event.rule);
                  const findingAvailable = Boolean(event.finding_id);
                  const processing = event.detection_status === 'received';
                  const evidence = (() => {
                    try {
                      return JSON.parse(event.details || '{}');
                    } catch {
                      return {};
                    }
                  })();
                  const stages = [
                    { label: 'Event received', complete: true },
                    { label: processing ? 'Detection processing' : 'Detection processed', complete: !processing, active: processing },
                    {
                      label: detected ? 'Suspicious indicator identified' : 'No indicator matched',
                      complete: !processing,
                    },
                    {
                      label: findingAvailable
                        ? event.detection_status === 'finding_created'
                          ? 'Finding created'
                          : event.detection_status === 'finding_associated' ? 'Finding associated' : 'Finding updated'
                        : 'No finding created',
                      complete: findingAvailable,
                    },
                    { label: 'Investigation available', complete: findingAvailable },
                  ];
                  return (
                    <li className="live-activity-card" key={`${event.project_id}-${event.id}`}>
                      <div className="live-activity-card-heading">
                        <time>{when(event.ts)}</time>
                        <span className={`activity-kind ${simulated ? 'simulated' : behavioral ? 'behavioral' : 'website'}`}>
                          {simulated ? 'Simulated security event' : behavioral ? 'Behavioral anomaly' : event.activity_kind === 'website_telemetry' ? 'Website telemetry' : 'Runtime telemetry'}
                        </span>
                        <span>{event.project_name}</span>
                      </div>
                      <p className="live-activity-message">{event.message}</p>
                      <div className="live-activity-meta">
                        <span>Source: {event.source}</span>
                        <span>Scenario: {evidence.scenario_id || '—'}</span>
                        <span>Route: {evidence.affected_route || evidence.path || '—'}</span>
                        <span>Rule: {event.rule || 'No rule matched'}</span>
                        {event.finding_classification && <span>Classification: {event.finding_classification}</span>}
                      </div>
                      <ol className="activity-stages" aria-label="Detection progress">
                        {stages.map((stage) => (
                          <li
                            key={stage.label}
                            className={`${stage.complete ? 'complete' : ''} ${stage.active ? 'active' : ''}`}
                          >
                            <span aria-hidden="true">{stage.complete ? 'OK' : stage.active ? '...' : '-'}</span>{stage.label}
                          </li>
                        ))}
                      </ol>
                      <div className="live-activity-actions">
                        <span>
                          {event.rule ? `${event.finding_severity || event.severity} severity · ${event.finding_confidence || 'unknown'} confidence` : 'No detection finding'}
                        </span>
                        {findingAvailable && (
                          <button className="link" onClick={() => setSelectedId(event.finding_id)}>Open finding #{event.finding_id}</button>
                        )}
                        <button className="link" onClick={() => go('Log Inspection')}>Inspect event evidence</button>
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
      </section>

      <section className="section-block runtime-threat-section">
        <div className="section-title"><h2>Runtime findings</h2><span className="muted">{findings.length} persisted findings · simulated indicators are not confirmed attacks</span></div>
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
                  <div><dt>Classification</dt><dd>{selected.classification}</dd></div>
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
