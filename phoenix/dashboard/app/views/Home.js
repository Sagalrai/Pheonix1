import { isOpen, SEVERITY, when } from '../lib';
import { Empty, Severity } from '../ui';
import BlindSpots from './BlindSpots';

const LEVELS = ['critical', 'high', 'medium', 'low'];
const connectionLabel = (value) => ({
  connected: 'Connected',
  connecting: 'Connecting',
  pending: 'Pending',
  revoked: 'Revoked',
  disconnected: 'Disconnected',
  authentication_failed: 'Auth failed',
  error: 'Error',
  not_connected: 'Not connected',
}[value] || value || 'Not connected');

export default function Home({ projects, findings, events, blindSpots, busy, act, openIssue, go }) {
  const open = findings.filter(isOpen);
  const counts = Object.fromEntries(LEVELS.map((level) => [level, open.filter((item) => item.severity === level).length]));
  const recent = events.filter((event) => event.rule).slice(0, 6);
  const total = open.length;
  const lastScan = Math.max(0, ...projects.map((project) => project.lastScan || 0));

  return (
    <>
      <section className="page-heading overview-heading">
        <div><h1>Overview</h1><p>{projects.length} projects <span className="separator">/</span> Last scan {when(lastScan)}</p></div>
        <button className="btn primary" disabled={busy || !projects.some((project) => project.available)}
          onClick={() => act(async (api) => {
            for (const project of projects.filter((item) => item.available)) {
              await api(`/projects/${project.id}/scan`, { method: 'POST' });
            }
          }, 'Scan started.')}>Scan projects</button>
      </section>

      <section className="metric-strip" aria-label="Open finding counts">
        <div className="metric-total"><span>Open findings</span><strong>{total}</strong></div>
        {LEVELS.map((level) => (
          <div className={`metric metric-${level}`} key={level}>
            <span className="metric-label"><i className={`severity-dot ${level}`} />{SEVERITY[level]}</span>
            <strong>{counts[level]}</strong>
          </div>
        ))}
      </section>

      {total > 0 && (
        <div className="severity-bar" aria-label="Severity distribution">
          {LEVELS.map((level) => counts[level] > 0 && (
            <span key={level} className={`severity-segment ${level}`} style={{ width: `${(counts[level] / total) * 100}%` }} title={`${SEVERITY[level]}: ${counts[level]}`} />
          ))}
        </div>
      )}

      <BlindSpots blindSpots={blindSpots} busy={busy} act={act} />

      <div className="overview-grid">
        <section className="section-block">
          <div className="section-title"><h2>Recent alerts</h2><button className="link" onClick={() => go('Log Inspection')}>Open logs</button></div>
          {recent.length === 0 ? <Empty title="No alerts">No flagged activity received.</Empty> : (
            <div className="data-list">
              {recent.map((event) => (
                <button className="alert-row" key={`${event.project_id}-${event.id}`} onClick={() => go('Log Inspection')}>
                  <span className={`severity-dot ${(event.advice?.severity || 'medium')}`} />
                  <span className="alert-primary"><strong>{event.rule}</strong><small>{event.project_name} · {event.username || event.ip}</small></span>
                  <time>{when(event.ts)}</time>
                </button>
              ))}
            </div>
          )}
        </section>

        <section className="section-block">
          <div className="section-title"><h2>Connections</h2><button className="link" onClick={() => go('Connections')}>Manage</button></div>
          {projects.length === 0 ? <Empty title="No projects">Connect software to begin.</Empty> : (
            <div className="data-list">
              {projects.map((project) => (
                <div className="project-row" key={project.id}>
                  <div className="project-row-name"><strong>{project.name}</strong><small>Last scan {when(project.lastScan)}</small></div>
                  <div className="connection-pair">
                    <span><i className={`status-dot ${project.runtime_status === 'connected' ? 'healthy' : 'idle'}`} />Runtime {connectionLabel(project.runtime_status)}</span>
                    <span><i className={`status-dot ${project.source_connection?.status === 'connected' ? 'healthy' : 'idle'}`} />Source {connectionLabel(project.source_connection?.status)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="section-block findings-preview">
        <div className="section-title"><h2>Highest priority</h2><button className="link" onClick={() => go('Findings')}>All findings</button></div>
        {open.length === 0 ? <Empty title="No open findings">Run a scan to check connected source.</Empty> : (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Severity</th><th>Finding</th><th>Project</th><th>Status</th><th>Detected</th></tr></thead>
              <tbody>{[...open].sort((a, b) => b.priority - a.priority).slice(0, 5).map((finding) => (
                <tr key={`${finding.project_id}-${finding.id}`} tabIndex="0" onClick={() => openIssue(finding)} onKeyDown={(event) => event.key === 'Enter' && openIssue(finding)}>
                  <td><Severity value={finding.severity} /></td>
                  <td><strong>{finding.guide.title}</strong><small className="cell-sub mono">{finding.file}:{finding.line}</small></td>
                  <td>{finding.project_name}</td><td>{finding.status.replaceAll('_', ' ')}</td><td>{when(finding.ts)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
