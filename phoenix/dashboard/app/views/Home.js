import { downloadReport, isOpen, plural, when } from '../lib';
import { Empty, IssueRow } from '../ui';

export default function Home({ projects, findings, events, health, busy, act, openIssue, go }) {
  const open = findings.filter(isOpen).sort((a, b) => b.priority - a.priority);
  const urgent = open.filter((f) => f.severity === 'critical' || f.severity === 'high');
  const ready = open.filter((f) => f.status === 'awaiting_approval');
  const attacks = events.filter((e) => e.rule).slice(0, 4);
  const scanned = projects.some((p) => p.lastScan);
  const missing = health && [
    !health.semgrep_installed && 'the scanner is not installed, so scans will fail',
    !health.docker_available ? 'Docker is not running, so fixes cannot be tested' : !health.sandbox_ready && 'the test sandbox image is not built',
    !health.gemini_configured && 'no Gemini key is set, so AI reviews and fixes are off',
  ].filter(Boolean);

  let headline = 'No open security issues.';
  if (!scanned) headline = 'Run your first scan.';
  else if (urgent.length) headline = `${plural(urgent.length, 'serious issue')} to fix.`;
  else if (open.length) headline = `${plural(open.length, 'smaller issue')} to look at.`;

  return (
    <>
      <section className="summary">
        <div>
          <h1>{headline}</h1>
          <p className="muted">
            {ready.length > 0 ? `${plural(ready.length, 'tested fix')} waiting for your approval. ` : ''}
            {plural(projects.length, 'project')}, last scan {when(Math.max(0, ...projects.map((p) => p.lastScan || 0)))}.
          </p>
        </div>
        <div className="actions">
          <button className="btn" disabled={!open.length} onClick={() => downloadReport(findings)}>Download report</button>
          <button className="btn primary" disabled={busy || !projects.length}
            onClick={() => act(async (api) => {
              for (const p of projects.filter((x) => x.available)) await api(`/projects/${p.id}/scan`, { method: 'POST' });
            }, 'Scan started. Results appear here in a moment.')}>Scan all projects</button>
        </div>
      </section>

      {missing?.length > 0 && (
        <p className="notice">Setup is incomplete: {missing.join('; ')}. <button className="link" onClick={() => go('Setup')}>Open setup</button></p>
      )}

      <div className="columns">
        <section>
          <h2>Fix these first</h2>
          {open.length === 0
            ? <Empty title="Nothing to fix">{scanned ? 'Scan again after you change your code.' : 'Press Scan all projects to check your code.'}</Empty>
            : <div className="list">{open.slice(0, 5).map((f) => <IssueRow key={`${f.project_id}-${f.id}`} finding={f} onOpen={openIssue} />)}</div>}
          {open.length > 5 && <button className="link" onClick={() => go('Issues')}>Show all {open.length} issues</button>}
        </section>
        <section>
          <h2>Recent attack attempts</h2>
          {attacks.length === 0
            ? <Empty title="None seen">Attempts appear here when a connected app reports them.</Empty>
            : <ul className="list">{attacks.map((e) => (
              <li className="item" key={`${e.project_id}-${e.id}`}>
                <strong>{e.rule}</strong>
                <span>{e.advice.meaning}</span>
                <span className="muted">{e.project_name}, {when(e.ts)}</span>
              </li>
            ))}</ul>}
          {attacks.length > 0 && <button className="link" onClick={() => go('Attacks')}>See all attempts</button>}
        </section>
      </div>
    </>
  );
}
