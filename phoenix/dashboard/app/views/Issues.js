import { useState } from 'react';
import { isOpen, stateOf, when } from '../lib';
import { Confirm, Empty, IssueRow, Severity } from '../ui';

function Fix({ finding: f, run, busy }) {
  const failed = f.repair_status === 'failed' || f.status === 'rolled_back' || (f.status === 'detected' && f.error_message);
  if (f.status === 'repairing' || f.status === 'applying') return <p>Phoenix is preparing and testing a change. This page updates by itself.</p>;
  if (!f.diff) {
    return failed
      ? <><p className="warn">{f.error_message}</p>{f.retryable ? <button className="btn" disabled={busy} onClick={() => run('repair', 'Trying again.')}>Try again</button> : null}</>
      : <p className="muted">No automatic fix for this one yet. Follow the steps above, then scan again. Automatic fixes need AI help turned on and work on issues inside a named function.</p>;
  }
  return (
    <>
      {f.repair_explanation && <p>{f.repair_explanation}</p>}
      {f.remaining_risks && <p><strong>Check before approving:</strong> {f.remaining_risks}</p>}
      <pre className="diff">{f.diff.split('\n').filter(Boolean).map((line, i) => (
        <span key={i} className={line.startsWith('+') && !line.startsWith('+++') ? 'add' : line.startsWith('-') && !line.startsWith('---') ? 'del' : ''}>{line}{'\n'}</span>
      ))}</pre>
      {f.error_message && <p className="warn">{f.error_message}</p>}
      {f.status === 'awaiting_approval' && (
        <div className="actions">
          <Confirm label="Apply this fix" confirm="Yes, change my file" className="btn primary" disabled={busy}
            onConfirm={() => run('approve', 'Fix applied and checked.')} />
          <button className="btn" disabled={busy} onClick={() => run('reject', 'Fix declined. Your file is unchanged.')}>Decline</button>
          <button className="btn" disabled={busy} onClick={() => run('retest', 'Tests finished.')}>Test again</button>
        </div>
      )}
      {f.logs && <details><summary>Test results</summary><pre>{f.logs}</pre></details>}
    </>
  );
}

function Detail({ finding: f, project, aiReady, history, busy, act }) {
  const { guide } = f;
  const run = (action, done) => act((api) => api(`/projects/${f.project_id}/findings/${f.id}/${action}`, { method: 'POST' }), done);
  return (
    <article className="detail">
      <header>
        <Severity value={f.severity} />
        <h1>{guide.title}</h1>
        <p className="muted"><span className="mono">{f.file}:{f.line}</span> in {f.project_name}. {stateOf(f)}.</p>
      </header>
      {f.evidence && <pre>{f.evidence}</pre>}
      {f.attacks_seen > 0 && <p className="notice">Monitoring saw {f.attacks_seen} related attempt(s) in the last 7 days. Fix this soon.</p>}

      <h2>How an attacker would use it</h2>
      <p className="prose">{f.attack_scenario || guide.attack}</p>
      {!f.attack_scenario && guide.example && <p><span className="muted">Typical input: </span><code>{guide.example}</code></p>}
      {f.impact && <p><strong>What is at risk:</strong> {f.impact}</p>}
      {project?.gemini_enabled && aiReady && isOpen(f)
        ? <button className="btn" disabled={busy} onClick={() => run('analyze', 'AI review added.')}>{f.attack_scenario ? 'Review again with AI' : 'Analyse this code with AI'}</button>
        : (!project?.gemini_enabled || !aiReady) && <p className="muted">Add a Gemini key and turn on AI help in Setup for an attack review specific to your code.</p>}

      <h2>How to fix it</h2>
      <ol>{guide.fix_steps.map((step) => <li key={step}>{step}</li>)}</ol>
      {guide.safe_code && <pre>{guide.safe_code}</pre>}
      <p><strong>Check it on your own copy:</strong> <span className="prose">{f.test_steps || guide.test}</span></p>

      <h2>Proposed change</h2>
      <Fix finding={f} run={run} busy={busy} />

      {history.length > 0 && (
        <details>
          <summary>History ({history.length})</summary>
          <ul className="history">{history.map((a) => (
            <li key={a.id}><span className="muted">{when(a.ts)}</span><span>{a.summary}</span></li>
          ))}</ul>
        </details>
      )}
      <footer className="actions">
        {f.status === 'detected' && <button className="btn" disabled={busy} onClick={() => run('ignore', 'Dismissed. You can reopen it later.')}>Not a problem</button>}
        {(f.status === 'ignored' || f.status === 'rejected') && <button className="btn" disabled={busy} onClick={() => run('reopen', 'Issue reopened.')}>Reopen</button>}
      </footer>
    </article>
  );
}

export default function Issues({ findings, projects, states, health, selected, openIssue, busy, act }) {
  const [show, setShow] = useState('open');
  const [search, setSearch] = useState('');
  const needle = search.trim().toLowerCase();
  const list = findings
    .filter((f) => (show === 'open' ? isOpen(f) : show === 'closed' ? !isOpen(f) : true))
    .filter((f) => !needle || [f.guide.title, f.file, f.project_name].join(' ').toLowerCase().includes(needle))
    .sort((a, b) => b.priority - a.priority);
  const current = findings.find((f) => f.id === selected?.id && f.project_id === selected?.project_id) || list[0];

  return (
    <div className="split">
      <aside>
        <div className="filters">
          <input type="search" aria-label="Search issues" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
          <select aria-label="Which issues" value={show} onChange={(e) => setShow(e.target.value)}>
            <option value="open">Open</option><option value="closed">Closed</option><option value="all">All</option>
          </select>
        </div>
        {list.length === 0
          ? <Empty title="No issues here">Change the filter or run a scan from Home.</Empty>
          : <div className="list">{list.map((f) => <IssueRow key={`${f.project_id}-${f.id}`} finding={f} selected={current === f} onOpen={openIssue} />)}</div>}
      </aside>
      {current
        ? <Detail key={`${current.project_id}-${current.id}`} finding={current} busy={busy} act={act} aiReady={health.gemini_configured}
          project={projects.find((p) => p.id === current.project_id)}
          history={(states[current.project_id]?.attempts || []).filter((a) => a.finding_id === current.id)} />
        : <Empty title="Pick an issue">Its explanation and fix appear here.</Empty>}
    </div>
  );
}
