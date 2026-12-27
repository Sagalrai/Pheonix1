import { useMemo, useState } from 'react';
import { isOpen, SEVERITY, stateOf, when } from '../lib';
import { Empty, Severity } from '../ui';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function CodeEvidence({ finding }) {
  const lines = (finding.evidence || '').split('\n');
  return (
    <pre className="finding-code" aria-label="Matched source code">
      {lines.map((line, index) => {
        const lineNumber = finding.line + index;
        const matched = lineNumber <= (finding.line_end || finding.line);
        return (
          <span key={lineNumber} className={matched ? 'finding-code-line matched' : 'finding-code-line'}>
            <span className="finding-code-number">{lineNumber}</span>{line}{'\n'}
          </span>
        );
      })}
    </pre>
  );
}

function Detail({ finding: f, siblings, openIssue, busy, act }) {
  const index = siblings.findIndex((item) => item.id === f.id);
  const run = (action, done) => act(
    (api) => api(`/projects/${f.project_id}/findings/${f.id}/${action}`, { method: 'POST' }),
    done,
  );
  const navigate = (offset) => {
    const next = siblings[index + offset];
    if (next) openIssue(next);
  };
  return (
    <article className="issue-detail">
      <Severity value={f.severity} />
      <h1>{f.guide.title}</h1>
      <p className="detail-meta">
        <a className="mono source-location-link" href="#source-evidence">
          {f.file}:{f.line}{f.line_end !== f.line ? `–${f.line_end}` : ''}
        </a>
        {' · '}{f.project_name}{' · '}{stateOf(f)}
      </p>
      <dl className="finding-facts">
        <div><dt>Category</dt><dd>{f.category}</dd></div>
        <div><dt>Confidence</dt><dd>{f.confidence}</dd></div>
        <div><dt>Detection source</dt><dd>{f.detection_source || 'Semgrep'}</dd></div>
        <div><dt>Rule ID</dt><dd className="mono">{f.rule_id}</dd></div>
        <div><dt>Detection status</dt><dd>{f.finding_status || 'potential'}</dd></div>
      </dl>
      <h2 id="source-evidence">Matched source · {f.file}:{f.line}</h2>
      {f.evidence
        ? <CodeEvidence finding={f} />
        : <p className="muted">No source snippet was returned by the scanner.</p>}
      <h2>Rule explanation</h2>
      <p>{f.root_cause || f.message}</p>
      {f.impact && <p><strong>Why it matters:</strong> {f.impact}</p>}
      {f.recommended_fix && <p><strong>Rule guidance:</strong> {f.recommended_fix}</p>}
      <footer className="actions finding-navigation">
        <button className="btn" disabled={busy || index <= 0} onClick={() => navigate(-1)}>Previous in file</button>
        <span className="detail-meta">{siblings.length ? `${index + 1} of ${siblings.length} in this file` : 'No other findings in this file'}</span>
        <button className="btn" disabled={busy || index < 0 || index >= siblings.length - 1} onClick={() => navigate(1)}>Next in file</button>
      </footer>
      <footer className="actions">
        {f.status === 'detected' && <button className="btn" disabled={busy} onClick={() => run('ignore', 'Finding dismissed.')}>Dismiss</button>}
        {f.status === 'ignored' && <button className="btn" disabled={busy} onClick={() => run('reopen', 'Finding reopened.')}>Reopen</button>}
      </footer>
    </article>
  );
}

export default function Issues({ findings, selected, openIssue, busy, act }) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('open');
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [sort, setSort] = useState({ key: 'severity', direction: 'asc' });
  const needle = search.trim().toLowerCase();
  const categories = [...new Set(findings.map((finding) => finding.category))].sort();

  const list = useMemo(() => findings
    .filter((finding) => (status === 'open' ? isOpen(finding) : status === 'closed' ? !isOpen(finding) : true))
    .filter((finding) => !severity || finding.severity === severity)
    .filter((finding) => !category || finding.category === category)
    .filter((finding) => !needle || [finding.guide.title, finding.file, finding.project_name].join(' ').toLowerCase().includes(needle))
    .sort((a, b) => {
      let result = 0;
      if (sort.key === 'severity') result = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
      else if (sort.key === 'title') result = a.guide.title.localeCompare(b.guide.title);
      else if (sort.key === 'category') result = a.category.localeCompare(b.category);
      else if (sort.key === 'file') result = a.file.localeCompare(b.file);
      else if (sort.key === 'status') result = stateOf(a).localeCompare(stateOf(b));
      else result = a.ts - b.ts;
      return result * (sort.direction === 'asc' ? 1 : -1);
    }), [findings, needle, severity, category, sort, status]);

  const current = list.find((finding) => finding.id === selected?.id && finding.project_id === selected?.project_id)
    || list[0];
  const siblings = current ? list.filter((finding) => (
    finding.project_id === current.project_id && finding.file === current.file
  )) : [];
  const sortBy = (key) => setSort((currentSort) => ({
    key,
    direction: currentSort.key === key && currentSort.direction === 'asc' ? 'desc' : 'asc',
  }));
  const header = (label, key) => (
    <th aria-sort={sort.key === key ? (sort.direction === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button className="table-sort" onClick={() => sortBy(key)}>{label}{sort.key === key ? (sort.direction === 'asc' ? ' ↑' : ' ↓') : ''}</button>
    </th>
  );

  return (
    <>
      <section className="page-heading"><div><h1>Findings</h1><p>{list.length} matching findings</p></div></section>
      <div className="issue-toolbar">
        <input type="search" aria-label="Search findings" placeholder="Search finding, file, project" value={search} onChange={(event) => setSearch(event.target.value)} />
        <select className="finding-filter" aria-label="Finding status" value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="open">Open</option><option value="closed">Closed</option><option value="all">All statuses</option>
        </select>
        <select className="finding-filter" aria-label="Severity" value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="">All severity</option>{Object.entries(SEVERITY).map(([value, name]) => <option value={value} key={value}>{name}</option>)}
        </select>
        <select className="finding-filter" aria-label="Vulnerability category" value={category} onChange={(event) => setCategory(event.target.value)}>
          <option value="">All categories</option>{categories.map((value) => <option value={value} key={value}>{value}</option>)}
        </select>
      </div>
      <div className="issue-layout">
        <section className="table-scroll">
          {list.length === 0 ? <Empty title="No findings">Try another filter or run a source scan.</Empty> : (
            <table className="data-table issue-table">
              <thead><tr>{header('Severity', 'severity')}{header('Vulnerability', 'title')}{header('Category', 'category')}{header('File', 'file')}{header('Status', 'status')}{header('Detected', 'ts')}</tr></thead>
              <tbody>{list.map((finding) => (
                <tr key={`${finding.project_id}-${finding.id}`} className={current === finding ? 'selected-row' : ''}
                  tabIndex="0" onClick={() => openIssue(finding)}
                  onKeyDown={(event) => event.key === 'Enter' && openIssue(finding)}>
                  <td><Severity value={finding.severity} /></td>
                  <td><strong>{finding.guide.title}</strong><small className="cell-sub">{finding.project_name}</small></td>
                  <td>{finding.category}</td>
                  <td className="mono">{finding.file}:{finding.line}</td>
                  <td>{stateOf(finding)}</td>
                  <td>{when(finding.ts)}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </section>
        {current
          ? <Detail key={`${current.project_id}-${current.id}`} finding={current} siblings={siblings}
            openIssue={openIssue} busy={busy} act={act} />
          : <Empty title="No finding selected">Select a row to inspect evidence and detection details.</Empty>}
      </div>
    </>
  );
}
