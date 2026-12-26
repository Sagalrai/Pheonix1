import { useMemo, useState } from 'react';
import { when } from '../lib';
import { Empty } from '../ui';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

export default function BlindSpots({ blindSpots = [], busy, act }) {
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [status, setStatus] = useState('Open');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [reason, setReason] = useState('');

  const open = blindSpots.filter((spot) => spot.status === 'Open');
  const critical = open.filter((spot) => spot.severity === 'critical').length;
  const high = open.filter((spot) => spot.severity === 'high').length;
  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return blindSpots
      .filter((spot) => !severity || spot.severity === severity)
      .filter((spot) => !category || spot.category === category)
      .filter((spot) => !status || spot.status === status)
      .filter((spot) => !needle || `${spot.title} ${spot.explanation} ${spot.evidence}`.toLowerCase().includes(needle))
      .sort((a, b) => (
        (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
        || b.last_evaluated_at - a.last_evaluated_at
      ));
  }, [blindSpots, category, search, severity, status]);
  const selected = filtered.find((spot) => spot.id === selectedId) || filtered[0];

  return (
    <section className="blind-spots">
      <div className="section-title">
        <h2>Blind spots</h2>
        <span className="muted">{open.length} open · {critical} critical · {high} high</span>
      </div>
      <div className="blind-spot-toolbar">
        <input type="search" aria-label="Search blind spots" placeholder="Search" value={search}
          onChange={(event) => setSearch(event.target.value)} />
        <select aria-label="Blind spot severity" value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="">All severity</option>
          <option value="critical">Critical</option><option value="high">High</option>
          <option value="medium">Medium</option><option value="low">Low</option>
        </select>
        <select aria-label="Blind spot category" value={category} onChange={(event) => setCategory(event.target.value)}>
          <option value="">All categories</option>
          <option value="runtime">Runtime</option><option value="source">Source</option>
          <option value="assessment">Assessment</option><option value="deployment">Deployment</option>
          <option value="freshness">Freshness</option>
        </select>
        <select aria-label="Blind spot status" value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="Open">Open</option><option value="Resolved">Resolved</option>
          <option value="Accepted Risk">Accepted Risk</option><option value="">All statuses</option>
        </select>
      </div>
      {filtered.length === 0 ? <Empty title="No blind spots">No records match this filter.</Empty> : (
        <div className="blind-spot-layout">
          <div className="table-scroll">
            <table className="data-table blind-spot-table">
              <thead><tr><th>Severity</th><th>Gap</th><th>Category</th><th>Evaluated</th></tr></thead>
              <tbody>{filtered.map((spot) => (
                <tr key={spot.id} className={selected?.id === spot.id ? 'selected-row' : ''}
                  tabIndex="0" onClick={() => setSelectedId(spot.id)}
                  onKeyDown={(event) => event.key === 'Enter' && setSelectedId(spot.id)}>
                  <td><span className={`level-pill ${spot.severity}`}>{spot.severity}</span></td>
                  <td><strong>{spot.title}</strong><small className="cell-sub">{spot.project}</small></td>
                  <td>{spot.category}</td>
                  <td>{when(spot.last_evaluated_at)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
          {selected && (
            <aside className="blind-spot-detail">
              <div className="detail-topline">
                <span className={`level-pill ${selected.severity}`}>{selected.severity}</span>
                <span>{selected.status}</span>
              </div>
              <h3>{selected.title}</h3>
              <p>{selected.explanation}</p>
              <dl className="metadata-list">
                <div><dt>Evidence</dt><dd>{selected.evidence}</dd></div>
                <div><dt>Rule</dt><dd>{selected.detection_rule}</dd></div>
                <div><dt>First detected</dt><dd>{when(selected.first_detected_at)}</dd></div>
                <div><dt>Last evaluated</dt><dd>{when(selected.last_evaluated_at)}</dd></div>
                <div><dt>Last success</dt><dd>{when(selected.last_successful_at)}</dd></div>
              </dl>
              {selected.status === 'Open' && (
                <form className="accept-risk" onSubmit={(event) => {
                  event.preventDefault();
                  act((api) => api(
                    `/blind-spots/${selected.id}/accept?project=${encodeURIComponent(selected.project)}`,
                    { method: 'POST', body: { reason } },
                  ), 'Blind spot accepted as risk.');
                  setReason('');
                }}>
                  <label>Accept risk reason<input minLength={3} maxLength={1000} required value={reason}
                    onChange={(event) => setReason(event.target.value)} /></label>
                  <button className="btn" disabled={busy}>Accept risk</button>
                </form>
              )}
              {selected.status === 'Accepted Risk' && (
                <p className="detail-meta">Reason: {selected.accepted_reason || 'No reason recorded.'}<br />By: {selected.accepted_by || 'Unknown'} · {when(selected.accepted_at)}</p>
              )}
              {selected.history?.length > 0 && (
                <details><summary>Resolution history · {selected.history.length}</summary>
                  <ul className="history">{selected.history.map((item) => (
                    <li key={item.id}><span className="muted">{when(item.ts)}</span><span>{item.action}{item.reason ? ` · ${item.reason}` : ''}</span></li>
                  ))}</ul>
                </details>
              )}
            </aside>
          )}
        </div>
      )}
    </section>
  );
}
