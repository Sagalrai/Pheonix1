import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { when } from '../lib';
import { Empty } from '../ui';

const PAGE_SIZE = 50;
const API_LIMIT = 100;
const LEVEL_MAP = { critical: 'critical', high: 'error', medium: 'warning', low: 'info', info: 'info' };
const RANGES = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 604800 };

function parseDetails(details) {
  if (!details) return {};
  try {
    const parsed = JSON.parse(details);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function fromRuntime(event, project) {
  const details = parseDetails(event.details);
  return {
    key: `runtime-${project.id}-${event.id}`,
    id: event.id,
    event_id: event.event_id || '',
    project_id: event.project_id || project.id,
    project_name: project.name,
    ts: event.ts,
    severity: LEVEL_MAP[event.severity] || 'info',
    source: event.source,
    category: event.category,
    event_type: event.event_type || event.category,
    message: event.message,
    details: event.details,
    method: details.method || '',
    route: details.path || '',
    status: details.status ?? '',
    rule: event.rule,
    finding_id: event.finding_id || null,
    metadata: {
      category: event.category,
      event_type: event.event_type || event.category,
      source: event.source,
      ...details,
    },
  };
}

function fromLegacy(event, project) {
  const level = event.rule
    ? event.advice?.severity || 'medium'
    : event.status >= 500 ? 'high' : event.status >= 400 ? 'medium' : 'info';
  return {
    key: `legacy-${project.id}-${event.id}`,
    id: event.id,
    event_id: String(event.id),
    project_id: project.id,
    project_name: project.name,
    ts: event.ts,
    severity: LEVEL_MAP[level] || 'info',
    source: 'Phoenix agent',
    category: 'authentication',
    event_type: event.type || 'legacy_event',
    message: `Login request · HTTP ${event.status}`,
    details: event.rule ? event.advice?.meaning || '' : '',
    method: 'POST',
    route: event.type === 'admin_login' ? '/api/store/admin-login' : '/api/login',
    status: event.status,
    rule: event.rule,
    metadata: {
      status: event.status,
      type: event.type,
    },
  };
}

function mergeRows(current, incoming) {
  const rows = new Map(current.map((item) => [item.key, item]));
  incoming.forEach((item) => rows.set(item.key, item));
  return [...rows.values()].sort((a, b) => b.ts - a.ts || b.id - a.id);
}

function stamp(seconds) {
  return seconds
    ? new Date(seconds * 1000).toLocaleString([], {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
    : '—';
}

export default function LogInspection({ projects, states, api, go }) {
  const [rows, setRows] = useState([]);
  const [cursors, setCursors] = useState({});
  const [filters, setFilters] = useState({ eventType: '', level: '', source: '', project: '', range: '24h', search: '' });
  const [selectedKey, setSelectedKey] = useState(null);
  const [page, setPage] = useState(0);
  const [live, setLive] = useState(true);
  const [autoScroll, setAutoScroll] = useState(true);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [runtimeStatuses, setRuntimeStatuses] = useState({});
  const [totalEvents, setTotalEvents] = useState(0);
  const [lastEventAt, setLastEventAt] = useState(null);
  const tableRef = useRef(null);
  const rowsRef = useRef(rows.length);
  const loadingRef = useRef(false);
  const projectData = useRef({ projects, states });

  useEffect(() => {
    projectData.current = { projects, states };
  }, [projects, states]);

  const loadLatest = useCallback(async (quiet = false) => {
    const currentProjects = projectData.current.projects;
    if (!currentProjects.length) {
      setLoading(false);
      setRows([]);
      setTotalEvents(0);
      setLastEventAt(null);
      setRuntimeStatuses({});
      return;
    }
    if (loadingRef.current) return;
    loadingRef.current = true;
    if (quiet) setRefreshing(true);
    else setLoading(true);
    try {
      const results = await Promise.all(currentProjects.map(async (project) => ({
        project,
        runtime: await api(`/projects/${project.id}/runtime/events?limit=${API_LIMIT}`),
      })));
      const incoming = [];
      const nextCursors = {};
      const nextStatuses = {};
      let nextTotalEvents = 0;
      let newestEventAt = null;
      for (const { project, runtime } of results) {
        nextStatuses[project.id] = runtime.runtime_status || project.runtime_status || 'disconnected';
        nextTotalEvents += runtime.total_events || 0;
        if (runtime.last_event_at && (!newestEventAt || runtime.last_event_at > newestEventAt)) {
          newestEventAt = runtime.last_event_at;
        }
        const runtimeEvents = runtime.events || [];
        incoming.push(...runtimeEvents.map((event) => fromRuntime(event, project)));
        const legacyEvents = projectData.current.states[project.id]?.events || [];
        for (const event of legacyEvents) {
          const alreadyStored = runtimeEvents.some((runtimeEvent) => (
            Math.abs(runtimeEvent.ts - event.ts) < 3
            && runtimeEvent.message.includes(`HTTP ${event.status}`)
            && runtimeEvent.message.includes(event.ip || '')
            && runtimeEvent.message.startsWith('Application login event')
          ));
          if (!alreadyStored) incoming.push(fromLegacy(event, project));
        }
        if (runtime.next_before_id) nextCursors[project.id] = runtime.next_before_id;
      }
      setRows((current) => mergeRows(current, incoming));
      setRuntimeStatuses(nextStatuses);
      setTotalEvents(nextTotalEvents);
      setLastEventAt(newestEventAt);
      setCursors((current) => {
        const next = { ...current };
        Object.entries(nextCursors).forEach(([projectId, cursor]) => {
          if (!next[projectId]) next[projectId] = cursor;
        });
        return next;
      });
      setError('');
    } catch (requestError) {
      setError(requestError.message || 'Could not load runtime events.');
    } finally {
      loadingRef.current = false;
      setLoading(false);
      setRefreshing(false);
    }
  }, [api]);

  useEffect(() => {
    loadLatest();
    if (!live) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) loadLatest(true);
    }, 1000);
    return () => clearInterval(timer);
  }, [live, loadLatest]);

  useEffect(() => {
    if (autoScroll && rows.length > rowsRef.current) tableRef.current?.scrollTo({ top: 0 });
    rowsRef.current = rows.length;
  }, [autoScroll, rows.length]);

  const loadOlder = async () => {
    const available = projects.filter((project) => cursors[project.id]);
    if (!available.length) return false;
    setRefreshing(true);
    setError('');
    try {
      const results = await Promise.all(available.map(async (project) => ({
        project,
        result: await api(`/projects/${project.id}/runtime/events?limit=${API_LIMIT}&before_id=${cursors[project.id]}`),
      })));
      const older = results.flatMap(({ project, result }) => (
        (result.events || []).map((event) => fromRuntime(event, project))
      ));
      setCursors((current) => {
        const next = { ...current };
        results.forEach(({ project, result }) => (
          result.next_before_id ? next[project.id] = result.next_before_id : delete next[project.id]
        ));
        return next;
      });
      setRows((current) => mergeRows(current, older));
      return true;
    } catch (requestError) {
      setError(requestError.message || 'Could not load older events.');
      return false;
    } finally {
      setRefreshing(false);
    }
  };

  const filtered = useMemo(() => {
    const cutoff = filters.range === 'all' ? 0 : Date.now() / 1000 - (RANGES[filters.range] || RANGES['24h']);
    const search = filters.search.trim().toLowerCase();
    return rows.filter((event) => (
      (!filters.eventType || event.event_type === filters.eventType)
      &&
      (!filters.level || event.severity === filters.level)
      && (!filters.source || event.source === filters.source)
      && (!filters.project || event.project_id === filters.project)
      && event.ts >= cutoff
      && (!search || `${event.message} ${event.details} ${event.rule || ''} ${event.category}`.toLowerCase().includes(search))
    ));
  }, [filters, rows]);

  useEffect(() => setPage(0), [filters]);

  const visible = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const selected = filtered.find((event) => event.key === selectedKey) || visible[0] || filtered[0];
  const selectedStatuses = filters.project
    ? [runtimeStatuses[filters.project] || projects.find((project) => project.id === filters.project)?.runtime_status]
    : projects.map((project) => runtimeStatuses[project.id] || project.runtime_status);
  const connected = selectedStatuses.includes('connected');
  const connecting = selectedStatuses.some((status) => status === 'pending' || status === 'connecting');
  const runtimeLabel = !projects.length
    ? 'No runtime configured'
    : connected ? 'Runtime connected' : connecting ? 'Runtime connecting' : 'Runtime disconnected';
  const sources = [...new Set(rows.map((event) => event.source).filter(Boolean))].sort();
  const eventTypes = [...new Set(rows.map((event) => event.event_type).filter(Boolean))].sort();
  const hasOlder = projects.some((project) => cursors[project.id]);
  const setFilter = (name, value) => setFilters((current) => ({ ...current, [name]: value }));
  const clearFilters = () => setFilters({ eventType: '', level: '', source: '', project: '', range: '24h', search: '' });

  return (
    <>
      <section className="page-heading log-heading">
        <div>
          <h1>Log Inspection</h1>
          <p>{totalEvents} stored events <span className="separator">/</span> {runtimeLabel}</p>
          <p>Last successful event ingestion: {lastEventAt ? stamp(lastEventAt) : 'Never'}</p>
        </div>
        <div className="log-controls">
          <button className={`btn ${live ? 'live-control' : ''}`} onClick={() => setLive((value) => !value)}>{live ? 'Pause' : 'Resume'}</button>
          <label className="check-control"><input type="checkbox" checked={autoScroll} onChange={(event) => setAutoScroll(event.target.checked)} />Auto-scroll</label>
          <button className="btn" disabled={refreshing} onClick={() => loadLatest(true)}>{refreshing ? 'Refreshing…' : 'Refresh'}</button>
        </div>
      </section>

      <section className="log-filters" aria-label="Log filters">
        <label><span>Event type</span><select value={filters.eventType} onChange={(event) => setFilter('eventType', event.target.value)}>
          <option value="">All event types</option>{eventTypes.map((type) => <option key={type}>{type}</option>)}
        </select></label>
        <label><span>Severity</span><select value={filters.level} onChange={(event) => setFilter('level', event.target.value)}>
          <option value="">All levels</option>
          <option value="critical">Critical</option><option value="error">Error</option>
          <option value="warning">Warning</option><option value="info">Info</option>
        </select></label>
        <label><span>Project</span><select value={filters.project} onChange={(event) => setFilter('project', event.target.value)}>
          <option value="">All projects</option>{projects.map((project) => <option value={project.id} key={project.id}>{project.name}</option>)}
        </select></label>
        <label><span>Source</span><select value={filters.source} onChange={(event) => setFilter('source', event.target.value)}>
          <option value="">All sources</option>{sources.map((source) => <option key={source}>{source}</option>)}
        </select></label>
        <label><span>Time</span><select value={filters.range} onChange={(event) => setFilter('range', event.target.value)}>
          <option value="15m">15 minutes</option><option value="1h">1 hour</option>
          <option value="24h">24 hours</option><option value="7d">7 days</option><option value="all">All time</option>
        </select></label>
        <label className="log-search"><span>Search</span><input type="search" value={filters.search} placeholder="Message, rule, source" onChange={(event) => setFilter('search', event.target.value)} /></label>
        <button className="link clear-filters" onClick={clearFilters}>Clear filters</button>
      </section>

      {error && <div className="notice bad" role="alert">{error}<button className="btn" onClick={() => loadLatest()}>Retry</button></div>}

      <div className="log-layout">
        <section className="log-table-panel" aria-label="Runtime log stream">
          <div className="table-scroll log-table-scroll" ref={tableRef}>
            <table className="data-table log-table">
              <thead><tr><th>Timestamp</th><th>Event type</th><th>Method</th><th>Route</th><th>Status</th><th>Severity</th><th>Detection rule</th><th>Source</th><th>Event description</th><th>Project</th><th>Event ID</th></tr></thead>
              <tbody>
                {visible.map((event) => (
                  <tr key={event.key} className={selected?.key === event.key ? 'selected-row' : ''} onClick={() => setSelectedKey(event.key)}>
                    <td className="log-time">{stamp(event.ts)}</td>
                    <td>{event.event_type}</td>
                    <td>{event.method || '—'}</td>
                    <td className="log-route">{event.route || '—'}</td>
                    <td>{event.status || '—'}</td>
                    <td><span className={`level-pill ${event.severity}`}>{event.severity}</span></td>
                    <td>{event.rule ? <button className="link" onClick={(click) => { click.stopPropagation(); go('Monitoring'); }}>{event.rule}</button> : '—'}</td>
                    <td className="log-source">{event.source}</td>
                    <td className="log-message">{event.message}</td>
                    <td>{event.project_name}</td>
                    <td className="log-event-id" title={event.event_id}>{event.event_id || '—'}</td>
                  </tr>
                ))}
                {loading && visible.length === 0 && <tr><td colSpan="11" className="table-state">Loading events…</td></tr>}
                {!loading && visible.length === 0 && <tr><td colSpan="11" className="table-state">
                  {error ? 'Events could not be loaded.' : totalEvents === 0
                    ? connected ? 'No events received.' : connecting ? 'No events received yet. Runtime is connecting.' : 'No events stored. Runtime is disconnected.'
                    : 'No events match these filters.'}
                </td></tr>}
              </tbody>
            </table>
          </div>
          <div className="log-pagination">
            <span>{filtered.length ? `${page * PAGE_SIZE + 1}–${Math.min((page + 1) * PAGE_SIZE, filtered.length)} of ${filtered.length}${hasOlder ? '+' : ''} · Page ${page + 1}` : '0 events'}</span>
            <div className="actions">
              <button className="btn" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>Previous</button>
              <button className="btn" disabled={(page + 1) * PAGE_SIZE >= filtered.length && !hasOlder}
                onClick={async () => {
                  if ((page + 1) * PAGE_SIZE >= filtered.length && hasOlder && !(await loadOlder())) return;
                  setPage((value) => value + 1);
                }}>Next</button>
            </div>
          </div>
        </section>

        <aside className="log-detail" aria-label="Selected event details">
          {selected ? (
            <>
              <div className="detail-topline"><span className={`level-pill ${selected.severity}`}>{selected.severity}</span><time>{stamp(selected.ts)}</time></div>
              {selected.metadata.is_simulated && <p className="simulation-label">SIMULATED TELEMETRY · Not a confirmed attack</p>}
              <h2>Event details</h2>
              <pre className="log-full-message">{selected.message}</pre>
              <dl className="metadata-list">
                <div><dt>Project</dt><dd>{selected.project_name}</dd></div>
                <div><dt>Source</dt><dd>{selected.source}</dd></div>
                <div><dt>Category</dt><dd>{selected.category}</dd></div>
                <div><dt>Event type</dt><dd>{selected.event_type}</dd></div>
                <div><dt>HTTP method</dt><dd>{selected.method || '—'}</dd></div>
                <div><dt>Route</dt><dd>{selected.route || '—'}</dd></div>
                <div><dt>Response status</dt><dd>{selected.status || '—'}</dd></div>
                <div><dt>Event ID</dt><dd>{selected.event_id || '—'}</dd></div>
                <div><dt>Detection rule</dt><dd>{selected.rule || '—'}</dd></div>
                <div><dt>Finding ID</dt><dd>{selected.finding_id || '—'}</dd></div>
              </dl>
              {selected.finding_id && <button className="btn" onClick={() => go('Monitoring')}>Inspect correlated finding</button>}
              {selected.details && <><h3>Details</h3><pre className="log-full-message">{selected.details}</pre></>}
              <h3>Metadata</h3><pre className="metadata-code">{JSON.stringify(selected.metadata, null, 2)}</pre>
            </>
          ) : (
            <>
              <h2>Event details</h2>
              <Empty title={loading ? 'Loading events' : 'Select an event'}>{loading ? 'Fetching stored runtime events.' : 'Choose a row to inspect its fields.'}</Empty>
            </>
          )}
        </aside>
      </div>
    </>
  );
}
