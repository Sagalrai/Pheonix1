'use client';

import { useCallback, useEffect, useState } from 'react';
import { isOpen, request } from './lib';
import Coverage from './views/Coverage';
import Home from './views/Home';
import Issues from './views/Issues';
import LogInspection from './views/LogInspection';
import Monitoring from './views/Monitoring';
import Setup from './views/Setup';
import Settings from './views/Settings';

const PAGES = {
  Overview: Home,
  Coverage,
  Findings: Issues,
  'Log Inspection': LogInspection,
  Monitoring,
  Connections: Setup,
  Settings,
};

const NAV_ICONS = {
  Overview: <><path d="M3 3h7v7H3z" /><path d="M14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z" /></>,
  Coverage: <><path d="M4 19V5M4 19h16" /><path d="m7 15 3-4 3 2 5-7" /></>,
  Findings: <><path d="M5 4h14v16H5z" /><path d="M8 8h8M8 12h8M8 16h5" /></>,
  'Log Inspection': <><path d="M4 5h16M4 10h10M4 15h16M4 20h10" /><path d="M18 8v4" /></>,
  Monitoring: <><path d="M3 12h4l3-7 4 14 3-7h4" /></>,
  Connections: <><path d="M9 15l6-6" /><path d="M7 17H6a4 4 0 0 1 0-8h4M17 7h1a4 4 0 1 1 0 8h-4" /></>,
  Settings: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.6 2.8-.2-.1a1.7 1.7 0 0 0-1.9.3l-.2.2h-3.2l-.1-.2a1.7 1.7 0 0 0-1.5-1.1 1.7 1.7 0 0 0-1.5 1.1l-.1.2H6.3l-.2-.2a1.7 1.7 0 0 0-1.9-.3l-.2.1-1.6-2.8.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.4-1v-3.2a1.7 1.7 0 0 0 1.4-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1 1.6-2.8.2.1a1.7 1.7 0 0 0 1.9-.3l.2-.2h3.2l.1.2a1.7 1.7 0 0 0 1.5 1.1 1.7 1.7 0 0 0 1.5-1.1l.1-.2h3.2l.2.2a1.7 1.7 0 0 0 1.9.3l.2-.1 1.6 2.8-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.4 1v3.2a1.7 1.7 0 0 0-1.4 1z" /></>,
};

export default function Dashboard() {
  const [key, setKey] = useState('');
  const [draft, setDraft] = useState('');
  const [data, setData] = useState(null);
  const [page, setPage] = useState('Overview');
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const [apiStatus, setApiStatus] = useState('checking');
  const [dataError, setDataError] = useState('');

  const load = useCallback(async (adminKey) => {
    let health;
    try {
      health = await request('/health');
      setApiStatus('connected');
    } catch (error) {
      setApiStatus('unavailable');
      throw error;
    }
    const [projects, blindSpots, coverage] = await Promise.all([
      request('/projects', adminKey),
      request('/blind-spots', adminKey),
      request('/coverage', adminKey),
    ]);
    const states = Object.fromEntries(await Promise.all(
      projects.map(async (project) => [project.id, await request(`/projects/${project.id}/state`, adminKey)]),
    ));
    setData({ projects, health, states, blindSpots, coverage });
    setDataError('');
  }, []);

  const api = useCallback((path, options) => request(path, key, options), [key]);

  useEffect(() => {
    if (!key) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) load(key).catch((error) => setDataError(error.message));
    }, 5000);
    return () => clearInterval(timer);
  }, [key, load]);

  const unlock = async (event) => {
    event.preventDefault();
    setBusy(true);
    try {
      await load(draft);
      setKey(draft);
      setDraft('');
      setMessage(null);
    } catch (error) {
      setMessage({ error: true, text: error.message });
    } finally {
      setBusy(false);
    }
  };

  const act = async (work, done) => {
    setBusy(true);
    setMessage(null);
    try {
      const result = await work(api);
      setMessage({ text: done });
      return result;
    } catch (error) {
      setMessage({ error: true, text: error.message });
    } finally {
      await load(key).catch((error) => setDataError(error.message));
      setBusy(false);
    }
  };

  if (!key) {
    return (
      <main className="gate">
        <form className="card form" onSubmit={unlock}>
          <div className="brand-lockup"><span className="brand-mark">P</span><strong>Phoenix</strong></div>
          <h1>Security workspace</h1>
          <label>Admin key<input type="password" autoFocus required value={draft} onChange={(e) => setDraft(e.target.value)} /></label>
          <button className="btn primary" disabled={busy}>{busy ? 'Opening…' : 'Unlock'}</button>
          {message && <p className="notice bad" role="alert">{message.text}</p>}
        </form>
      </main>
    );
  }

  const tag = (field) => data.projects.flatMap((project) => (
    (data.states[project.id]?.[field] || []).map((row) => ({
      ...row,
      project_id: project.id,
      project_name: project.name,
    }))
  ));
  const findings = tag('findings');
  const events = tag('events').sort((a, b) => b.ts - a.ts);
  const projects = data.projects.map((project) => ({
    ...project,
    lastScan: data.states[project.id]?.timeline.find((item) => item.message.startsWith('Scan finished'))?.ts,
  }));
  const count = findings.filter(isOpen).length;
  const go = (next) => {
    setPage(next);
    setMessage(null);
    window.scrollTo(0, 0);
  };
  const openIssue = (finding) => {
    setSelected(finding);
    go('Findings');
  };
  const Page = PAGES[page];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup"><span className="brand-mark">P</span><strong>Phoenix</strong></div>
        <span className="sidebar-label">Workspace</span>
        <nav className="side-nav" aria-label="Main navigation">
          {Object.keys(PAGES).map((name) => (
            <button key={name} className={page === name ? 'active' : ''} aria-current={page === name ? 'page' : undefined} onClick={() => go(name)}>
              <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{NAV_ICONS[name]}</svg>
              <span>{name}</span>
              {name === 'Findings' && count > 0 && <span className="nav-count">{count}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <span className="connection-dot" />
          <span>Local workspace</span>
        </div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div className="mobile-brand"><span className="brand-mark">P</span><strong>Phoenix</strong></div>
          <div className="topbar-title">{page}</div>
          <div className="topbar-meta"><span className={`live-dot ${apiStatus === 'unavailable' ? 'offline' : ''}`} />{apiStatus === 'checking' ? 'Checking API' : apiStatus === 'unavailable' ? 'API unavailable' : 'API connected'}</div>
          <button className="btn quiet lock-button" onClick={() => { setKey(''); setData(null); }}>Lock</button>
        </header>
        <main className="page">
          {dataError && <div className="notice bad" role="alert">Dashboard data could not be refreshed: {dataError}<span>Showing the last successfully loaded results.</span></div>}
          {message && <div className={`notice ${message.error ? 'bad' : 'good'}`} role="status">{message.text}<button className="link" onClick={() => setMessage(null)}>Dismiss</button></div>}
          <Page
            {...{
              projects,
              findings,
              events,
              selected,
              openIssue,
              busy,
              act,
              go,
              states: data.states,
              health: data.health,
              blindSpots: data.blindSpots,
              coverage: data.coverage,
              api,
            }}
          />
        </main>
      </div>
    </div>
  );
}
