'use client';

import { useCallback, useEffect, useState } from 'react';
import { isOpen, request } from './lib';
import Attacks from './views/Attacks';
import Home from './views/Home';
import Issues from './views/Issues';
import Setup from './views/Setup';

const PAGES = { Home, Issues, Attacks, Setup };

export default function Dashboard() {
  const [key, setKey] = useState('');
  const [draft, setDraft] = useState('');
  const [data, setData] = useState(null);
  const [page, setPage] = useState('Home');
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const [offline, setOffline] = useState('');

  const load = useCallback(async (adminKey) => {
    const [projects, health] = await Promise.all([request('/projects', adminKey), request('/health')]);
    const states = Object.fromEntries(await Promise.all(projects.map(async (p) => [p.id, await request(`/projects/${p.id}/state`, adminKey)])));
    setData({ projects, health, states });
    setOffline('');
  }, []);

  useEffect(() => {
    if (!key) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) load(key).catch((error) => setOffline(error.message));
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
      const result = await work((path, options) => request(path, key, options));
      setMessage({ text: done });
      return result;
    } catch (error) {
      setMessage({ error: true, text: error.message });
    } finally {
      await load(key).catch((error) => setOffline(error.message));
      setBusy(false);
    }
  };

  if (!key) {
    return (
      <main className="gate">
        <form className="card form" onSubmit={unlock}>
          <h1>Phoenix</h1>
          <p>Enter your admin key to open the dashboard.</p>
          <label>Admin key<input type="password" autoFocus required value={draft} onChange={(e) => setDraft(e.target.value)} /></label>
          <button className="btn primary" disabled={busy}>{busy ? 'Opening…' : 'Open dashboard'}</button>
          {message && <p className="warn" role="alert">{message.text}</p>}
          <p className="muted">It is the PHOENIX_ADMIN_KEY line in phoenix/.env.</p>
        </form>
      </main>
    );
  }

  const tag = (field) => data.projects.flatMap((p) => data.states[p.id][field].map((row) => ({ ...row, project_id: p.id, project_name: p.name })));
  const findings = tag('findings');
  const events = tag('events').sort((a, b) => b.ts - a.ts);
  const projects = data.projects.map((p) => ({ ...p, lastScan: data.states[p.id].timeline.find((t) => t.message.startsWith('Scan finished'))?.ts }));
  const count = findings.filter(isOpen).length;
  const go = (next) => { setPage(next); setMessage(null); window.scrollTo(0, 0); };
  const openIssue = (finding) => { setSelected(finding); go('Issues'); };
  const Page = PAGES[page];

  return (
    <>
      <header className="top">
        <strong>Phoenix</strong>
        <nav aria-label="Main">{Object.keys(PAGES).map((name) => (
          <button key={name} aria-current={page === name ? 'page' : undefined} onClick={() => go(name)}>
            {name}{name === 'Issues' && count > 0 && <span className="count">{count}</span>}
          </button>
        ))}</nav>
        <button className="link" onClick={() => { setKey(''); setData(null); }}>Lock</button>
      </header>
      <main className="page">
        {offline && <p className="notice" role="alert">{offline} Showing the last results.</p>}
        {message && <p className={`notice ${message.error ? 'bad' : 'good'}`} role="status">{message.text} <button className="link" onClick={() => setMessage(null)}>Dismiss</button></p>}
        <Page {...{ projects, findings, events, selected, openIssue, busy, act, go }} states={data.states} health={data.health} />
      </main>
    </>
  );
}
