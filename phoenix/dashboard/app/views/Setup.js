import { useState } from 'react';
import { plural, when } from '../lib';
import { Confirm } from '../ui';

export default function Setup({ projects, health, busy, act }) {
  const [form, setForm] = useState({ name: '', target_path: '', allow_gemini: false });
  const checks = [
    ['Scanner', health?.semgrep_installed, 'Run ./setup.sh to install it.'],
    ['Docker', health?.docker_available, 'Install and start Docker. Fixes are tested inside it.'],
    ['Test sandbox', health?.sandbox_ready, 'Run: docker build -t phoenix-sandbox docker/test-environment'],
    ['Gemini key (optional)', health?.gemini_configured, 'Add GEMINI_API_KEY to phoenix/.env and restart.'],
  ];
  const add = (event) => {
    event.preventDefault();
    act(async (api) => {
      await api('/projects', { method: 'POST', body: form });
      setForm({ name: '', target_path: '', allow_gemini: false });
    }, 'Project added. Scan it from the list.');
  };

  return (
    <>
      <h1>Setup</h1>
      <h2>Is everything ready?</h2>
      <ul className="list">{checks.map(([name, ok, help]) => (
        <li className="item check" key={name}>
          <span className={ok ? 'ok' : 'warn'}>{ok ? 'Ready' : 'Missing'}</span>
          <strong>{name}</strong>
          <span className="muted">{ok ? '' : help}</span>
        </li>
      ))}</ul>

      <h2>Projects</h2>
      <ul className="list">{projects.map((p) => (
        <li className="item" key={p.id}>
          <strong>{p.name}</strong>
          <span className="muted">{p.available ? `Folder ${p.target_name}` : `Folder ${p.target_name} is missing`}. {plural(p.finding_count, 'issue')} recorded. Last scan {when(p.lastScan)}.</span>
          <label className="toggle">
            <input type="checkbox" checked={p.gemini_enabled} disabled={busy}
              onChange={() => act((api) => api(`/projects/${p.id}/gemini`, { method: 'POST', body: { allow_gemini: !p.gemini_enabled } }), 'Saved.')} />
            AI help (sends the affected code to Google Gemini)
          </label>
          <span className="actions">
            <button className="btn" disabled={busy || !p.available} onClick={() => act((api) => api(`/projects/${p.id}/scan`, { method: 'POST' }), 'Scan started.')}>Scan</button>
            {p.id !== 'demo' && <Confirm label="Remove" confirm="Remove project and history" disabled={busy}
              onConfirm={() => act((api) => api(`/projects/${p.id}`, { method: 'DELETE' }), 'Project removed. Your files were not touched.')} />}
          </span>
        </li>
      ))}</ul>

      <h2>Add a project</h2>
      <form className="card form" onSubmit={add}>
        <label>Name<input required maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Folder path<input required placeholder="/home/you/code/my-app" value={form.target_path} onChange={(e) => setForm({ ...form, target_path: e.target.value })} /></label>
        <p className="muted">A JavaScript project with a package.json and a lib folder, inside your allowed project root.</p>
        <label className="toggle"><input type="checkbox" checked={form.allow_gemini} onChange={(e) => setForm({ ...form, allow_gemini: e.target.checked })} />Turn on AI help</label>
        <button className="btn primary" disabled={busy}>Add project</button>
      </form>

      <h2>Watch a running app</h2>
      <p>Create a token in <code>phoenix/backend</code>, then give it to your app as <code>PHOENIX_AGENT_TOKEN</code> with <code>PHOENIX_URL=http://localhost:8000</code>. Tokens last 7 days.</p>
      <pre>{`python main.py token ${projects.at(-1)?.id || 'demo'}`}</pre>
    </>
  );
}
