import { useState } from 'react';
import { plural, when } from '../lib';
import { Confirm } from '../ui';

export default function Setup({ projects, health, busy, act }) {
  const [form, setForm] = useState({ name: '', website_url: '', target_path: '', allow_gemini: false });
  const [revealed, setRevealed] = useState(null);
  const checks = [
    ['Scanner', health?.semgrep_installed, 'Run ./setup.sh to install it.'],
    ['Docker', health?.docker_available, 'Install and start Docker. Fixes are tested inside it.'],
    ['Test sandbox', health?.sandbox_ready, 'Run: docker build -t phoenix-sandbox docker/test-environment'],
    ['Gemini key (optional)', health?.gemini_configured, 'Add GEMINI_API_KEY to phoenix/.env and restart.'],
  ];
  const add = (event) => {
    event.preventDefault();
    act(async (api) => {
      const created = await api('/projects', { method: 'POST', body: form });
      setRevealed(created);
      setForm({ name: '', website_url: '', target_path: '', allow_gemini: false });
      return created;
    }, 'Project added. Scan it from the list.');
  };

  const copyToken = async () => {
    if (!revealed?.connection_token) return;
    await navigator.clipboard.writeText(revealed.connection_token);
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
          <span className="muted">{p.website_url || 'No website URL'}. {p.available ? `Folder ${p.target_name}` : 'No local source folder'}. {plural(p.finding_count, 'issue')} recorded. Last scan {when(p.lastScan)}.</span>
          <span className={p.connection_status === 'connected' ? 'ok' : p.connection_status === 'revoked' ? 'warn' : 'muted'}>
            Connection: {p.connection_status === 'connected' ? 'Connected' : p.connection_status === 'revoked' ? 'Revoked' : p.connection_status === 'disconnected' ? 'Disconnected' : 'Pending'}
          </span>
          <label className="toggle">
            <input type="checkbox" checked={p.gemini_enabled} disabled={busy}
              onChange={() => act((api) => api(`/projects/${p.id}/gemini`, { method: 'POST', body: { allow_gemini: !p.gemini_enabled } }), 'Saved.')} />
            AI help (sends the affected code to Google Gemini)
          </label>
          <span className="actions">
            <button className="btn" disabled={busy || !p.available} onClick={() => act((api) => api(`/projects/${p.id}/scan`, { method: 'POST' }), 'Scan started.')}>Scan</button>
            <button className="btn" disabled={busy} onClick={() => act(async (api) => {
              const rotated = await api(`/projects/${p.id}/connection/rotate`, { method: 'POST' });
              setRevealed({ ...p, connection_token: rotated.connection_token, token_prefix: rotated.token_prefix });
            }, 'Connection token rotated. The old token is invalid.')}>Rotate token</button>
            {p.connection_status !== 'revoked' && <Confirm label="Disconnect" confirm="Disconnect website and revoke token"
              disabled={busy}
              onConfirm={() => act((api) => api(`/projects/${p.id}/connection/disconnect`, { method: 'POST' }), 'Website disconnected and token revoked.')} />}
            {p.id !== 'demo' && <Confirm label="Remove" confirm="Remove project and history" disabled={busy}
              onConfirm={() => act((api) => api(`/projects/${p.id}`, { method: 'DELETE' }), 'Project removed. Your files were not touched.')} />}
          </span>
        </li>
      ))}</ul>

      <h2>Add a project</h2>
      <form className="card form" onSubmit={add}>
        <label>Name<input required maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Website URL<input required type="url" maxLength={2048} placeholder="https://example.com" value={form.website_url} onChange={(e) => setForm({ ...form, website_url: e.target.value })} /></label>
        <label>Local folder <span className="muted">(optional for source scanning)</span><input placeholder="/home/you/code/my-app" value={form.target_path} onChange={(e) => setForm({ ...form, target_path: e.target.value })} /></label>
        <p className="muted">If you set a local folder, use a JavaScript project with package.json and lib inside your allowed project root.</p>
        <label className="toggle"><input type="checkbox" checked={form.allow_gemini} onChange={(e) => setForm({ ...form, allow_gemini: e.target.checked })} />Turn on AI help</label>
        <button className="btn primary" disabled={busy}>Connect website</button>
      </form>
      {revealed?.connection_token && (
        <section className="card" role="region" aria-label="New project connection">
          <h2>Save this connection token</h2>
          <p className="muted">This is the only time Phoenix will show it.</p>
          <pre>{revealed.connection_token}</pre>
          <div className="actions">
            <button type="button" className="btn primary" onClick={copyToken}>Copy token</button>
            <button type="button" className="btn" onClick={() => setRevealed(null)}>Hide token</button>
          </div>
          <h3>Add to your website .env</h3>
          <pre>{`PHOENIX_API_URL=https://your-phoenix-server.com\nPHOENIX_PROJECT_TOKEN=${revealed.connection_token}`}</pre>
          <p className="muted">For this local setup, use `http://127.0.0.1:8000` only during development. Rotating or disconnecting will invalidate this token.</p>
        </section>
      )}
    </>
  );
}
