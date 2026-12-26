import { useState } from 'react';
import { API, when } from '../lib';
import { Confirm } from '../ui';

const STATUS = {
  not_connected: 'Not connected',
  pending: 'Pending setup',
  connecting: 'Connecting',
  connected: 'Connected',
  partially_connected: 'Partially connected',
  disconnected: 'Disconnected',
  authentication_failed: 'Authentication failed',
  error: 'Error',
  revoked: 'Revoked',
};

function Status({ value }) {
  const good = value === 'connected';
  const bad = value === 'error' || value === 'authentication_failed' || value === 'revoked';
  return <span className={good ? 'ok' : bad ? 'warn' : 'muted'}>{STATUS[value] || value || STATUS.not_connected}</span>;
}

export default function Setup({ projects, busy, act }) {
  const [form, setForm] = useState({ name: '', backend_url: '', source_path: '' });
  const [revealed, setRevealed] = useState(null);
  const [github, setGithub] = useState({});
  const [runtimeUrls, setRuntimeUrls] = useState({});
  const [localPaths, setLocalPaths] = useState({});
  const [runtimeEvents, setRuntimeEvents] = useState({});
  const [runtimeFilters, setRuntimeFilters] = useState({});
  const updateGithub = (id, patch) => setGithub((current) => ({
    ...current,
    [id]: { ...(current[id] || {}), ...patch },
  }));

  const add = (event) => {
    event.preventDefault();
    act(async (api) => {
      const created = await api('/projects', {
        method: 'POST',
        body: {
          name: form.name,
          website_url: form.backend_url,
          target_path: form.source_path,
        },
      });
      if (form.backend_url) {
        await api(`/projects/${created.id}/runtime/connection`, {
          method: 'POST',
          body: { backend_url: form.backend_url, provider: 'render' },
        });
      }
      setRevealed(created);
      setForm({ name: '', backend_url: '', source_path: '' });
    }, 'Software project created. Configure either connection now or later.');
  };

  const copy = async (value) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      throw new Error('Clipboard access is unavailable. Select and copy the displayed value.');
    }
  };

  const runtimeEnvironment = (token) => `PHOENIX_API_URL=${API}\nPHOENIX_PROJECT_TOKEN=${token}`;

  const loadRuntimeEvents = (api, project, beforeId) => {
    const filters = runtimeFilters[project] || {};
    const params = new URLSearchParams({ limit: '50' });
    if (beforeId) params.set('before_id', String(beforeId));
    if (filters.category) params.set('category', filters.category);
    if (filters.severity) params.set('severity', filters.severity);
    return api(`/projects/${project}/runtime/events?${params}`).then((result) => {
      setRuntimeEvents((current) => ({
        ...current,
        [project]: {
          events: beforeId ? [...(current[project]?.events || []), ...result.events] : result.events,
          nextBeforeId: result.next_before_id,
        },
      }));
    });
  };

  return (
    <>
      <h1>Connect software</h1>
      <p className="muted">Runtime and source connect independently.</p>

      <h2>New project</h2>
      <form className="card form" onSubmit={add}>
        <label>Software name<input required maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Public backend URL <span className="muted">(optional; HTTPS required for deployed services)</span><input type="url" maxLength={2048} placeholder="https://api.example.com" value={form.backend_url} onChange={(e) => setForm({ ...form, backend_url: e.target.value })} /></label>
        <label>Local source folder <span className="muted">(optional)</span><input placeholder="/home/you/code/my-app" value={form.source_path} onChange={(e) => setForm({ ...form, source_path: e.target.value })} /></label>
        <button className="btn primary" disabled={busy}>Create project</button>
      </form>

      {revealed?.connection_token && (
        <section className="card">
          <h2>Save the runtime token</h2>
          <p className="token-warning">Shown once · Keep private · Never commit</p>
          <pre>{revealed.connection_token}</pre>
          <div className="actions">
            <button type="button" className="btn primary" onClick={() => act(() => copy(revealed.connection_token), 'Token copied.')}>Copy token</button>
            <button type="button" className="btn" onClick={() => setRevealed(null)}>Hide token</button>
          </div>
          <h3>Render Background Worker</h3>
          <ol>
            <li>Create a Background Worker.</li>
            <li>Start the agent with <code>node worker.js</code>.</li>
            <li>Add these environment variables.</li>
            <li>Deploy. Status updates after the first heartbeat.</li>
          </ol>
          <pre>{runtimeEnvironment(revealed.connection_token)}</pre>
          <p className="muted">Heartbeat only. Logs require explicit event reporting.</p>
        </section>
      )}

      <h2>Projects</h2>
      <ul className="list">{projects.map((p) => {
        const source = p.source_connection || {};
        const runtimeUrl = runtimeUrls[p.id] ?? p.runtime_backend_url ?? p.website_url ?? '';
        const gh = github[p.id] || {};
        return (
          <li className="item" key={p.id}>
            <strong>{p.name}</strong>
            <section className="connection-card">
              <h3>Runtime connection</h3>
              <p>Backend: {p.runtime_backend_url || 'Not set'} · Agent: <Status value={p.runtime_status} /></p>
              <p className="muted">Last heartbeat: {when(p.runtime_last_heartbeat_at)}. Last structured event: {when(p.runtime_last_event_at)}.</p>
              <label>Public backend URL<input type="url" maxLength={2048} placeholder="https://api.example.com" value={runtimeUrl} onChange={(e) => setRuntimeUrls({ ...runtimeUrls, [p.id]: e.target.value })} /></label>
              <div className="actions">
                <button className="btn" disabled={busy || !runtimeUrl} onClick={() => act((api) => api(`/projects/${p.id}/runtime/connection`, { method: 'POST', body: { backend_url: runtimeUrl, provider: 'render' } }), 'Runtime setup saved. Add the environment variables to your Render worker.')}>Connect Render backend</button>
                <button className="btn" disabled={busy} onClick={() => act(async (api) => {
                  const token = await api(`/projects/${p.id}/runtime/rotate`, { method: 'POST' });
                  setRevealed({ ...p, connection_token: token.connection_token });
                }, 'Runtime token rotated. The previous token is invalid.')}>Rotate token</button>
                {p.runtime_status !== 'revoked' && <Confirm label="Disconnect runtime" confirm="Revoke runtime token"
                  disabled={busy}
                  onConfirm={() => act((api) => api(`/projects/${p.id}/runtime/disconnect`, { method: 'POST' }), 'Runtime token revoked. Source code connection was not changed.')} />}
                <label>Event type<select value={runtimeFilters[p.id]?.category || ''} onChange={(e) => setRuntimeFilters({
                  ...runtimeFilters,
                  [p.id]: { ...runtimeFilters[p.id], category: e.target.value },
                })}>
                  <option value="">All event types</option>
                  {['application_log', 'api_error', 'server_error', 'database_error', 'authentication_failure', 'health', 'security'].map((category) => <option value={category} key={category}>{category.replaceAll('_', ' ')}</option>)}
                </select></label>
                <label>Severity<select value={runtimeFilters[p.id]?.severity || ''} onChange={(e) => setRuntimeFilters({
                  ...runtimeFilters,
                  [p.id]: { ...runtimeFilters[p.id], severity: e.target.value },
                })}>
                  <option value="">All severities</option>
                  {['info', 'low', 'medium', 'high', 'critical'].map((severity) => <option key={severity}>{severity}</option>)}
                </select></label>
                <button className="btn" disabled={busy} onClick={() => act((api) => loadRuntimeEvents(api, p.id), 'Recent runtime events loaded.')}>Load events</button>
              </div>
              <p className="muted">Heartbeat only · logs are not configured automatically.</p>
              {(runtimeEvents[p.id]?.events || []).map((item) => <p className="mono" key={item.id}>{when(item.ts)} · {item.severity} · {item.category} · {item.message}</p>)}
              {runtimeEvents[p.id]?.nextBeforeId && <button className="btn" disabled={busy} onClick={() => act((api) => loadRuntimeEvents(api, p.id, runtimeEvents[p.id].nextBeforeId), 'Older runtime events loaded.')}>Load older events</button>}
            </section>

            <section className="connection-card">
              <h3>Source code connection</h3>
              <p>Provider: {source.provider || '—'} · Status: <Status value={source.status || 'not_connected'} /></p>
              {source.repository && <p className="muted">{source.repository} · branch {source.branch} · last scan {when(source.last_scan_at)}</p>}
              {source.error_message && <p className="warn">{source.error_message}</p>}
              <details>
                <summary>Connect a GitHub repository</summary>
                <p className="muted">Fine-grained token · read-only Contents and Metadata.</p>
                <label>GitHub read-only token<input type="password" autoComplete="new-password" maxLength={1024} value={gh.token || ''} onChange={(e) => updateGithub(p.id, { token: e.target.value })} /></label>
                <div className="actions">
                  <button className="btn" disabled={busy || !gh.token} onClick={() => act(async (api) => {
                    const result = await api(`/projects/${p.id}/source/github/repositories`, { method: 'POST', body: { github_token: gh.token } });
                    updateGithub(p.id, { repositories: result.repositories, repository: '', branches: [], branch: '' });
                  }, 'Repositories loaded.')}>List repositories</button>
                </div>
                {gh.repositories?.length > 0 && <>
                  <label>Repository<select value={gh.repository || ''} onChange={(e) => updateGithub(p.id, { repository: e.target.value, branch: '', branches: [] })}>
                    <option value="">Choose a repository</option>
                    {gh.repositories.map((repo) => <option key={repo.full_name} value={repo.full_name}>{repo.full_name}{repo.private ? ' (private)' : ''}</option>)}
                  </select></label>
                  <button className="btn" disabled={busy || !gh.repository} onClick={() => act(async (api) => {
                    const result = await api(`/projects/${p.id}/source/github/branches`, {
                      method: 'POST',
                      body: { github_token: gh.token, repository: gh.repository, branch: 'main' },
                    });
                    updateGithub(p.id, { branches: result.branches, branch: result.branches[0] || '' });
                  }, 'Branches loaded.')}>Load branches</button>
                  {gh.branches?.length > 0 && <>
                    <label>Branch<select value={gh.branch || ''} onChange={(e) => updateGithub(p.id, { branch: e.target.value })}>
                      {gh.branches.map((branch) => <option key={branch}>{branch}</option>)}
                    </select></label>
                    <button className="btn primary" disabled={busy || !gh.branch} onClick={() => act(async (api) => {
                      await api(`/projects/${p.id}/source/github`, {
                        method: 'POST',
                        body: { github_token: gh.token, repository: gh.repository, branch: gh.branch },
                      });
                      updateGithub(p.id, { token: '', repositories: [], branches: [], repository: '', branch: '' });
                    }, 'GitHub source connected.')}>Connect source</button>
                  </>}
                </>}
              </details>
              <details>
                <summary>Connect a local source folder</summary>
                <p className="muted">Local folder · under configured source root · needs lib/ and package.json.</p>
                <label>Folder path<input maxLength={4096} placeholder="/home/you/code/my-app" value={localPaths[p.id] || ''} onChange={(e) => setLocalPaths({ ...localPaths, [p.id]: e.target.value })} /></label>
                <button className="btn" disabled={busy || !localPaths[p.id]} onClick={() => act((api) => api(`/projects/${p.id}/source/local`, { method: 'POST', body: { source_path: localPaths[p.id] } }), 'Local source connected.')}>Connect folder</button>
              </details>
              <div className="actions">
                <button className="btn" disabled={busy || source.status !== 'connected'} onClick={() => act((api) => api(`/projects/${p.id}/source/rescan`, { method: 'POST' }), 'Source scan started.')}>Scan source</button>
                {source.status === 'connected' && <Confirm label="Disconnect source" confirm="Disconnect source only"
                  disabled={busy}
                  onConfirm={() => act((api) => api(`/projects/${p.id}/source/disconnect`, { method: 'POST' }), 'Source disconnected. Runtime connection was not changed.')} />}
              </div>
            </section>
            {p.id !== 'demo' && <Confirm label="Remove project" confirm="Remove project and history" disabled={busy}
              onConfirm={() => act((api) => api(`/projects/${p.id}`, { method: 'DELETE' }), 'Project and Phoenix history removed. Source files were not touched.')} />}
          </li>
        );
      })}</ul>
    </>
  );
}
