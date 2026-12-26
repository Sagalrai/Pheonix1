'use client';
import { useEffect, useState } from 'react';
import { api, fields } from '../../lib/client';
import { scenarios } from './scenarios';

export default function Admin() {
  const [d, setD] = useState(null), [msg, setMsg] = useState(''), [edit, setEdit] = useState({});
  const [demo, setDemo] = useState(false);
  const load = () => Promise.all([api('/api/store/admin'), api('/api/demo')])
    .then(([data, activity]) => { setD(data); setDemo(activity.active); })
    .catch(() => setD(null));
  const change = (body) => api('/api/store/admin', body).then(() => { setMsg('Saved'); setEdit({}); load(); }).catch((e) => setMsg(e.message));
  const toggleDemo = () => api('/api/demo', { action: demo ? 'stop' : 'start' })
    .then((activity) => { setDemo(activity.active); setMsg(activity.active ? 'DEMO activity started' : 'DEMO activity stopped'); })
    .catch((e) => setMsg(e.message));
  // Refresh only after sign-in, so an idle login page does not create access violations.
  useEffect(() => { if (!d) return; const t = setInterval(load, 3000); return () => clearInterval(t); }, [!!d]);

  if (!d) return <main><h2>Store admin</h2><form onSubmit={(e) => api('/api/store/admin-login', fields(e)).then(load).catch((x) => setMsg(x.message))}>
    <input name="username" placeholder="Username" /><input name="password" type="password" placeholder="Password" /><button>Sign in</button></form><p>{msg}</p></main>;

  return <main>
    <h2>Store admin</h2>
    <p>Phoenix API: <b>{d.phoenix_api_reachable ? 'reachable' : 'not reachable'}</b>. {msg}</p>
    <p>{d.stats.users} users, {d.stats.products} products, {d.stats.orders} orders, ${d.stats.revenue} demo revenue</p>
    <section className="card" aria-label="Demo activity generator">
      <h3>DEMO activity</h3>
      <p>Harmless catalog and order reads are sent through Phoenix monitoring and labelled DEMO.</p>
      <button onClick={toggleDemo}>{demo ? 'Stop demo activity' : 'Start demo activity'}</button>
      <span role="status"> {demo ? 'Running' : 'Stopped'}</span>
    </section>
    {process.env.NODE_ENV === 'development' && <div className="card"><h3>Attack simulation</h3>
      {Object.entries(scenarios).map(([name, fn]) => <button key={name} onClick={() => fn().then(() => { setMsg(`Ran: ${name}`); load(); })}>{name}</button>)}</div>}
    <h3>Security events, logins and activity</h3>
    <div className="card">{d.events.map((e) => <div key={e.id}>{new Date(e.ts * 1000).toLocaleTimeString()} {e.type} {e.username} ({e.status})</div>)}</div>
    <h3>Products and inventory</h3>
    {d.products.map((p) => <p key={p.id}>{p.icon} {p.name}, ${p.price}, stock {p.stock} <button onClick={() => setEdit(p)}>Edit</button> <button onClick={() => change({ op: 'deleteProduct', id: p.id })}>Delete</button></p>)}
    <form key={edit.id || 0} onSubmit={(e) => change({ op: 'saveProduct', id: edit.id, ...fields(e) })}>
      {['name', 'icon', 'description', 'price', 'stock'].map((k) => <input key={k} name={k} placeholder={k} defaultValue={edit[k]} />)}
      <button>{edit.id ? 'Save product' : 'Add product'}</button></form>
    <h3>Orders</h3>
    {d.orders.map((o) => <p key={o.id}>#{o.id} {o.items} (${o.total}) <select value={o.status} onChange={(e) => change({ op: 'orderStatus', id: o.id, status: e.target.value })}>
      {['new', 'shipped', 'cancelled'].map((s) => <option key={s}>{s}</option>)}</select></p>)}
    <h3>Users</h3>
    {d.users.map((u) => <p key={u.id}>{u.username} ({u.role}) {u.role !== 'admin' && <button onClick={() => change({ op: 'deleteUser', id: u.id })}>Delete</button>}</p>)}
    <h3>Messages</h3>{d.messages.map((m) => <p key={m.id}>{m.email}: {m.body}</p>)}
    <h3>Settings</h3><form onSubmit={(e) => change({ op: 'settings', ...fields(e) })}><input name="name" placeholder="Store name" required /><button>Save name</button></form>
  </main>;
}
