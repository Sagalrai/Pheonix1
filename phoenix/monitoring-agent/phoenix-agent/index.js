const { randomUUID } = require('node:crypto');

const AGENT_ID = randomUUID();
const AGENT_VERSION = require('./package.json').version;
let heartbeatTimer = null;
let heartbeatDelay = 15000;

function connectionConfig() {
  const url = process.env.PHOENIX_API_URL || process.env.PHOENIX_URL;
  const token = process.env.PHOENIX_PROJECT_TOKEN || process.env.PHOENIX_AGENT_TOKEN;
  if (!url || !token) return null;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
    return null;
  }
  return { url: parsed.toString().replace(/\/$/, ''), token };
}

async function post(path, body) {
  const config = connectionConfig();
  if (!config) return false;
  try {
    const response = await fetch(`${config.url}${path}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${config.token}`,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
    return response.ok;
  } catch {
    return false;
  }
}

async function heartbeat() {
  const connected = await post('/agent/heartbeat', {
    agent_id: AGENT_ID,
    agent_name: 'website',
    agent_version: AGENT_VERSION,
  });
  if (connected) heartbeatDelay = 15000;
  else heartbeatDelay = Math.min(heartbeatDelay * 2, 300000);
  if (heartbeatTimer) clearTimeout(heartbeatTimer);
  heartbeatTimer = setTimeout(heartbeat, heartbeatDelay);
  if (heartbeatTimer.unref) heartbeatTimer.unref();
  return connected;
}

heartbeat();

// Wraps a route handler and reports login events. Never sends passwords or tokens.
function send(event) {
  const config = connectionConfig();
  if (!config) return;
  // Fire and forget: monitoring must never break or slow the app.
  fetch(`${config.url}/events`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${config.token}` },
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(3000),
  }).catch(() => {});
}

function withPhoenix(handler) {
  return async (req, ctx) => {
    const copy = req.clone();
    const res = await handler(req, ctx);
    const body = await copy.json().catch(() => ({}));
    send({
      type: 'login',
      username: String(body?.username ?? '').slice(0, 200),
      status: res.status,
      ip: (req.headers.get('x-forwarded-for') || 'local').slice(0, 64),
    });
    return res;
  };
}
function stop() {
  if (heartbeatTimer) clearTimeout(heartbeatTimer);
  heartbeatTimer = null;
}

module.exports = { withPhoenix, report: send, heartbeat, stop, connectionConfig };
