const { createHash, randomUUID } = require('node:crypto');

const AGENT_VERSION = require('./package.json').version;
const HEARTBEAT_INTERVAL = 15000;
const MAX_QUEUE_SIZE = 500;
const RETRYABLE_STATUS = new Set([408, 425, 429]);
let heartbeatTimer = null;
let heartbeatDelay = HEARTBEAT_INTERVAL;
let eventTimer = null;
let eventRetryDelay = 1000;
let drainingEvents = false;
let started = false;
let agentStatus = 'disconnected';
const eventQueue = [];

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
  if ((parsed.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname))
    || parsed.username || parsed.password) {
    return null;
  }
  return { url: parsed.toString().replace(/\/$/, ''), token };
}

function agentId() {
  const configured = process.env.PHOENIX_AGENT_ID;
  if (configured && /^[A-Za-z0-9._-]{8,128}$/.test(configured)) return configured;
  const config = connectionConfig();
  return config
    ? `agent-${createHash('sha256').update(config.token).digest('hex').slice(0, 32)}`
    : 'agent-unconfigured';
}

async function post(path, body) {
  const config = connectionConfig();
  if (!config) return { ok: false, status: 0 };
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
    return { ok: response.ok, status: response.status };
  } catch {
    return { ok: false, status: 0 };
  }
}

function scheduleHeartbeat(delay = heartbeatDelay) {
  if (heartbeatTimer) clearTimeout(heartbeatTimer);
  heartbeatTimer = setTimeout(() => {
    heartbeatTimer = null;
    if (started) {
      if (agentStatus === 'connected') void heartbeat();
      else void connect();
    }
  }, delay);
  if (heartbeatTimer.unref) heartbeatTimer.unref();
}

async function connect() {
  if (agentStatus !== 'connected') agentStatus = 'connecting';
  const result = await post('/agent/connect', {
    agent_id: agentId(),
    agent_name: 'website',
    agent_version: AGENT_VERSION,
  });
  if (result.ok) {
    agentStatus = 'connected';
    heartbeatDelay = HEARTBEAT_INTERVAL;
  } else {
    agentStatus = 'disconnected';
    heartbeatDelay = Math.min(heartbeatDelay * 2, 300000);
  }
  scheduleHeartbeat();
  return result.ok;
}

async function heartbeat() {
  if (agentStatus !== 'connected') agentStatus = 'connecting';
  const result = await post('/agent/heartbeat', {
    agent_id: agentId(),
    agent_name: 'website',
    agent_version: AGENT_VERSION,
  });
  if (result.ok) {
    agentStatus = 'connected';
    heartbeatDelay = HEARTBEAT_INTERVAL;
  } else {
    agentStatus = 'disconnected';
    heartbeatDelay = Math.min(heartbeatDelay * 2, 300000);
  }
  scheduleHeartbeat();
  return result.ok;
}

function start() {
  if (started) return;
  started = true;
  agentStatus = 'connecting';
  if (!connectionConfig()) {
    console.warn('Phoenix runtime monitoring is not configured.');
  }
  void connect();
}

function scheduleEventDrain(delay = eventRetryDelay) {
  if (eventTimer || drainingEvents || eventQueue.length === 0) return;
  eventTimer = setTimeout(() => {
    eventTimer = null;
    void drainEvents();
  }, delay);
  if (eventTimer.unref) eventTimer.unref();
}

async function drainEvents() {
  if (drainingEvents || eventQueue.length === 0) return;
  drainingEvents = true;
  let sent = 0;
  try {
    while (eventQueue.length > 0 && sent < 10) {
      const event = eventQueue[0];
      const result = await post('/runtime/events', event);
      if (result.ok) {
        eventQueue.shift();
        eventRetryDelay = 1000;
        sent += 1;
        continue;
      }
      if (result.status === 0 || result.status >= 500 || RETRYABLE_STATUS.has(result.status)) {
        eventRetryDelay = Math.min(eventRetryDelay * 2, 60000);
        break;
      }
      eventQueue.shift();
      console.error(`Phoenix rejected a runtime event (HTTP ${result.status}).`);
    }
  } finally {
    drainingEvents = false;
    scheduleEventDrain(eventQueue.length > 0 && sent > 0 ? 100 : eventRetryDelay);
  }
}

// The legacy detector receives only the login name and status, never credentials or arbitrary body fields.
function send(event) {
  void post('/events', event).then((result) => {
    if (!result.ok) console.error(`Phoenix rejected a security event (HTTP ${result.status || 'unavailable'}).`);
  });
}

function withPhoenix(handler) {
  return async (req, ctx) => {
    const response = await handler(req, ctx);
    if (response.status >= 400) {
      const body = await req.clone().json().catch(() => ({}));
      send({
        type: 'login',
        username: typeof body?.username === 'string' ? body.username.slice(0, 200) : '',
        status: response.status,
        ip: (req.headers.get('x-forwarded-for') || 'local').split(',')[0].slice(0, 64),
      });
    }
    return response;
  };
}

function reportRuntime(event) {
  if (eventQueue.length >= MAX_QUEUE_SIZE) {
    console.error('Phoenix runtime event queue is full; the event was not queued.');
    return false;
  }
  eventQueue.push({ ...event, event_id: event.event_id || randomUUID() });
  scheduleEventDrain(0);
  return true;
}

function stop() {
  started = false;
  agentStatus = 'disconnected';
  if (heartbeatTimer) clearTimeout(heartbeatTimer);
  if (eventTimer) clearTimeout(eventTimer);
  heartbeatTimer = null;
  eventTimer = null;
}

module.exports = {
  withPhoenix,
  report: send,
  reportRuntime,
  heartbeat,
  connect,
  start,
  stop,
  connectionConfig,
  agentId,
  getStatus: () => agentStatus,
  queuedEvents: () => eventQueue.length,
};
