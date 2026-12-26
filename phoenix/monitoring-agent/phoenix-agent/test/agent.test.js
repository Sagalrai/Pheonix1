const assert = require('node:assert/strict');
const test = require('node:test');
const agent = require('../index.js');

test('uses project connection variables and refuses remote HTTP', () => {
  process.env.PHOENIX_API_URL = 'http://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  assert.equal(agent.connectionConfig(), null);

  process.env.PHOENIX_API_URL = 'https://example.com';
  const config = agent.connectionConfig();
  assert.equal(config.url, 'https://example.com');
  assert.equal(config.token, 'phx_test-secret');
  assert.equal(agent.agentId(), agent.agentId());
  assert.notEqual(agent.agentId(), 'phx_test-secret');
  delete process.env.PHOENIX_API_URL;
  delete process.env.PHOENIX_PROJECT_TOKEN;
});

test('reports structured runtime events through the authenticated agent', async () => {
  process.env.PHOENIX_API_URL = 'https://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  const originalFetch = global.fetch;
  let request;
  global.fetch = async (url, options) => {
    request = { url, options };
    return { ok: true, status: 202 };
  };
  try {
    assert.equal(await agent.reportRuntime({
      category: 'api_error',
      severity: 'high',
      message: 'request failed',
      details: '',
      source: 'orders-api',
    }), true);
    for (let attempt = 0; attempt < 20 && (!request || agent.queuedEvents() > 0); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(request.url, 'https://example.com/runtime/events');
    assert.equal(request.options.headers.authorization, 'Bearer phx_test-secret');
    assert.equal(agent.queuedEvents(), 0);
  } finally {
    agent.stop();
    global.fetch = originalFetch;
    delete process.env.PHOENIX_API_URL;
    delete process.env.PHOENIX_PROJECT_TOKEN;
  }
});

test('retries temporary event-ingestion failures with the same idempotency ID', async () => {
  process.env.PHOENIX_API_URL = 'https://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  const originalFetch = global.fetch;
  const requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url, body: JSON.parse(options.body) });
    return requests.length === 1
      ? { ok: false, status: 503 }
      : { ok: true, status: 202 };
  };
  try {
    assert.equal(agent.reportRuntime({
      event_type: 'http_request',
      category: 'application_log',
      severity: 'info',
      message: 'HTTP GET / returned 200 in 5 ms',
      source: 'Phoenix Test Website',
    }), true);
    for (let attempt = 0; attempt < 500 && agent.queuedEvents() > 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(requests.length, 2);
    assert.equal(requests[0].url, 'https://example.com/runtime/events');
    assert.equal(requests[0].body.event_id, requests[1].body.event_id);
    assert.equal(agent.queuedEvents(), 0);
  } finally {
    agent.stop();
    global.fetch = originalFetch;
    delete process.env.PHOENIX_API_URL;
    delete process.env.PHOENIX_PROJECT_TOKEN;
  }
});

test('only an accepted connect response marks the agent connected', async () => {
  process.env.PHOENIX_API_URL = 'https://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  const originalFetch = global.fetch;
  let accepted = false;
  let path;
  global.fetch = async (url) => {
    path = url;
    return { ok: accepted, status: accepted ? 200 : 503 };
  };
  try {
    agent.stop();
    assert.equal(await agent.connect(), false);
    assert.equal(agent.getStatus(), 'disconnected');
    accepted = true;
    assert.equal(await agent.connect(), true);
    assert.equal(path, 'https://example.com/agent/connect');
    assert.equal(agent.getStatus(), 'connected');
  } finally {
    agent.stop();
    global.fetch = originalFetch;
    delete process.env.PHOENIX_API_URL;
    delete process.env.PHOENIX_PROJECT_TOKEN;
  }
});

test('heartbeat recovers after a temporary network failure', async () => {
  process.env.PHOENIX_API_URL = 'https://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  const originalFetch = global.fetch;
  let calls = 0;
  global.fetch = async () => {
    calls += 1;
    if (calls === 1) throw new Error('temporary network failure');
    return { ok: true, status: 200 };
  };
  try {
    agent.stop();
    assert.equal(await agent.heartbeat(), false);
    assert.equal(await agent.heartbeat(), true);
  } finally {
    agent.stop();
    global.fetch = originalFetch;
    delete process.env.PHOENIX_API_URL;
    delete process.env.PHOENIX_PROJECT_TOKEN;
  }
});
