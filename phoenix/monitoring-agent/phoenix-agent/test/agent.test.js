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
  delete process.env.PHOENIX_API_URL;
  delete process.env.PHOENIX_PROJECT_TOKEN;
});

test('heartbeat recovers after a temporary network failure', async () => {
  process.env.PHOENIX_API_URL = 'https://example.com';
  process.env.PHOENIX_PROJECT_TOKEN = 'phx_test-secret';
  const originalFetch = global.fetch;
  let calls = 0;
  global.fetch = async () => {
    calls += 1;
    if (calls === 1) throw new Error('temporary network failure');
    return { ok: true };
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
