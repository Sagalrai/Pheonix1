import assert from 'node:assert/strict';
import test from 'node:test';
import Database from 'better-sqlite3';
import { login } from '../lib/auth.mjs';
import { activityEvent, applicationErrorEvent, requestEvent } from '../lib/monitoring.mjs';

function createDatabase() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE,
      password_hash TEXT,
      role TEXT,
      name TEXT
    )
  `);
  const insert = db.prepare(
    'INSERT INTO users(username, password_hash, role, name) VALUES (?, ?, ?, ?)'
  );
  insert.run('admin', 'valid-admin-hash', 'admin', 'Store Admin');
  insert.run('alice', 'valid-alice-hash', 'customer', 'Alice Example');
  insert.run("o'brien", 'valid-brien-hash', 'customer', "O'Brien");
  return db;
}

test('authenticates an existing user with exact credentials', () => {
  const db = createDatabase();
  assert.deepEqual(
    login(db, 'admin', 'valid-admin-hash'),
    { id: 1, username: 'admin' }
  );
  db.close();
});

test('parameterized authentication handles usernames containing SQL punctuation', () => {
  const db = createDatabase();
  assert.deepEqual(
    login(db, "o'brien", 'valid-brien-hash'),
    { id: 3, username: "o'brien" }
  );
  db.close();
});

test('rejects an incorrect password', () => {
  const db = createDatabase();
  assert.equal(login(db, 'alice', 'wrong-password'), null);
  db.close();
});

test('request events exclude query strings and mark demo activity explicitly', () => {
  const event = requestEvent({
    method: 'GET',
    url: '/api/store/catalog?token=private-value',
    status: 200,
    durationMs: 12.6,
    demo: true,
  });
  assert.equal(event.event_type, 'demo_activity');
  assert.match(event.message, /^\[DEMO\] HTTP GET \/api\/store\/catalog returned 200 in 13 ms$/);
  assert.equal(event.category, 'application_log');
  assert.equal(event.severity, 'info');
  assert.doesNotMatch(JSON.stringify(event), /private-value|token=/);
});

test('page visits and product searches are classified without retaining query values', () => {
  const visit = requestEvent({ method: 'GET', url: '/', status: 200, durationMs: 4 });
  assert.equal(visit.event_type, 'page_visit');
  assert.deepEqual(JSON.parse(visit.details), {
    method: 'GET',
    path: '/',
    status: 200,
    duration_ms: 4,
  });

  const search = requestEvent({
    method: 'GET',
    url: '/api/store/catalog?q=boots&token=private-value',
    status: 200,
    durationMs: 7,
  });
  assert.equal(search.event_type, 'product_search');
  assert.doesNotMatch(JSON.stringify(search), /boots|private-value|token=/);
});

test('activity events contain only safe route and response metadata', () => {
  const event = activityEvent('login_failure', {
    method: 'POST',
    url: '/api/login?password=not-logged',
    status: 401,
  });
  assert.equal(event.event_type, 'login_failure');
  assert.equal(event.category, 'authentication_failure');
  assert.deepEqual(JSON.parse(event.details), {
    method: 'POST',
    path: '/api/login',
    status: 401,
  });
  assert.doesNotMatch(JSON.stringify(event), /not-logged|password=/);
  assert.equal(activityEvent('unsupported', { method: 'POST', url: '/api/activity' }), null);
});

test('admin activity records a safe operation label without request data', () => {
  const event = activityEvent('admin_action', {
    method: 'POST',
    url: '/api/store/admin',
    status: 200,
    action: 'saveProduct',
  });
  assert.equal(event.message, 'Admin action completed: save product');
  assert.deepEqual(JSON.parse(event.details), {
    method: 'POST',
    path: '/api/store/admin',
    status: 200,
    action: 'saveProduct',
  });
});

test('application exceptions produce a safe server error event', () => {
  const event = applicationErrorEvent({
    method: 'GET',
    url: '/account?token=private-value',
    routeType: 'render',
  });
  assert.equal(event.event_type, 'application_error');
  assert.equal(event.category, 'server_error');
  assert.equal(event.severity, 'high');
  assert.deepEqual(JSON.parse(event.details), {
    method: 'GET',
    path: '/account',
    status: 500,
    route_type: 'render',
  });
  assert.doesNotMatch(JSON.stringify(event), /private-value|token=/);
});

test('request events classify API errors without recording request bodies', () => {
  const event = requestEvent({
    method: 'POST',
    url: '/api/login?password=not-logged',
    status: 500,
    durationMs: 4,
  });
  assert.equal(event.event_type, 'api_request');
  assert.equal(event.category, 'server_error');
  assert.equal(event.severity, 'high');
  assert.doesNotMatch(JSON.stringify(event), /not-logged|password=/);
});

