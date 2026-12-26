# Phoenix runtime agent

This small Node.js worker reports Phoenix connection health and accepts structured application events. It uses only Node.js built-ins and reads only its Phoenix connection settings.

## Render Background Worker

Create a Render Background Worker and make this directory its deploy root (or place these three files in a dedicated worker repository). Use `node worker.js` as the start command. Add these environment variables in Render:

```dotenv
PHOENIX_API_URL=https://your-phoenix-server.example
PHOENIX_PROJECT_TOKEN=the-one-time-token-from-Phoenix
```

Use the actual reachable Phoenix API URL; there is no production URL in the agent. Remote URLs must use HTTPS. Never put the Phoenix admin key in this worker.

The worker connects at startup, then sends a heartbeat every 15 seconds and retries temporary failures with backoff. Phoenix marks it connected only after accepting the authenticated request; its dashboard marks a stale heartbeat disconnected. Reusing the same project token produces the same agent identity, so restarts do not create duplicate agent records. The agent never prints the token.

## Application events

Heartbeats are not logs. To send a structured runtime event, import `reportRuntime` from `index.js` in a server-side integration and call it with a supported event:

```js
const { reportRuntime } = require('./index');

await reportRuntime({
  event_type: 'application_error',
  category: 'api_error',
  severity: 'high',
  message: 'Orders request failed',
  details: '',
  source: 'orders-api',
});
```

Supported event types are `http_request`, `application_error`, `security_event`, `demo_activity`, and `application`. Supported categories are `application_log`, `api_error`, `server_error`, `database_error`, `authentication_failure`, `health`, and `security`. Events are queued in memory, retried on temporary failures, and assigned an idempotency ID so a retry cannot create a duplicate. Do not include passwords, authorization headers, cookies, tokens, or arbitrary request bodies in event fields. Phoenix applies additional redaction and request limits, but the application should minimize and sanitize what it sends.

The optional `withPhoenix` wrapper reports only login metadata. The agent does not collect Render logs automatically. The Phoenix Test Website starts this agent through Next.js server instrumentation and reports completed application requests through its server entrypoint.
