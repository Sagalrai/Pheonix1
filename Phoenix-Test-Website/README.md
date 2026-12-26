# Phoenix Test Website

Independent local demonstration website for Phoenix. It is not part of the Phoenix dashboard or API.

## Run

```bash
cd ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website
PORT=3003 npm run dev
```

Use port 3003 when running alongside the Phoenix dashboard instances on ports 3001 and 3002.

URL: `http://127.0.0.1:3003`

Health check: `http://127.0.0.1:3003/api/health`

Configure `.env.local` with the Phoenix API URL and the project-scoped runtime token before starting the website if runtime events should appear in Phoenix. Do not overwrite an existing `.env.local` file containing the token.

## Accounts

Use the password from `DEMO_PASSWORD` in `.env.local` for `admin` and `alice`. The default environment example is intentionally local-only.

## Phoenix integration

Set these values only after creating a project in Phoenix:

```dotenv
PHOENIX_API_URL=http://127.0.0.1:8000
PHOENIX_PROJECT_TOKEN=the-one-time-project-token
```

The website's Node.js server reports page visits, API responses, searches, and failures. Storefront interactions, customer/admin login outcomes, checkout, and admin actions are recorded as structured events. Phoenix receives only the event type, route, HTTP status, and safe action metadata; credentials, cookies, payment data, and request bodies are not sent. The agent retries temporary ingestion failures using a stable event ID, and the dashboard polls for new events.

## Deliberately vulnerable source

`lib/auth.mjs` is the only deliberately vulnerable website source file. Its SQL query
interpolates the username and password hash into SQL text. Phoenix's local Semgrep rule
`phoenix.sql-string-building` reports the exact matched line and source snippet. No other
vulnerable behavior is added to the running demo website; other security categories are
covered by isolated Semgrep rule tests, not by executable website routes.

Phoenix's source scan uses deterministic local rules. AI finding analysis and AI-generated
repairs are disabled. The demo fixture is not a request to test against external services.
Reset it explicitly:

```bash
npm run demo:reset
```

Run this demo only on loopback. Do not expose the known-vulnerable authentication path publicly.
