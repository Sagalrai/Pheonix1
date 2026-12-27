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

## Static security fixtures

The normal storefront authentication in `lib/auth.mjs` uses parameterized SQL and
remains safe. The isolated `security-fixtures/catalog.mjs` file contains recognizable
patterns across SQL injection, XSS, command injection, traversal, SSRF, unsafe
deserialization, upload validation, authentication, sessions, IDOR, CORS, sensitive
data, mass assignment, error handling, rate limiting, security headers, dependency
use, and input validation. Phoenix scans this file for real source matches and records
their exact paths, lines, snippets, rules, and remediation. The shop never imports or
executes it; see `security-fixtures/README.md`.

Phoenix's source scan uses deterministic local rules. AI finding analysis and AI-generated
repairs are disabled. The demo fixture is not a request to test against external services.
Verify the fixtures and confirm production authentication has not been overwritten:

```bash
npm run demo:reset
```

Run this demo on loopback. Never import or serve the static security fixture.
