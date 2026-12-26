# Phoenix

This is the primary Phoenix project. Its canonical location is:

    ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/phoenix

The intentionally vulnerable demo is kept beside it in:

    ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website

Do not develop Phoenix in standalone folders under `~/Downloads/`; those copies are retired.

Phoenix is a security platform with two independent project connections: runtime monitoring for a deployed backend and source code for security scanning. The dashboard, API, scanner, repair proposal flow, and SQLite state live here. The intentionally vulnerable sample app is separate, in `../Phoenix-Test-Website/`.

Phoenix does not probe remote hosts or fetch Render logs automatically. A runtime heartbeat confirms that the agent is online; structured runtime events must be sent by the application separately. Source scanning supports a GitHub repository or an explicitly registered local folder.

## Quick start

You need Python 3.11+, Node.js 20 and Docker (for testing fixes). A Gemini API key is optional.

    ./setup.sh    # creates .env with random keys, installs everything, builds the test sandbox
    ./start.sh

Open <http://localhost:3001> and enter the `PHOENIX_ADMIN_KEY` value from `.env`.

For AI attack reviews and fix proposals, add `GEMINI_API_KEY` to `.env` and restart. An OpenAI key will not work.

## The dashboard

- `./start.sh` starts the backend and primary dashboard on port 3001. Start the second dashboard in another terminal:

  ```sh
  cd dashboard
  HOST=127.0.0.1 NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev:3002
  ```

  If the backend is already running and you want to start both dashboards manually, use `npm run dev:3001` and `npm run dev:3002` in separate terminals from `dashboard/`. The instances use `.phoenix-build` and `.phoenix-build-3002`, respectively, so their Next.js development state and lock files remain isolated. Both use the backend at `http://localhost:8000`; the backend permits only the explicitly configured dashboard origin plus these local loopback origins.
- **Home**: what to fix first, recent attack attempts and missing setup.
- **Coverage**: detector-backed category status, confidence, last scan/event, open findings, accepted risks and unsupported areas.
- **Issues**: how each issue can be attacked, how to fix it, the proposed change and its history.
- **Attacks**: suspicious requests reported by connected apps, with what to do about each.
- **Setup**: readiness checks, projects, independent runtime and source connections, and AI consent per project.

Issues are ordered by severity, scanner confidence and whether monitoring saw related attempts in the last 7 days. Guidance for each rule works without AI. Issues that disappear from the code are closed on the next scan.

The Coverage page is a deterministic inventory of Phoenix's existing rules and runtime signals, not a claim of complete security testing. Partial detectors cover only their listed patterns; unsupported categories are not assessed. Missing or stale runtime telemetry is shown as a visibility gap and never as evidence of safety.

Phoenix does not yet provide a separate isolated vulnerability lab or end-to-end scenario-to-finding runner.

## Try the demo

    cd ../Phoenix-Test-Website
    npm run demo:reset   # puts the SQL injection back into lib/auth.mjs

Then scan the sample project.

Backend health: <http://localhost:8000/health>

Backend API docs: <http://localhost:8000/docs>

The SQLite database remains at `backend/phoenix.db`; isolated repair backups are stored separately under `backend/.phoenix-backups/`. Both are ignored by Git.

## Connect source code

In the dashboard, open **Setup** and create a project. You can connect source independently from runtime:

- **GitHub:** use a fine-grained token limited to read-only repository Contents and Metadata. Phoenix downloads a bounded source archive, excludes environment files and common generated directories, and stores the credential encrypted at rest. The token is not returned in normal API responses. GitHub App/OAuth authorization is not implemented yet.
- **Local folder:** choose an existing directory beneath `PHOENIX_TARGET_ROOT` (by default, the directory containing `Phoenix-Test-Website`). Local scan/repair compatibility currently requires `lib/` and `package.json`; Phoenix rejects paths inside or above its own product directory.

Choose **Scan source** to check connected source files. Phoenix keeps findings and repair history in its local database. Gemini is off for new projects until you turn it on; when enabled, matching source and issue details may be sent to Google Gemini. The sample project stays enabled to preserve the existing workflow. Phoenix waits up to 30 seconds for each Gemini request and makes up to three attempts for temporary network or server errors. It uses exponential backoff and follows the service's retry instructions. It does not retry authentication, model, or other permanent request errors.

Phoenix checks a suggested fix before testing it in a temporary Docker container with internet access turned off. A fix that passes still waits for your approval. After approval, Phoenix checks that the original file has not changed, saves a backup, applies the change, then tests it again. If those final checks fail, Phoenix restores the backup. Automatic fixes work on issues inside a named function. Login attack tests run only for `lib/auth.mjs`; other fixes are checked with the project's `npm test`, a syntax check and a rescan, so review them carefully.

Each issue's **History** keeps previous attempts and shows whether scanning, Gemini, fix checks, Docker tests, the security rescan, approval, or applying the fix failed. Technical details are expandable. When a temporary Gemini failure can be retried, you can ask Phoenix to try again; it updates the same issue instead of creating another one.

`PHOENIX_TARGET` selects the default sample project; `PHOENIX_TARGET_ROOT` controls which local directories can be registered. Relative paths in `.env` resolve from `backend/`.

## Connect runtime monitoring

Open **Setup**, create a project, and enter the deployed backend URL. Phoenix generates a project-scoped token and displays it once. For a Render Background Worker, deploy the agent from `monitoring-agent/phoenix-agent` (or its own copy/repository) with the start command `node worker.js`. Add the following values to the worker's Render environment settings:

```dotenv
PHOENIX_API_URL=https://your-phoenix-server.example
PHOENIX_PROJECT_TOKEN=your-one-time-project-token
```

Set `PHOENIX_API_URL` to the reachable Phoenix API origin; no production URL is hardcoded. Remote Phoenix URLs must use HTTPS. The agent sends authenticated heartbeats and does not receive the Phoenix admin key. Rotating or disconnecting runtime immediately invalidates its old credential without changing the source connection.

The agent connects at website server startup and sends authenticated heartbeats every 15 seconds. Phoenix changes status to **Connected** only after accepting an authenticated connection or heartbeat; it reports a runtime as disconnected when its heartbeat is more than 45 seconds old. Heartbeat and event-ingestion timestamps are separate. Structured events go to `POST /runtime/events`, are authenticated with the project token, and have a retry ID so transient retries are not duplicated.

Runtime events include server-side timestamps, project identity, event type, severity and source. Request logs contain method, path, status and duration only: query strings, headers, cookies and request bodies are not recorded. Events are redacted and retained for up to 90 days (with a per-project cap). The Log Inspection stream polls every second and shows the last accepted event time independently from runtime status.

After storing a runtime event, Phoenix evaluates server-side signatures, event types, and short-window correlations. Matching observations are linked to an idempotently persisted runtime finding with severity, confidence, route, timestamps, evidence, explanation, remediation, and a review status. Repeated API request and error bursts use a statistical baseline only when enough history exists; otherwise Phoenix labels the alert heuristic. Simulator events retain their explicit simulated marker, and a finding from them describes detected synthetic indicators rather than a real or successful attack. **Monitoring** shows active findings and correlated evidence; **Log Inspection** shows the rule and finding ID for linked events.

The legacy event receiver accepts project connection tokens at `POST /events`. Phoenix derives the project from the token and never trusts a project ID supplied by the website.

The separate sample site can be started independently on port 3003 when both dashboard instances are in use:

       cd ../Phoenix-Test-Website
       PHOENIX_API_URL=http://127.0.0.1:8000 \
       PHOENIX_PROJECT_TOKEN='existing-project-runtime-token' \
       PORT=3003 npm run dev

Use the existing project-scoped runtime token supplied by Phoenix; do not use the admin key. These inline variables do not modify `.env` or `.env.local`. The server starts the monitoring agent independently of user traffic. Open `http://localhost:3003/admin` and start the clearly labelled **DEMO activity** generator to send harmless catalog/order requests through the same authenticated pipeline. Stop it from the same control. Demo events are labelled `[DEMO]`. The sample site is deliberately vulnerable; run it locally only.

For the complete local demo, start `./start.sh` from this directory (API on port 8000 and dashboard on 3001), start the optional second dashboard with `npm run dev:3002` from `dashboard/`, then run the sample-site command above in another terminal. Open the dashboard at <http://localhost:3001>, select **Log Inspection**, then make a real request to <http://localhost:3003/>. The request should appear in the event stream.

## Configuration and safeguards

- Backend: `http://localhost:8000`; dashboard: `http://localhost:3001`.
- The API and dashboard bind to loopback by default. Keep them local; do not expose the admin key.
- The dashboard keeps the admin key in memory only. API health reports whether Gemini is configured, never the key.
- Dashboard API authentication uses the `X-Admin-Key` request header; the API does not use browser cookies or Phoenix API WebSockets. The 3002 local origins are explicitly allowlisted without enabling credentialed CORS.
- For a hosted dashboard, set `NEXT_PUBLIC_API_URL` in the dashboard build environment to the reachable Phoenix API origin and set backend `DASHBOARD_ORIGIN` to the dashboard's HTTPS origin. The local `start.sh` configures localhost values.
- Docker is used only by the isolated verification runner. The Phoenix backend itself runs on the host and does not receive a Docker socket through Compose.
- Without Docker, scans and findings still work, but isolated verification will report an explicit failure.
- `docker-compose.yml` is intentionally not used to start the backend: keeping verification on the host avoids granting the dashboard/backend container access to the host Docker socket. `./start.sh` starts the complete local product.
