# Phoenix

This is the primary Phoenix project. Its canonical location is:

    ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/phoenix

The intentionally vulnerable demo is kept beside it in:

    ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website

Do not develop Phoenix in standalone folders under `~/Downloads/`; those copies are retired.

Phoenix is a local security platform. The dashboard, API, scanner, monitoring receiver, repair proposal flow, and SQLite state live here. The intentionally vulnerable sample app is separate, in `../Phoenix-Test-Website/`.

Phoenix assesses explicitly registered **local source directories**. It does not probe arbitrary remote hosts. A separately hosted app can send authenticated monitoring events to the local Phoenix API using the Phoenix agent token.

## Quick start

You need Python 3.11+, Node.js 20 and Docker (for testing fixes). A Gemini API key is optional.

    ./setup.sh    # creates .env with random keys, installs everything, builds the test sandbox
    ./start.sh

Open <http://localhost:3001> and enter the `PHOENIX_ADMIN_KEY` value from `.env`.

For AI attack reviews and fix proposals, add `GEMINI_API_KEY` to `.env` and restart. An OpenAI key will not work.

## The dashboard

- **Home**: what to fix first, recent attack attempts and missing setup.
- **Issues**: how each issue can be attacked, how to fix it, the proposed change and its history.
- **Attacks**: suspicious requests reported by connected apps, with what to do about each.
- **Setup**: readiness checks, projects and AI consent per project.

Issues are ordered by severity, scanner confidence and whether monitoring saw related attempts in the last 7 days. Guidance for each rule works without AI. Issues that disappear from the code are closed on the next scan.

## Try the demo

    cd ../Phoenix-Test-Website
    npm run demo:reset   # puts the SQL injection back into lib/auth.mjs

Then scan the sample project.

Backend health: <http://localhost:8000/health>

Backend API docs: <http://localhost:8000/docs>

The SQLite database remains at `backend/phoenix.db`; isolated repair backups are stored separately under `backend/.phoenix-backups/`. Both are ignored by Git.

## Register and scan a local project

In the dashboard, open **Setup** and add a project. Enter a project name and an existing local directory path. Targets must be under `PHOENIX_TARGET_ROOT` (by default, the directory containing `Phoenix-Test-Website`), and contain `lib/` and `package.json`. Phoenix rejects paths inside or above its own product directory.

Choose **Scan** to check the local source files. Phoenix keeps the issue and each repair step in its local database. Gemini is off for new projects until you turn it on; when enabled, the matching function and issue details may be sent to Gemini. The sample project stays enabled to preserve the existing workflow. Phoenix waits up to 30 seconds for each Gemini request and makes up to three attempts for temporary network or server errors. It uses exponential backoff and follows the service's retry instructions. It does not retry authentication, model, or other permanent request errors.

Phoenix checks a suggested fix before testing it in a temporary Docker container with internet access turned off. A fix that passes still waits for your approval. After approval, Phoenix checks that the original file has not changed, saves a backup, applies the change, then tests it again. If those final checks fail, Phoenix restores the backup. Automatic fixes work on issues inside a named function. Login attack tests run only for `lib/auth.mjs`; other fixes are checked with the project's `npm test`, a syntax check and a rescan, so review them carefully.

Each issue's **History** keeps previous attempts and shows whether scanning, Gemini, fix checks, Docker tests, the security rescan, approval, or applying the fix failed. Technical details are expandable. When a temporary Gemini failure can be retried, you can ask Phoenix to try again; it updates the same issue instead of creating another one.

`PHOENIX_TARGET` selects the default sample project; `PHOENIX_TARGET_ROOT` controls which local directories can be registered. Relative paths in `.env` resolve from `backend/`.

## Connect a website from the dashboard

Open **Setup**, choose **Connect website**, and enter a project name and website URL.
Phoenix creates the project and displays a connection token once. Add these values to the website's `.env`:

```dotenv
PHOENIX_API_URL=https://your-phoenix-server.example
PHOENIX_PROJECT_TOKEN=your-one-time-project-token
```

For local development, `http://127.0.0.1:8000` is allowed. Remote Phoenix servers must use HTTPS.
The website agent sends heartbeats and login events using only the project token. It never receives the Phoenix admin key.
Rotating or disconnecting a project immediately invalidates its old credential.

## Connect application monitoring

The event receiver accepts project connection tokens at `POST /events`. Phoenix derives the project from the token and never trusts a project ID supplied by the website. Configure the target app with `PHOENIX_API_URL` and `PHOENIX_PROJECT_TOKEN`. The agent reports login metadata only; it does not transmit passwords or arbitrary files.

The separate sample site can be started independently:

       cd ../Phoenix-Test-Website
       cp .env.example .env.local
       npm ci
       npm run dev

Set `PHOENIX_AGENT_TOKEN` in its `.env.local` if you want its monitoring adapter connected. The sample site is deliberately vulnerable; run it locally only. Its frontend, backend, database, and styles are not part of the Phoenix dashboard or Phoenix server.

## Configuration and safeguards

- Backend: `http://localhost:8000`; dashboard: `http://localhost:3001`.
- The API and dashboard bind to loopback by default. Keep them local; do not expose the admin key.
- The dashboard keeps the admin key in memory only. API health reports whether Gemini is configured, never the key.
- Docker is used only by the isolated verification runner. The Phoenix backend itself runs on the host and does not receive a Docker socket through Compose.
- Without Docker, scans and findings still work, but isolated verification will report an explicit failure.
- `docker-compose.yml` is intentionally not used to start the backend: keeping verification on the host avoids granting the dashboard/backend container access to the host Docker socket. `./start.sh` starts the complete local product.
