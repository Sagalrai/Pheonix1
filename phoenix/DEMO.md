# Phoenix demonstration

This workflow uses only local loopback services. It does not reset an existing database automatically.

## Ports

- Phoenix API: `127.0.0.1:8000`
- Phoenix dashboard: `127.0.0.1:3001`
- Optional second dashboard: `127.0.0.1:3002`
- Phoenix Test Website: `127.0.0.1:3003`

## Start

Terminal 1:

```bash
cd ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/phoenix
./setup.sh
./start.sh
```

Terminal 2:

```bash
cd ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/phoenix/dashboard
HOST=127.0.0.1 NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev:3002
```

Terminal 3:

```bash
cd ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website
PORT=3003 npm run dev
```

Verify:

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:3003/api/health
```

Open `http://127.0.0.1:3001` and unlock it with `PHOENIX_ADMIN_KEY` from `phoenix/.env`. The second dashboard is at `http://127.0.0.1:3002`.

## Connect

1. Open **Connections**.
2. Create `Phoenix Demo Store`.
3. Save the project token shown once.
4. Add `PHOENIX_API_URL=http://127.0.0.1:8000` and `PHOENIX_PROJECT_TOKEN=<token>` to `Phoenix-Test-Website/.env.local`.
5. Connect the local source folder to `~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website`.
6. Restart the demo website after changing its `.env.local`.
7. Run a source scan.

No application admin password is sent to Phoenix.

## Present

1. Run normal sign-in and failed sign-in attempts on the demo store.
2. Open **Log Inspection** to see persisted login events.
3. Open **Findings** to inspect deterministic Semgrep results. Each source finding shows
   its project-relative path, matched line range, source excerpt, rule ID, confidence,
   detection status, and rule-based explanation. Category and severity filters are
   available, with previous/next navigation for findings in the same file.
4. The only intentionally vulnerable website source is
   `Phoenix-Test-Website/lib/auth.mjs` (SQL injection). Other categories in Semgrep's
   catalog are tested with isolated rule fixtures; they are not executable weaknesses
   added to the website.
5. Open **Coverage** to review supported detector rules, limitations, and explicitly unsupported categories. Missing runtime events must appear as a visibility gap, not a clean result.
6. Open **Overview** to review blind spots and their timestamps.
7. Disconnect runtime in **Connections**, wait for evaluation, and show the corresponding blind spot.
8. Reconnect the runtime token or agent and refresh blind spots.
9. Disconnect source and show the source blind spot separately.

Blind spots are derived only from persisted project, heartbeat, event, source, and scan state.
Source findings use Semgrep only; AI analysis, AI-generated explanations, and repair actions
are disabled.

## Reset

The reset copies the deliberate SQL-injection fixture back into `lib/auth.mjs`. It requires explicit action:

```bash
cd ~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website
npm run demo:reset
```

Then run a scan again. Never use this fixture on a public host.
