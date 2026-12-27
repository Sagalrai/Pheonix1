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
3. Save the project ID and token shown once. Use this same project identity for the
    storefront and simulator.
4. Add `PHOENIX_API_URL=http://127.0.0.1:8000`, `PHOENIX_PROJECT_ID=<project-id>`,
    and `PHOENIX_PROJECT_TOKEN=<token>` to `Phoenix-Test-Website/.env.local`.
5. Configure the same API URL, project ID, and token in
    `~/Downloads/Phoenix-Attack-Simulator/.env`.
6. Connect the local source folder to `~/Downloads/Sllab/Sllab0/Sllab-main/Sllab/Phoenix-Test-Website`.
7. Restart the demo website after changing its `.env.local`.
8. Run a source scan.
9. Open **Monitoring** and select **Live security activity**. Actual website telemetry
   and simulator events have distinct labels; runtime detections show the backend rule,
   classification, finding state, confidence, severity, and event evidence.
10. From `~/Downloads/Phoenix-Attack-Simulator`, run `python main.py` and select any of the nine
   synthetic scenarios. The simulator prints only Phoenix's real ingestion response;
   each stored event is evaluated and each scenario's indicator is eligible for an
   immediate, explicitly simulated Potential Threat finding.
11. Open the activity event's evidence in **Log Inspection**, then select its linked
    finding in **Monitoring**. New activity is polled automatically.
12. Return to Phoenix and run a source scan. Open **Findings** to inspect source-only
    security issues, exact fixture paths and lines, source snippets, confidence, rule
    IDs, explanations, and recommended fixes. Select a location link to jump to its
    source excerpt.
13. Open **Coverage** and **Overview → Blind spots** to review detector limitations,
    current coverage, and visibility gaps separately from runtime events and source findings.

No application admin password is sent to Phoenix.

## Present

1. Run normal sign-in and failed sign-in attempts on the demo store.
2. Open **Log Inspection** to see persisted login events.
3. Open **Findings** to inspect deterministic Semgrep results. Each source finding shows
   its project-relative path, matched line range, source excerpt, rule ID, confidence,
   detection status, and rule-based explanation. Category and severity filters are
   available, with previous/next navigation for findings in the same file.
4. The storefront's authentication is parameterized and functional. The isolated
   `Phoenix-Test-Website/security-fixtures/catalog.mjs` file is never imported or
   executed; it exists only for static source analysis.
5. Open **Coverage** to review supported detector rules, limitations, and explicitly
   unsupported categories. Missing runtime events must appear as a visibility gap,
   not a clean result.
6. Open **Overview → Blind spots** to review visibility gaps separately from scanner
   findings, simulated indicators, and behavioral anomalies.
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
