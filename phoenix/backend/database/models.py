"""SQLite storage. `timeline` is the append-only audit log."""
import json, os, sqlite3, time

DB = os.getenv("PHOENIX_DB", "phoenix.db")

def query(sql, args=()):
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        with con:
            cur = con.execute(sql, args)
            return [dict(r) for r in cur.fetchall()] if cur.description else cur.lastrowid
    finally:
        con.close()

def init():
    query("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, project TEXT, ts REAL, data TEXT, rule TEXT)")
    query("""CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, project TEXT, ts REAL, file TEXT,
             line INTEGER, message TEXT, status TEXT, diff TEXT, patched TEXT, base_sha TEXT, logs TEXT,
             severity TEXT NOT NULL DEFAULT 'high', category TEXT NOT NULL DEFAULT 'Injection',
             repair_status TEXT NOT NULL DEFAULT 'not_started',
             validation_status TEXT NOT NULL DEFAULT 'not_started',
             docker_status TEXT NOT NULL DEFAULT 'not_started',
             semgrep_status TEXT NOT NULL DEFAULT 'not_started',
             error_stage TEXT, error_message TEXT, retryable INTEGER NOT NULL DEFAULT 0)""")
    query("CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, project TEXT, ts REAL, message TEXT)")
    query("""CREATE TABLE IF NOT EXISTS workflow_attempts(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             finding_id INTEGER,
             ts REAL NOT NULL,
             stage TEXT NOT NULL,
             result TEXT NOT NULL,
             summary TEXT NOT NULL,
             details TEXT,
             retryable INTEGER NOT NULL DEFAULT 0,
             retry_after_at REAL)""")
    query("""CREATE TABLE IF NOT EXISTS repair_proposals(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             finding_id INTEGER NOT NULL,
             attempt INTEGER NOT NULL,
             ts REAL NOT NULL,
             original TEXT NOT NULL DEFAULT '',
             explanation TEXT NOT NULL DEFAULT '',
             remaining_risks TEXT NOT NULL DEFAULT '',
             diff TEXT NOT NULL,
             patched TEXT NOT NULL,
             base_sha TEXT NOT NULL,
             validation_status TEXT NOT NULL,
             docker_status TEXT NOT NULL DEFAULT 'not_started',
             semgrep_status TEXT NOT NULL DEFAULT 'not_started',
             UNIQUE(finding_id,attempt))""")
    query("CREATE INDEX IF NOT EXISTS workflow_attempts_project_id ON workflow_attempts(project,id)")
    query("""CREATE TABLE IF NOT EXISTS projects(
             id TEXT PRIMARY KEY, name TEXT NOT NULL, target_path TEXT NOT NULL UNIQUE,
             created_at REAL NOT NULL, gemini_enabled INTEGER NOT NULL DEFAULT 0)""")
    query("""CREATE TABLE IF NOT EXISTS connection_tokens(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             token_hash TEXT NOT NULL UNIQUE,
             token_prefix TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'active',
             created_at REAL NOT NULL,
             revoked_at REAL,
             rotated_to INTEGER,
             UNIQUE(project, token_hash),
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    query("""CREATE TABLE IF NOT EXISTS agents(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             agent_id TEXT NOT NULL,
             agent_name TEXT NOT NULL DEFAULT 'website',
             agent_version TEXT NOT NULL DEFAULT 'unknown',
             status TEXT NOT NULL DEFAULT 'pending',
             first_connected_at REAL NOT NULL,
             last_heartbeat_at REAL,
             disconnected_at REAL,
             UNIQUE(project, agent_id),
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    query("""CREATE TABLE IF NOT EXISTS runtime_events(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             ts REAL NOT NULL,
             event_id TEXT NOT NULL DEFAULT '',
             event_type TEXT NOT NULL DEFAULT 'application',
             source TEXT NOT NULL,
             category TEXT NOT NULL,
             severity TEXT NOT NULL,
             message TEXT NOT NULL,
             details TEXT NOT NULL DEFAULT '',
             rule TEXT,
             finding_id INTEGER,
             detection_status TEXT NOT NULL DEFAULT 'received',
             classification TEXT NOT NULL DEFAULT '',
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    runtime_event_columns = {c["name"] for c in query("PRAGMA table_info(runtime_events)")}
    if "event_id" not in runtime_event_columns:
        query("ALTER TABLE runtime_events ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")
    if "event_type" not in runtime_event_columns:
        query("ALTER TABLE runtime_events ADD COLUMN event_type TEXT NOT NULL DEFAULT 'application'")
    if "finding_id" not in runtime_event_columns:
        query("ALTER TABLE runtime_events ADD COLUMN finding_id INTEGER")
    if "detection_status" not in runtime_event_columns:
        query("ALTER TABLE runtime_events ADD COLUMN detection_status TEXT NOT NULL DEFAULT 'received'")
    if "classification" not in runtime_event_columns:
        query("ALTER TABLE runtime_events ADD COLUMN classification TEXT NOT NULL DEFAULT ''")
    query(
        """CREATE UNIQUE INDEX IF NOT EXISTS runtime_events_project_event_id
           ON runtime_events(project,event_id) WHERE event_id!=''"""
    )
    query("CREATE INDEX IF NOT EXISTS runtime_events_project_id ON runtime_events(project,id DESC)")
    query("""CREATE TABLE IF NOT EXISTS runtime_findings(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             fingerprint TEXT NOT NULL,
             title TEXT NOT NULL,
             severity TEXT NOT NULL,
             confidence TEXT NOT NULL,
             analysis_type TEXT NOT NULL DEFAULT 'heuristic',
             rule TEXT NOT NULL,
             route TEXT NOT NULL DEFAULT '',
             event_ids TEXT NOT NULL DEFAULT '[]',
             first_seen REAL NOT NULL,
             last_seen REAL NOT NULL,
             observation_count INTEGER NOT NULL DEFAULT 0,
             explanation TEXT NOT NULL,
             remediation TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'open'
                 CHECK(status IN ('open','investigating','resolved','false_positive','accepted_risk')),
             simulated INTEGER NOT NULL DEFAULT 0,
             scenario_id TEXT NOT NULL DEFAULT '',
             category TEXT NOT NULL DEFAULT 'Security Indicator',
             classification TEXT NOT NULL DEFAULT 'Potential Threat',
             description TEXT NOT NULL DEFAULT '',
             created_at REAL NOT NULL,
             updated_at REAL NOT NULL,
             UNIQUE(project,fingerprint),
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    runtime_finding_columns = {c["name"] for c in query("PRAGMA table_info(runtime_findings)")}
    for name, definition in {
        "category": "TEXT NOT NULL DEFAULT 'Security Indicator'",
        "classification": "TEXT NOT NULL DEFAULT 'Potential Threat'",
        "description": "TEXT NOT NULL DEFAULT ''",
    }.items():
        if name not in runtime_finding_columns:
            query(f"ALTER TABLE runtime_findings ADD COLUMN {name} {definition}")
    runtime_status_schema = query(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='runtime_findings'"
    )[0]["sql"]
    if "false_positive" not in runtime_status_schema.lower():
        query("ALTER TABLE runtime_findings RENAME TO runtime_findings_old")
        query("""CREATE TABLE runtime_findings(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             fingerprint TEXT NOT NULL,
             title TEXT NOT NULL,
             severity TEXT NOT NULL,
             confidence TEXT NOT NULL,
             analysis_type TEXT NOT NULL DEFAULT 'heuristic',
             rule TEXT NOT NULL,
             route TEXT NOT NULL DEFAULT '',
             event_ids TEXT NOT NULL DEFAULT '[]',
             first_seen REAL NOT NULL,
             last_seen REAL NOT NULL,
             observation_count INTEGER NOT NULL DEFAULT 0,
             explanation TEXT NOT NULL,
             remediation TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'open'
                 CHECK(status IN ('open','investigating','resolved','false_positive','accepted_risk')),
             simulated INTEGER NOT NULL DEFAULT 0,
             scenario_id TEXT NOT NULL DEFAULT '',
             category TEXT NOT NULL DEFAULT 'Security Indicator',
             classification TEXT NOT NULL DEFAULT 'Potential Threat',
             description TEXT NOT NULL DEFAULT '',
             created_at REAL NOT NULL,
             updated_at REAL NOT NULL,
             UNIQUE(project,fingerprint),
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
        query("""INSERT INTO runtime_findings(
             id,project,fingerprint,title,severity,confidence,analysis_type,rule,route,event_ids,
             first_seen,last_seen,observation_count,explanation,remediation,status,simulated,
             scenario_id,category,classification,description,created_at,updated_at)
             SELECT id,project,fingerprint,title,severity,confidence,analysis_type,rule,route,event_ids,
                    first_seen,last_seen,observation_count,explanation,remediation,status,simulated,
                    scenario_id,category,classification,description,created_at,updated_at
             FROM runtime_findings_old""")
        query("DROP TABLE runtime_findings_old")
    query("CREATE INDEX IF NOT EXISTS runtime_findings_project_status ON runtime_findings(project,status,last_seen DESC)")
    query("""CREATE TABLE IF NOT EXISTS source_connections(
             project TEXT PRIMARY KEY,
             provider TEXT NOT NULL,
             repository TEXT NOT NULL DEFAULT '',
             branch TEXT NOT NULL DEFAULT '',
             source_path TEXT NOT NULL DEFAULT '',
             status TEXT NOT NULL DEFAULT 'disconnected',
             credential_ciphertext TEXT NOT NULL DEFAULT '',
             last_scan_at REAL,
             last_scan_status TEXT NOT NULL DEFAULT 'not_started',
             source_revision TEXT NOT NULL DEFAULT '',
             error_message TEXT NOT NULL DEFAULT '',
             updated_at REAL NOT NULL,
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    query("""CREATE TABLE IF NOT EXISTS blind_spots(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             unique_id TEXT NOT NULL,
             category TEXT NOT NULL,
             severity TEXT NOT NULL,
             title TEXT NOT NULL,
             explanation TEXT NOT NULL,
             evidence TEXT NOT NULL DEFAULT '',
             detection_rule TEXT NOT NULL,
             first_detected_at REAL NOT NULL,
             last_evaluated_at REAL NOT NULL,
             last_successful_at REAL,
             status TEXT NOT NULL DEFAULT 'Open',
             accepted_reason TEXT NOT NULL DEFAULT '',
             accepted_by TEXT NOT NULL DEFAULT '',
             accepted_at REAL,
             resolved_at REAL,
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE,
             UNIQUE(project,unique_id))""")
    query("CREATE INDEX IF NOT EXISTS blind_spots_project_status ON blind_spots(project,status)")
    query("""CREATE TABLE IF NOT EXISTS blind_spot_history(
             id INTEGER PRIMARY KEY,
             blind_spot_id INTEGER NOT NULL,
             project TEXT NOT NULL,
             action TEXT NOT NULL,
             actor TEXT NOT NULL,
             reason TEXT NOT NULL DEFAULT '',
             ts REAL NOT NULL,
             details TEXT NOT NULL DEFAULT '',
             FOREIGN KEY(blind_spot_id) REFERENCES blind_spots(id) ON DELETE CASCADE,
             FOREIGN KEY(project) REFERENCES projects(id) ON DELETE CASCADE)""")
    query(
        """INSERT OR IGNORE INTO source_connections(
               project,provider,repository,branch,source_path,status,updated_at
           )
           SELECT id,'local','','',target_path,'connected',created_at
           FROM projects
           WHERE target_path!='' AND target_path NOT LIKE 'unavailable:%'"""
    )

    columns = {c["name"] for c in query("PRAGMA table_info(findings)")}
    migrations = {
        "original": "TEXT",
        "decision_by": "TEXT",
        "decision_at": "REAL",
        "applied_at": "REAL",
        "application_status": "TEXT NOT NULL DEFAULT 'pending'",
        "severity": "TEXT NOT NULL DEFAULT 'high'",
        "category": "TEXT NOT NULL DEFAULT 'Injection'",
        "repair_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "validation_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "docker_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "semgrep_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "error_stage": "TEXT",
        "error_message": "TEXT",
        "retryable": "INTEGER NOT NULL DEFAULT 0",
        "line_end": "INTEGER",
        "detection_source": "TEXT NOT NULL DEFAULT 'Semgrep'",
        "confidence": "TEXT NOT NULL DEFAULT 'low'",
        "finding_status": "TEXT NOT NULL DEFAULT 'potential'",
        "rule_id": "TEXT",
        "fingerprint": "TEXT",
        "evidence": "TEXT NOT NULL DEFAULT ''",
        "root_cause": "TEXT NOT NULL DEFAULT ''",
        "impact": "TEXT NOT NULL DEFAULT ''",
        "recommended_fix": "TEXT NOT NULL DEFAULT ''",
        "security_property": "TEXT NOT NULL DEFAULT ''",
        "repair_explanation": "TEXT NOT NULL DEFAULT ''",
        "remaining_risks": "TEXT NOT NULL DEFAULT ''",
        "attack_scenario": "TEXT NOT NULL DEFAULT ''",
        "test_steps": "TEXT NOT NULL DEFAULT ''",
        "source_revision": "TEXT NOT NULL DEFAULT ''",
    }
    for name, definition in migrations.items():
        if name not in columns:
            query(f"ALTER TABLE findings ADD COLUMN {name} {definition}")
    query("DROP INDEX IF EXISTS findings_project_fingerprint")
    query(
        """CREATE UNIQUE INDEX findings_project_fingerprint
           ON findings(project,fingerprint)
           WHERE fingerprint IS NOT NULL
             AND status NOT IN ('verified','applied','rejected','rolled_back','resolved','ignored')"""
    )
    project_columns = {c["name"] for c in query("PRAGMA table_info(projects)")}
    if "gemini_enabled" not in project_columns:
        query("ALTER TABLE projects ADD COLUMN gemini_enabled INTEGER NOT NULL DEFAULT 0")
    query("UPDATE projects SET gemini_enabled=0 WHERE gemini_enabled!=0")
    source_columns = {c["name"] for c in query("PRAGMA table_info(source_connections)")}
    if "last_scan_status" not in source_columns:
        query("ALTER TABLE source_connections ADD COLUMN last_scan_status TEXT NOT NULL DEFAULT 'not_started'")
    if "source_revision" not in source_columns:
        query("ALTER TABLE source_connections ADD COLUMN source_revision TEXT NOT NULL DEFAULT ''")
    project_migrations = {
        "website_url": "TEXT NOT NULL DEFAULT ''",
        "owner_id": "TEXT NOT NULL DEFAULT 'admin'",
        "connection_status": "TEXT NOT NULL DEFAULT 'pending'",
        "last_heartbeat_at": "REAL",
        "runtime_status": "TEXT NOT NULL DEFAULT 'pending'",
        "runtime_last_heartbeat_at": "REAL",
        "runtime_last_event_at": "REAL",
        "runtime_connection_attempt_at": "REAL",
        "runtime_backend_url": "TEXT NOT NULL DEFAULT ''",
        "runtime_provider": "TEXT NOT NULL DEFAULT ''",
    }
    had_runtime_status = "runtime_status" in project_columns
    for name, definition in project_migrations.items():
        if name not in project_columns:
            query(f"ALTER TABLE projects ADD COLUMN {name} {definition}")
    if not had_runtime_status:
        query(
            """UPDATE projects SET runtime_status=connection_status,
                   runtime_last_heartbeat_at=last_heartbeat_at,
                   runtime_backend_url=website_url"""
        )
    query(
        """UPDATE projects SET runtime_status='disconnected'
           WHERE runtime_status NOT IN
             ('pending','connecting','connected','partially_connected','disconnected',
              'authentication_failed','error','revoked')"""
    )
    query(
        """INSERT OR IGNORE INTO source_connections(
               project,provider,repository,branch,source_path,status,updated_at
           )
           SELECT id,'local','','',target_path,'connected',created_at
           FROM projects WHERE target_path!='' AND target_path NOT LIKE 'unavailable:%'"""
    )
    attempt_columns = {
        column["name"] for column in query("PRAGMA table_info(workflow_attempts)")
    }
    if "retry_after_at" not in attempt_columns:
        query("ALTER TABLE workflow_attempts ADD COLUMN retry_after_at REAL")
    query(
        """UPDATE findings SET application_status=status
           WHERE application_status='pending'
           AND status IN ('awaiting_approval','rejected','applying','applied','verified','failed','rolled_back')"""
    )
    query(
        """INSERT INTO workflow_attempts(
               project,finding_id,ts,stage,result,summary,details,retryable
           )
           SELECT f.project,f.id,
               COALESCE((
                   SELECT MIN(t.ts) FROM timeline t
                   WHERE t.project=f.project
                     AND t.message LIKE '%Gemini API request failed (network or timeout)%'
               ),f.ts),
               'repair_generation','failed',
               'The previous Gemini request failed; its exact cause was not saved.',
               f.logs,1
           FROM findings f
           WHERE f.application_status='failed'
             AND f.logs='Gemini API request failed (network or timeout)'
             AND NOT EXISTS (
                 SELECT 1 FROM workflow_attempts a
                 WHERE a.finding_id=f.id AND a.stage='repair_generation'
             )"""
    )
    query(
        """UPDATE findings
           SET status='detected',application_status='not_requested',
               repair_status='failed',error_stage='repair_generation',
               error_message='The old log did not say whether this was a timeout or connection problem.',
               retryable=1
           WHERE application_status='failed'
             AND logs='Gemini API request failed (network or timeout)'"""
    )

def transition_finding(project, finding_id, expected_status, status, **updates):
    allowed = {
        "decision_by", "decision_at", "applied_at", "application_status", "logs",
        "repair_status", "validation_status", "docker_status", "semgrep_status",
        "error_stage", "error_message", "retryable", "finding_status",
    }
    if updates.keys() - allowed:
        raise ValueError("Unsupported finding transition fields")
    assignments = ["status=?"] + [f"{name}=?" for name in updates]
    values = [status, *updates.values(), finding_id, project, expected_status]
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:
            cursor = con.execute(
                f"UPDATE findings SET {', '.join(assignments)} WHERE id=? AND project=? AND status=?",
                values,
            )
            return cursor.rowcount == 1
    finally:
        con.close()

def record_attempt(
    project,
    finding_id,
    stage,
    result,
    summary,
    details="",
    retryable=False,
    ts=None,
    retry_after=None,
):
    timestamp = time.time() if ts is None else ts
    retry_after_at = (
        timestamp + max(0.0, retry_after) if retry_after is not None else None
    )
    attempt_id = query(
        """INSERT INTO workflow_attempts(
               project,finding_id,ts,stage,result,summary,details,retryable,retry_after_at
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            project,
            finding_id,
            timestamp,
            stage,
            result,
            summary[:300],
            details[:12000],
            int(retryable),
            retry_after_at,
        ),
    )
    query(
        "INSERT INTO timeline(project,ts,message) VALUES(?,?,?)",
        (project, timestamp, summary[:300]),
    )
    return attempt_id

def log(project, message):
    query("INSERT INTO timeline(project,ts,message) VALUES(?,?,?)", (project, time.time(), message))
