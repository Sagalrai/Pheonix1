import shutil
import time
from pathlib import Path

from database.models import log, query

SEVERITIES = {"critical", "high", "medium", "low"}
CATEGORIES = {
    "runtime",
    "source",
    "assessment",
    "deployment",
    "freshness",
}


def _record_history(blind_spot_id, project, action, actor, reason="", details=""):
    query(
        """INSERT INTO blind_spot_history(
               blind_spot_id,project,action,actor,reason,ts,details
           ) VALUES(?,?,?,?,?,?,?)""",
        (blind_spot_id, project, action, actor, reason[:1000], time.time(), details[:2000]),
    )


def _upsert(project, actor, now, definition, present):
    unique_id = definition["unique_id"]
    existing = query(
        "SELECT id,status,last_successful_at FROM blind_spots WHERE project=? AND unique_id=?",
        (project, unique_id),
    )
    if present:
        if existing:
            blind_spot_id = existing[0]["id"]
            query(
                """UPDATE blind_spots SET severity=?,title=?,explanation=?,evidence=?,
                       detection_rule=?,last_evaluated_at=?,last_successful_at=?,
                       status=CASE WHEN status='Accepted Risk' THEN 'Accepted Risk'
                                   WHEN status='Resolved' THEN 'Open'
                                   ELSE status END,
                       resolved_at=CASE WHEN status='Resolved' THEN NULL ELSE resolved_at END
                   WHERE id=?""",
                (
                    definition["severity"],
                    definition["title"],
                    definition["explanation"],
                    definition["evidence"],
                    definition["detection_rule"],
                    now,
                    definition.get("last_successful_at"),
                    blind_spot_id,
                ),
            )
            _record_history(
                blind_spot_id,
                project,
                "evaluated",
                actor,
                details=definition["evidence"],
            )
            return
        blind_spot_id = query(
            """INSERT INTO blind_spots(
                   project,unique_id,category,severity,title,explanation,evidence,
                   detection_rule,first_detected_at,last_evaluated_at,
                   last_successful_at,status
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                project,
                unique_id,
                definition["category"],
                definition["severity"],
                definition["title"],
                definition["explanation"],
                definition["evidence"],
                definition["detection_rule"],
                now,
                now,
                definition.get("last_successful_at"),
                "Open",
            ),
        )
        _record_history(
            blind_spot_id,
            project,
            "detected",
            actor,
            details=definition["evidence"],
        )
        return

    if existing and existing[0]["status"] != "Resolved":
        blind_spot_id = existing[0]["id"]
        query(
            """UPDATE blind_spots SET status='Resolved',resolved_at=?,
                   last_evaluated_at=?,last_successful_at=?
               WHERE id=?""",
            (now, now, definition.get("last_successful_at"), blind_spot_id),
        )
        _record_history(
            blind_spot_id,
            project,
            "resolved",
            actor,
            details="The missing condition is no longer present.",
        )


def evaluate_project(project, actor="system", semgrep_available=None):
    row = query(
        """SELECT id,runtime_status,runtime_backend_url,runtime_last_heartbeat_at,
                  runtime_last_event_at,website_url
           FROM projects WHERE id=?""",
        (project,),
    )
    if not row:
        return []
    project_row = row[0]
    source = query(
        """SELECT provider,repository,branch,status,last_scan_at,last_scan_status,
                  source_revision,error_message,updated_at
           FROM source_connections WHERE project=?""",
        (project,),
    )
    source_row = source[0] if source else None
    now = time.time()
    heartbeat = project_row["runtime_last_heartbeat_at"]
    last_event = project_row["runtime_last_event_at"]
    runtime_status = project_row["runtime_status"] or "pending"

    if semgrep_available is None:
        semgrep_available = bool(
            shutil.which("semgrep")
            or Path(__import__("sys").executable).with_name("semgrep").is_file()
        )

    conditions = []
    runtime_configured = bool(project_row["runtime_backend_url"] or project_row["website_url"])
    if not runtime_configured:
        conditions.append((
            {
                "unique_id": "runtime-not-configured",
                "category": "runtime",
                "severity": "high",
                "title": "Runtime integration is not configured",
                "explanation": "Phoenix has no deployed backend URL or runtime integration for this project.",
                "evidence": "No runtime backend URL is stored.",
                "detection_rule": "Runtime configured when runtime_backend_url or website_url is non-empty.",
            },
            True,
            None,
        ))
    elif runtime_status in {"revoked", "disconnected", "authentication_failed", "error"}:
        conditions.append((
            {
                "unique_id": "runtime-disconnected",
                "category": "runtime",
                "severity": "critical",
                "title": "Runtime monitoring is disconnected",
                "explanation": "The runtime integration is unavailable or rejected by authentication.",
                "evidence": f"Runtime status: {runtime_status}.",
                "detection_rule": "Runtime status must be connected or connecting for monitoring visibility.",
            },
            True,
            heartbeat,
        ))
    elif not heartbeat:
        conditions.append((
            {
                "unique_id": "runtime-agent-never-connected",
                "category": "runtime",
                "severity": "high",
                "title": "Runtime agent has never connected",
                "explanation": "A runtime URL is configured, but Phoenix has not recorded a heartbeat.",
                "evidence": "No agent heartbeat timestamp is stored.",
                "detection_rule": "A configured runtime requires a recorded heartbeat.",
            },
            True,
            None,
        ))
    elif now - heartbeat > 180:
        conditions.append((
            {
                "unique_id": "runtime-heartbeat-stale",
                "category": "freshness",
                "severity": "medium",
                "title": "Runtime heartbeat is stale",
                "explanation": "The last heartbeat is older than three minutes.",
                "evidence": f"Last heartbeat timestamp: {heartbeat:.3f}.",
                "detection_rule": "A heartbeat is stale after 180 seconds.",
                "last_successful_at": heartbeat,
            },
            True,
            heartbeat,
        ))

    if runtime_configured and not last_event:
        conditions.append((
            {
                "unique_id": "runtime-events-missing",
                "category": "runtime",
                "severity": "medium",
                "title": "No runtime events received",
                "explanation": "The runtime may be connected, but Phoenix has no persisted application or structured events.",
                "evidence": "No runtime_last_event_at timestamp is stored.",
                "detection_rule": "Runtime event count is available evidence only after an event is persisted.",
                "last_successful_at": heartbeat,
            },
            True,
            heartbeat,
        ))
    elif last_event and now - last_event > 86400:
        conditions.append((
            {
                "unique_id": "runtime-events-stale",
                "category": "freshness",
                "severity": "medium",
                "title": "Runtime events are stale",
                "explanation": "No runtime event has been persisted for more than 24 hours.",
                "evidence": f"Last runtime event timestamp: {last_event:.3f}.",
                "detection_rule": "Runtime event evidence is stale after 86400 seconds.",
                "last_successful_at": last_event,
            },
            True,
            last_event,
        ))

    if not source_row or source_row["status"] == "disconnected":
        conditions.append((
            {
                "unique_id": "source-not-connected",
                "category": "source",
                "severity": "high",
                "title": "Source code is not connected",
                "explanation": "Phoenix has no active source repository or local source folder.",
                "evidence": "No source connection has status connected.",
                "detection_rule": "Source status must be connected for source assessment.",
            },
            True,
            source_row["updated_at"] if source_row else None,
        ))
    else:
        source_status = source_row["status"]
        if source_status in {"authentication_failed", "error"}:
            conditions.append((
                {
                    "unique_id": "source-access-failed",
                    "category": "source",
                    "severity": "critical",
                    "title": "Source access failed",
                    "explanation": "The source connection could not retrieve or validate source.",
                    "evidence": f"Source status: {source_status}. {source_row['error_message'] or 'No additional error text.'}",
                    "detection_rule": "Authentication failed or error source status requires manual recovery.",
                },
                True,
                source_row["last_scan_at"],
            ))
        if not source_row["last_scan_at"]:
            conditions.append((
                {
                    "unique_id": "source-never-scanned",
                    "category": "source",
                    "severity": "medium",
                    "title": "Source has not been scanned",
                    "explanation": "A source connection exists, but no successful scan timestamp is recorded.",
                    "evidence": "No last_scan_at timestamp is stored.",
                    "detection_rule": "Every connected source requires at least one completed scan.",
                },
                True,
                None,
            ))
        elif source_row["last_scan_status"] == "failed":
            conditions.append((
                {
                    "unique_id": "source-scan-failed",
                    "category": "assessment",
                    "severity": "critical",
                    "title": "Latest source scan failed",
                    "explanation": "Phoenix could not complete a deterministic source assessment.",
                    "evidence": f"Last scan timestamp: {source_row['last_scan_at']:.3f}. {source_row['error_message'] or 'No error detail.'}",
                    "detection_rule": "last_scan_status failed or scan error state creates an assessment gap.",
                    "last_successful_at": source_row["last_scan_at"],
                },
                True,
                source_row["last_scan_at"],
            ))
        elif now - source_row["last_scan_at"] > 7 * 86400:
            conditions.append((
                {
                    "unique_id": "source-scan-stale",
                    "category": "freshness",
                    "severity": "medium",
                    "title": "Source scan evidence is stale",
                    "explanation": "The last successful source scan is more than seven days old.",
                    "evidence": f"Last successful scan timestamp: {source_row['last_scan_at']:.3f}.",
                    "detection_rule": "A source scan is stale after 604800 seconds.",
                    "last_successful_at": source_row["last_scan_at"],
                },
                True,
                source_row["last_scan_at"],
            ))

    if not semgrep_available:
        conditions.append((
            {
                "unique_id": "semgrep-unavailable",
                "category": "assessment",
                "severity": "critical",
                "title": "Deterministic source scanner is unavailable",
                "explanation": "Phoenix cannot run its Semgrep rules because the scanner executable is missing.",
                "evidence": "No semgrep executable was found.",
                "detection_rule": "Semgrep availability is checked from PATH or the Python environment.",
            },
            True,
            None,
        ))

    conditions.append((
        {
            "unique_id": "dependency-checks-unimplemented",
            "category": "assessment",
            "severity": "low",
            "title": "Dependency vulnerability checks are not implemented",
            "explanation": "Source scanning currently covers supported Semgrep rules, not dependency vulnerability databases.",
            "evidence": "No dependency-check implementation is registered.",
            "detection_rule": "Dependency checks are acknowledged as unavailable until implemented.",
        },
        True,
        None,
    ))
    conditions.append((
        {
            "unique_id": "deployment-metadata-unavailable",
            "category": "deployment",
            "severity": "low",
            "title": "Deployment metadata is unavailable",
            "explanation": "Phoenix has no provider integration that supplies deployment IDs or deployment timestamps.",
            "evidence": "No deployment records exist.",
            "detection_rule": "Deployment metadata is available only through a grounded provider integration.",
        },
        True,
        None,
    ))

    observed = set()
    for definition, present, last_successful in conditions:
        definition["last_successful_at"] = (
            definition.get("last_successful_at")
            if "last_successful_at" in definition
            else last_successful
        )
        observed.add(definition["unique_id"])
        _upsert(project, actor, now, definition, present)

    for existing in query(
        "SELECT id,unique_id,status FROM blind_spots WHERE project=?",
        (project,),
    ):
        if existing["unique_id"] not in observed and existing["status"] != "Resolved":
            query(
                """UPDATE blind_spots SET status='Resolved',resolved_at=?,
                       last_evaluated_at=? WHERE id=?""",
                (now, now, existing["id"]),
            )
            _record_history(
                existing["id"],
                project,
                "resolved",
                actor,
                details="The missing condition is no longer present.",
            )

    return list_blind_spots(project)


def list_blind_spots(project=None, severity=None, category=None, status=None, search=None,
                     limit=100, offset=0):
    clauses = []
    values = []
    if project:
        clauses.append("project=?")
        values.append(project)
    if severity:
        clauses.append("severity=?")
        values.append(severity)
    if category:
        clauses.append("category=?")
        values.append(category)
    if status:
        clauses.append("status=?")
        values.append(status)
    if search:
        clauses.append("(title LIKE ? OR explanation LIKE ? OR evidence LIKE ?)")
        needle = f"%{search}%"
        values.extend((needle, needle, needle))
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    values.extend((limit, offset))
    rows = query(
        f"""SELECT id,project,unique_id,category,severity,title,explanation,evidence,
                   detection_rule,first_detected_at,last_evaluated_at,
                   last_successful_at,status,accepted_reason,accepted_by,accepted_at,resolved_at
            FROM blind_spots {where}
            ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2
                                   WHEN 'medium' THEN 3 ELSE 4 END,
                     last_evaluated_at DESC,id DESC
            LIMIT ? OFFSET ?""",
        tuple(values),
    )
    for row in rows:
        row["history"] = query(
            """SELECT id,action,actor,reason,ts,details
               FROM blind_spot_history WHERE blind_spot_id=? ORDER BY ts DESC,id DESC""",
            (row["id"],),
        )
    return rows


def accept_blind_spot(project, blind_spot_id, actor, reason):
    if not reason or len(reason.strip()) < 3:
        raise ValueError("A reason is required to accept a blind spot.")
    row = query(
        "SELECT id,status FROM blind_spots WHERE id=? AND project=?",
        (blind_spot_id, project),
    )
    if not row:
        return None
    now = time.time()
    query(
        """UPDATE blind_spots SET status='Accepted Risk',accepted_reason=?,
               accepted_by=?,accepted_at=?,last_evaluated_at=?
           WHERE id=?""",
        (reason.strip(), actor, now, now, blind_spot_id),
    )
    _record_history(blind_spot_id, project, "accepted_risk", actor, reason.strip())
    log(project, f"Blind spot {blind_spot_id} accepted as risk by {actor}")
    return list_blind_spots(project)
