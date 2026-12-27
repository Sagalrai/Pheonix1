"""Agent event receiver. The project connection token decides the project."""
import json, os, time
from fastapi import APIRouter, BackgroundTasks, Header, HTTPException
from pydantic import BaseModel, Field
from analysis.findings import investigate
from analysis.runtime_detection import analyze_runtime_event
from database.models import query, log
from monitoring.log_analyzer import analyze, analyze_failures
from project_registry import project_target
from connection_tokens import hash_project_token
from monitoring.runtime import RuntimeEvent, redact

router = APIRouter()

class Event(BaseModel):
    type: str = Field(pattern="^(login|admin_login|access_denied)$")
    username: str = Field(max_length=200)
    status: int = Field(ge=100, le=599)
    ip: str = Field(max_length=64)

def project_of(authorization: str = Header("")):
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Invalid agent authorization")
    try:
        digest = hash_project_token(token)
    except ValueError:
        raise HTTPException(400, "Invalid connection token")
    row = query(
        """SELECT t.project FROM connection_tokens t
           JOIN projects p ON p.id=t.project
           WHERE t.token_hash=? AND t.status='active'""",
        (digest,),
    )
    if not row:
        raise HTTPException(401, "Connection token is invalid or revoked")
    return row[0]["project"]

class Connection(BaseModel):
    agent_id: str = Field(min_length=8, max_length=128)
    agent_name: str = Field(default="website", max_length=100)
    agent_version: str = Field(default="unknown", max_length=40)
    runtime_provider: str = Field(default="render", max_length=40)

def register(project: str, connection: Connection):
    now = time.time()
    query(
        """INSERT INTO agents(project,agent_id,agent_name,agent_version,status,
                               first_connected_at,last_heartbeat_at)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(project,agent_id) DO UPDATE SET
               agent_name=excluded.agent_name,
               agent_version=excluded.agent_version,
               status='connected',
               last_heartbeat_at=excluded.last_heartbeat_at,
               disconnected_at=NULL""",
        (project, connection.agent_id, connection.agent_name,
         connection.agent_version, "connected", now, now),
    )
    query(
        """UPDATE projects SET connection_status='connected',last_heartbeat_at=?,
               runtime_status='connected',runtime_last_heartbeat_at=?,
               runtime_provider=COALESCE(NULLIF(runtime_provider,''),?)
           WHERE id=?""",
        (now, now, connection.runtime_provider, project),
    )
    log(project, f"Runtime agent connected: {redact(connection.agent_name)} {redact(connection.agent_version)}")

@router.post("/agent/connect")
def connect(connection: Connection, authorization: str = Header("")):
    project = project_of(authorization)
    register(project, connection)
    return {"ok": True, "connection_status": "connected"}

@router.post("/agent/heartbeat")
def heartbeat(connection: Connection, authorization: str = Header("")):
    project = project_of(authorization)
    register(project, connection)
    return {"ok": True, "connection_status": "connected"}

@router.get("/agent/ping")
def ping(authorization: str = Header("")):
    return {"project": project_of(authorization)}

@router.post("/events", status_code=202)
def receive(event: Event, tasks: BackgroundTasks, authorization: str = Header("")):
    project = project_of(authorization)
    safe_username = redact(event.username)[:200]
    safe_ip = redact(event.ip)[:64]
    rule = analyze(safe_username)
    repairable = rule == "SQL injection"  # start a scan so a fix can be proposed
    if not rule and event.type == "access_denied":
        rule = "Access control violation"
    elif not rule and event.status == 401:
        recent = query("SELECT data FROM events WHERE project=? AND ts>?", (project, time.time() - 60))
        rule = analyze_failures({**event.model_dump(), "username": safe_username, "ip": safe_ip},
                                [json.loads(e["data"]) for e in recent])
    safe_event = {**event.model_dump(), "username": safe_username, "ip": safe_ip}
    query("INSERT INTO events(project,ts,data,rule) VALUES(?,?,?,?)",
          (project, time.time(), json.dumps(safe_event), rule))
    query(
        "UPDATE projects SET runtime_last_event_at=? WHERE id=?",
        (time.time(), project),
    )
    query(
        """INSERT INTO runtime_events(project,ts,source,category,severity,message,details,rule)
           VALUES(?,?,?,?,?,?,?,?)""",
        (project, time.time(), "application",
         "authentication_failure" if event.status >= 400 else "security",
         "high" if rule else "medium" if event.status >= 400 else "info",
         f"Application login event from {safe_ip}: HTTP {event.status}",
         f"User: {safe_username}", rule),
    )
    if rule:
        log(project, f"Suspicious request from {safe_ip}: {rule} (HTTP {event.status})")
    if repairable:
        try:
            tasks.add_task(investigate, project, project_target(project))
        except HTTPException:
            pass
    return {"suspicious": bool(rule)}

@router.post("/runtime/events", status_code=202)
def receive_runtime_event(event: RuntimeEvent, authorization: str = Header("")):
    project = project_of(authorization)
    if event.event_id:
        existing = query(
            "SELECT id,ts FROM runtime_events WHERE project=? AND event_id=?",
            (project, event.event_id),
        )
        if existing:
            detection = analyze_runtime_event(project, existing[0]["id"])
            return {
                "ok": True,
                "received_at": existing[0]["ts"],
                "duplicate": True,
                "detection_evaluated": True,
                "suspicious": bool(detection),
                "rule": detection["rule"] if detection else None,
                "finding_id": detection["finding_id"] if detection else None,
                "detection_status": (
                    "finding_updated" if detection else "processed"
                ),
                "finding_action": "updated" if detection else None,
                "classification": detection["classification"] if detection else None,
                "category": detection["category"] if detection else None,
                "confidence": detection["confidence"] if detection else None,
                "severity": detection["severity"] if detection else None,
                "explanation": detection["explanation"] if detection else None,
                **({"observation_count": detection["observation_count"]} if detection else {}),
            }
    now = time.time()
    message = redact(event.message)
    details = redact(event.details)
    source = redact(event.source)[:100]
    event_db_id = query(
        """INSERT INTO runtime_events(
               project,ts,event_id,event_type,source,category,severity,message,details,
               detection_status
           ) VALUES(?,?,?,?,?,?,?,?,?,'received')""",
        (project, now, event.event_id, event.event_type, source, event.category,
         event.severity, message, details),
    )
    query("UPDATE projects SET runtime_last_event_at=? WHERE id=?", (now, project))
    query("DELETE FROM runtime_events WHERE project=? AND ts<?", (project, now - 90 * 86400))
    query(
        """DELETE FROM runtime_events WHERE project=? AND id NOT IN
             (SELECT id FROM runtime_events WHERE project=? ORDER BY id DESC LIMIT 5000)""",
        (project, project),
    )
    query(
        """UPDATE runtime_events SET detection_status='processing'
           WHERE id=? AND project=?""",
        (event_db_id, project),
    )
    detection = analyze_runtime_event(project, event_db_id)
    detection_status = (
        "finding_created" if detection and detection["created"]
        else "finding_updated" if detection
        else "processed"
    )
    classification = detection["classification"] if detection else ""
    query(
        """UPDATE runtime_events SET detection_status=?,classification=?
           WHERE id=? AND project=?""",
        (detection_status, classification, event_db_id, project),
    )
    return {
        "ok": True,
        "received_at": now,
        "detection_evaluated": True,
        "suspicious": bool(detection),
        "rule": detection["rule"] if detection else None,
        "finding_id": detection["finding_id"] if detection else None,
        "detection_status": detection_status,
        "finding_action": ("created" if detection["created"] else "updated") if detection else None,
        "classification": detection["classification"] if detection else None,
        "category": detection["category"] if detection else None,
        "confidence": detection["confidence"] if detection else None,
        "severity": detection["severity"] if detection else None,
        "explanation": detection["explanation"] if detection else None,
        **({"observation_count": detection["observation_count"]} if detection else {}),
    }
