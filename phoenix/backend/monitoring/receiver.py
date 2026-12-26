"""Agent event receiver. The project connection token decides the project."""
import json, os, time
from fastapi import APIRouter, BackgroundTasks, Header, HTTPException
from pydantic import BaseModel, Field
from analysis.findings import investigate
from database.models import query, log
from monitoring.log_analyzer import analyze, analyze_failures
from project_registry import project_target
from connection_tokens import hash_project_token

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
        "UPDATE projects SET connection_status='connected',last_heartbeat_at=? WHERE id=?",
        (now, project),
    )
    log(project, f"Website agent connected: {connection.agent_name} {connection.agent_version}")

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
    rule = analyze(event.username)
    repairable = rule == "SQL injection"  # start a scan so a fix can be proposed
    if not rule and event.type == "access_denied":
        rule = "Access control violation"
    elif not rule and event.status == 401:
        recent = query("SELECT data FROM events WHERE project=? AND ts>?", (project, time.time() - 60))
        rule = analyze_failures(event.model_dump(), [json.loads(e["data"]) for e in recent])
    query("INSERT INTO events(project,ts,data,rule) VALUES(?,?,?,?)",
          (project, time.time(), json.dumps(event.model_dump()), rule))
    if rule:
        log(project, f"Suspicious request from {event.ip}: {rule} (HTTP {event.status})")
    if repairable:
        tasks.add_task(investigate, project, project_target(project))
    return {"suspicious": bool(rule)}
