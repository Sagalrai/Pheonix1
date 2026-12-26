"""Phoenix API. Run: uvicorn main:app   |   Agent token: python main.py token"""
import json, os, secrets, sys, time, sqlite3, shutil, re, subprocess
import hashlib
import stat
import tempfile
from pathlib import Path
from collections import defaultdict
from urllib.parse import urlparse
import jwt
from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from analysis.findings import investigate, retry_repair
from analysis.playbook import enrich
from analysis.coverage import get_coverage
from monitoring.log_analyzer import describe
from repair.ai_engine import GeminiRequestError
from repair.patch_generator import assess
from analysis.semgrep import scan
from database.models import init, query, log, record_attempt, transition_finding
from monitoring.receiver import router
from project_registry import ensure_default_project, project_id, project_target, validate_target_path
from repair.patch_generator import sha
from verification.test_runner import StageResult, VerificationReport, verify_stages
from connection_tokens import generate_project_token, hash_project_token
from source_control import (
    SourceConnectionError,
    branches as github_branches,
    decrypt_token,
    encrypt_token,
    extract_repository,
    github_revision,
    local_revision,
    repositories as github_repositories,
    source_root,
    valid_source_path,
)
from monitoring.runtime import RuntimeEvent, redact
from blind_spots import (
    accept_blind_spot,
    evaluate_project,
    list_blind_spots,
)

if __name__ == "__main__" and sys.argv[1:2] == ["token"]:
    project = sys.argv[2] if len(sys.argv) == 3 else "demo"
    if len(sys.argv) > 3 or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", project):
        raise SystemExit("Usage: python main.py token [project-id]")
    init()
    ensure_default_project()
    if not query("SELECT id FROM connection_tokens WHERE project='demo' AND status='active' LIMIT 1"):
        issued = generate_project_token()
        query(
            """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
               VALUES(?,?,?,?,?)""",
            ("demo", issued.token_hash, issued.prefix, "active", time.time()),
        )
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise SystemExit(f"Unknown project: {project}")
    issued = generate_project_token()
    query(
        """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
           VALUES(?,?,?,?,?)""",
        (project, issued.token_hash, issued.prefix, "active", time.time()),
    )
    query("UPDATE projects SET connection_status='pending' WHERE id=?", (project,))
    print(issued.plaintext)
    sys.exit()

for key, minimum in (("PHOENIX_ADMIN_KEY", 16),):
    if len(os.getenv(key, "")) < minimum:
        raise SystemExit(f"{key} must be at least {minimum} characters")

init()
ensure_default_project()
app = FastAPI(title="Phoenix")
app.add_middleware(CORSMiddleware, allow_origins=[
    os.getenv("DASHBOARD_ORIGIN", "http://localhost:3001"),
    "http://127.0.0.1:3001",
    "http://localhost:3001",
    "http://127.0.0.1:3002",
    "http://localhost:3002",
],
                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["content-type", "x-admin-key"])

RATE_WINDOWS = defaultdict(list)

@app.middleware("http")
async def safety_limits(request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 64 * 1024:
                return JSONResponse({"detail": "Request is too large"}, status_code=413)
        except ValueError:
            return JSONResponse({"detail": "Invalid request size"}, status_code=400)
    if request.url.path.startswith("/agent/") or request.url.path.startswith("/events") or request.url.path.startswith("/runtime/events"):
        now = time.time()
        source = request.client.host if request.client else "unknown"
        key = (source, request.url.path)
        recent = [stamp for stamp in RATE_WINDOWS[key] if now - stamp < 60]
        if len(recent) >= 60:
            return JSONResponse({"detail": "Too many requests"}, status_code=429)
        recent.append(now)
        RATE_WINDOWS[key] = recent
    return await call_next(request)

app.include_router(router)
RUNTIME_HEARTBEAT_TTL = 45
BACKUP_ROOT = Path(os.getenv("PHOENIX_BACKUP_DIR", Path(__file__).resolve().parent / ".phoenix-backups")).resolve()
PATCHABLE_DIRECTORIES = {"lib", "src", "app", "routes", "controllers", "server"}
PATCHABLE_SUFFIXES = {".js", ".mjs", ".cjs"}

class ProjectInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    website_url: str = Field(default="", max_length=2048)
    target_path: str | None = Field(default=None, max_length=4096)
    allow_gemini: bool = False

class ProjectGeminiInput(BaseModel):
    allow_gemini: bool

class RuntimeConnectionInput(BaseModel):
    backend_url: str = Field(min_length=8, max_length=2048)
    provider: str = Field(default="render", pattern="^(render|other)$")

class GitHubCredentialInput(BaseModel):
    github_token: str = Field(min_length=20, max_length=1024)

class GitHubSourceInput(GitHubCredentialInput):
    repository: str = Field(min_length=3, max_length=300)
    branch: str = Field(min_length=1, max_length=200)

class LocalSourceInput(BaseModel):
    source_path: str = Field(min_length=1, max_length=4096)

class AcceptBlindSpotInput(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)

class RuntimeFindingStatusInput(BaseModel):
    status: str = Field(pattern="^(open|investigating|resolved|accepted_risk)$")

def admin(x_admin_key: str = Header("")):
    if not secrets.compare_digest(x_admin_key.encode(), os.environ["PHOENIX_ADMIN_KEY"].encode()):
        raise HTTPException(401, "Invalid admin key")
    return os.getenv("PHOENIX_ADMIN_ID", "admin")


def ai_workflow_disabled():
    raise HTTPException(410, "AI analysis and repair are disabled. Phoenix uses local Semgrep rules.")


def project_owned_by(project: str, actor: str):
    rows = query("SELECT owner_id FROM projects WHERE id=?", (project,))
    if not rows:
        raise HTTPException(404, "Project not found")
    owner = rows[0]["owner_id"]
    if owner not in {"admin", actor}:
        raise HTTPException(403, "You do not have access to this project")

def sandbox_ready():
    executable = shutil.which("docker")
    if not executable:
        return False
    try:
        return subprocess.run([executable, "image", "inspect", "phoenix-sandbox"],
                              capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

def docker_available():
    executable = shutil.which("docker")
    if not executable:
        return False
    try:
        result = subprocess.run(
            [executable, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0

def target_file(relative_file: str, project: str) -> Path:
    rel = Path(relative_file)
    if (
        rel.is_absolute()
        or ".." in rel.parts
        or len(rel.parts) < 2
        or rel.parts[0] not in PATCHABLE_DIRECTORIES
        or rel.suffix not in PATCHABLE_SUFFIXES
        or any(part.startswith(".") for part in rel.parts)
        or any(part in {"test", "tests", "__tests__", "node_modules", "dist", "build"} for part in rel.parts)
    ):
        raise HTTPException(400, "Finding path is not patchable")
    root = project_target(project)
    candidate = root / rel
    try:
        path = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(400, "Finding path is not a safe local file") from None
    if path != candidate or not path.is_relative_to(root) or not path.is_file():
        raise HTTPException(400, "Finding path is outside the configured local target")
    return path

def atomic_write(path: Path, content: bytes, mode: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.phoenix-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise

def write_backup(backup: Path, content: bytes):
    missing = []
    folder = backup.parent
    while not folder.exists():
        missing.append(folder)
        folder = folder.parent
    for folder in reversed(missing):
        folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(backup.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

@app.get("/health")
def health():
    return {
        "status": "ok",
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        "semgrep_installed": bool(
            shutil.which("semgrep") or Path(sys.executable).with_name("semgrep").is_file()
        ),
        "docker_available": docker_available(),
        "sandbox_ready": sandbox_ready(),
    }

@app.get("/coverage", dependencies=[Depends(admin)])
def detection_coverage():
    return get_coverage()

@app.get("/blind-spots")
def blind_spots(
    project: str | None = Query(default=None, max_length=80),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    category: str | None = Query(default=None, pattern="^(runtime|source|assessment|deployment|freshness)$"),
    status: str | None = Query(default=None, pattern="^(Open|Resolved|Accepted Risk)$"),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    actor: str = Depends(admin),
):
    if project:
        project_owned_by(project, actor)
        evaluate_project(project, actor)
    else:
        for row in query("SELECT id FROM projects WHERE owner_id=?", (actor,)):
            evaluate_project(row["id"], actor)
    owned_projects = {
        row["id"] for row in query("SELECT id FROM projects WHERE owner_id=?", (actor,))
    }
    rows = list_blind_spots(
        project=project,
        severity=severity,
        category=category,
        status=status,
        search=search,
        limit=limit,
        offset=offset,
    )
    return [row for row in rows if row["project"] in owned_projects]

@app.post("/blind-spots/evaluate")
def evaluate_blind_spots(actor: str = Depends(admin)):
    count = 0
    for row in query("SELECT id FROM projects WHERE owner_id=?", (actor,)):
        evaluate_project(row["id"], actor)
        count += 1
    return {"ok": True, "projects_evaluated": count}

@app.post("/blind-spots/{blind_spot_id}/accept")
def accept_blind_spot_route(
    blind_spot_id: int,
    payload: AcceptBlindSpotInput,
    project: str = Query(..., min_length=1, max_length=80),
    actor: str = Depends(admin),
):
    project_owned_by(project, actor)
    try:
        result = accept_blind_spot(project, blind_spot_id, actor, payload.reason)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if result is None:
        raise HTTPException(404, "Blind spot not found")
    return {"ok": True, "blind_spots": result}

def runtime_status_is_stale(status, heartbeat_at, attempt_at, created_at):
    now = time.time()
    if status == "connected":
        return heartbeat_at is None or now - heartbeat_at > RUNTIME_HEARTBEAT_TTL
    if status in {"pending", "connecting"}:
        started_at = attempt_at if attempt_at is not None else created_at
        return started_at is not None and now - started_at > RUNTIME_HEARTBEAT_TTL
    return False

@app.get("/projects", dependencies=[Depends(admin)])
def projects(actor: str = Depends(admin)):
    result = []
    for row in query(
        """SELECT id,name,target_path,created_at,gemini_enabled,website_url,
                  owner_id,runtime_status,runtime_last_heartbeat_at,
                  runtime_connection_attempt_at,
                  runtime_last_event_at,runtime_backend_url,runtime_provider
           FROM projects ORDER BY created_at,id"""
    ):
        if row["owner_id"] != actor:
            continue
        status = row["runtime_status"]
        heartbeat = row["runtime_last_heartbeat_at"]
        if runtime_status_is_stale(
            status, heartbeat, row["runtime_connection_attempt_at"], row["created_at"]
        ):
            status = "disconnected"
            query(
                "UPDATE projects SET runtime_status='disconnected',connection_status='disconnected' WHERE id=?",
                (row["id"],),
            )
            query(
                "UPDATE agents SET status='disconnected',disconnected_at=? "
                "WHERE project=? AND status='connected'",
                (time.time(), row["id"]),
            )
        source_rows = query(
            """SELECT provider,repository,branch,source_path,status,last_scan_at,
                      last_scan_status,source_revision,error_message
               FROM source_connections WHERE project=?""",
            (row["id"],),
        )
        source = source_rows[0] if source_rows else None
        if source and source["provider"] == "local" and not Path(source["source_path"]).is_dir():
            source = {**source, "status": "error", "error_message": "Source folder is unavailable."}
        try:
            project_target(row["id"])
            available = True
        except HTTPException:
            available = False
        result.append({
            "id": row["id"],
            "name": row["name"],
            "target_name": Path(row["target_path"]).name,
            "available": available,
            "website_url": row["website_url"],
            "runtime_status": status,
            "runtime_provider": row["runtime_provider"],
            "runtime_backend_url": row["runtime_backend_url"],
            "runtime_last_heartbeat_at": row["runtime_last_heartbeat_at"],
            "runtime_last_event_at": row["runtime_last_event_at"],
            "source_connection": ({
                "provider": source["provider"],
                "repository": source["repository"],
                "branch": source["branch"],
                "status": source["status"],
                "last_scan_at": source["last_scan_at"],
                "last_scan_status": source["last_scan_status"],
                "source_revision": source["source_revision"],
                "error_message": source["error_message"],
            } if source else {
                "provider": "", "status": "not_connected", "repository": "", "branch": "",
                "last_scan_at": None, "last_scan_status": "not_started",
                "source_revision": "", "error_message": "",
            }),
            "gemini_enabled": False,
            "created_at": row["created_at"],
            "finding_count": query("SELECT COUNT(*) AS count FROM findings WHERE project=?", (row["id"],))[0]["count"],
            "event_count": query("SELECT COUNT(*) AS count FROM events WHERE project=?", (row["id"],))[0]["count"],
        })
    return result

@app.post("/projects", status_code=201, dependencies=[Depends(admin)])
def create_project(payload: ProjectInput, actor: str = Depends(admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Project name is required")
    website_url = payload.website_url.strip()
    if website_url:
        parsed = urlparse(website_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HTTPException(400, "Website URL must be a complete HTTP or HTTPS URL")
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise HTTPException(400, "Remote websites must use HTTPS")
    target = validate_target_path(payload.target_path) if payload.target_path else None
    if target and query("SELECT id FROM projects WHERE target_path=?", (str(target),)):
        raise HTTPException(409, "That local target is already registered")
    identifier = project_id(name)
    try:
        query(
            """INSERT INTO projects(id,name,target_path,created_at,gemini_enabled,
                                    website_url,owner_id,connection_status)
               VALUES(?,?,?,?,?,?,?,?)""",
            (identifier, name, str(target) if target else f"unavailable:{identifier}", time.time(),
             0, website_url, actor, "pending"),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "A project with that target already exists") from None
    issued = generate_project_token()
    query(
        """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
           VALUES(?,?,?,?,?)""",
        (identifier, issued.token_hash, issued.prefix, "active", time.time()),
    )
    if target:
        query(
            """INSERT INTO source_connections(
                   project,provider,source_path,status,updated_at
               ) VALUES(?,?,?,?,?)""",
            (identifier, "local", str(target), "connected", time.time()),
        )
    log(identifier, f"Website project registered by {actor}")
    return {
        "id": identifier,
        "name": name,
        "target_name": target.name if target else "",
        "available": bool(target),
        "website_url": website_url,
        "connection_status": "pending",
        "runtime_status": "pending",
        "source_connection": {
            "provider": "local" if target else "",
            "status": "connected" if target else "not_connected",
            "repository": "",
            "branch": "",
            "last_scan_at": None,
            "last_scan_status": "not_started",
            "source_revision": "",
            "error_message": "",
        },
        "gemini_enabled": False,
        "finding_count": 0,
        "event_count": 0,
        "connection_token": issued.plaintext,
        "token_prefix": issued.prefix,
    }

@app.post("/projects/{project}/gemini")
def set_project_gemini(project: str, payload: ProjectGeminiInput, actor: str = Depends(admin)):
    ai_workflow_disabled()

@app.post("/projects/{project}/connection/rotate")
@app.post("/projects/{project}/runtime/rotate")
def rotate_connection(project: str, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    now = time.time()
    active = query(
        "SELECT id FROM connection_tokens WHERE project=? AND status='active'",
        (project,),
    )
    for token in active:
        query(
            "UPDATE connection_tokens SET status='revoked',revoked_at=? WHERE id=?",
            (now, token["id"]),
        )
    issued = generate_project_token()
    token_id = query(
        """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
           VALUES(?,?,?,?,?)""",
        (project, issued.token_hash, issued.prefix, "active", now),
    )
    if active:
        query(
            "UPDATE connection_tokens SET rotated_to=? WHERE project=? AND status='revoked' AND rotated_to IS NULL",
            (token_id, project),
    )
    query(
        """UPDATE projects SET connection_status='pending',last_heartbeat_at=NULL,
               runtime_status='pending',runtime_last_heartbeat_at=NULL,
               runtime_connection_attempt_at=? WHERE id=?""",
        (now, project),
    )
    query(
        "UPDATE agents SET status='disconnected',disconnected_at=? WHERE project=?",
        (now, project),
    )
    log(project, f"Connection token rotated by {actor}")
    return {
        "connection_status": "pending",
        "connection_token": issued.plaintext,
        "token_prefix": issued.prefix,
    }

@app.post("/projects/{project}/connection/disconnect")
@app.post("/projects/{project}/runtime/disconnect")
def disconnect_connection(project: str, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    now = time.time()
    query(
        "UPDATE connection_tokens SET status='revoked',revoked_at=? WHERE project=? AND status='active'",
        (now, project),
    )
    query(
        "UPDATE projects SET connection_status='revoked',runtime_status='revoked' WHERE id=?",
        (project,),
    )
    query(
        "UPDATE agents SET status='disconnected',disconnected_at=? WHERE project=?",
        (now, project),
    )
    log(project, f"Website connection revoked by {actor}")
    return {"ok": True, "runtime_status": "revoked"}

@app.post("/projects/{project}/runtime/connection")
def configure_runtime(project: str, payload: RuntimeConnectionInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    parsed = urlparse(payload.backend_url.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or parsed.username or parsed.password:
        raise HTTPException(400, "Enter a valid public backend URL without credentials.")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise HTTPException(400, "Deployed backends must use HTTPS.")
    query(
        """UPDATE projects SET website_url=?,runtime_backend_url=?,runtime_provider=?,
               runtime_status=CASE WHEN runtime_status='revoked' THEN 'pending' ELSE 'connecting' END,
               connection_status=CASE WHEN connection_status='revoked' THEN 'pending' ELSE 'connecting' END,
               runtime_connection_attempt_at=?
           WHERE id=?""",
        (payload.backend_url.strip().rstrip("/"), payload.backend_url.strip().rstrip("/"),
         payload.provider, time.time(), project),
    )
    log(project, f"Runtime connection configured for {payload.provider}")
    return {"ok": True, "runtime_status": "connecting", "provider": payload.provider}

@app.get("/projects/{project}/runtime/events")
def runtime_events(
    project: str,
    limit: int = Query(default=50, ge=1, le=100),
    before_id: int | None = Query(default=None, ge=1),
    category: str | None = Query(default=None, max_length=40),
    severity: str | None = Query(default=None, max_length=20),
    actor: str = Depends(admin),
):
    project_owned_by(project, actor)
    clauses = ["project=?"]
    values: list[object] = [project]
    if before_id is not None:
        clauses.append("id<?")
        values.append(before_id)
    if category:
        clauses.append("category=?")
        values.append(category)
    if severity:
        clauses.append("severity=?")
        values.append(severity)
    values.append(limit)
    items = query(
        f"""SELECT id,project AS project_id,event_id,event_type,ts,source,category,severity,message,details,rule,finding_id
            FROM runtime_events WHERE {' AND '.join(clauses)}
            ORDER BY id DESC LIMIT ?""",
        tuple(values),
    )
    project_state = query(
        """SELECT runtime_status,runtime_last_event_at,runtime_last_heartbeat_at,
                  runtime_connection_attempt_at,created_at
           FROM projects WHERE id=?""",
        (project,),
    )[0]
    if runtime_status_is_stale(
        project_state["runtime_status"],
        project_state["runtime_last_heartbeat_at"],
        project_state["runtime_connection_attempt_at"],
        project_state["created_at"],
    ):
        project_state["runtime_status"] = "disconnected"
        now = time.time()
        query(
            "UPDATE projects SET runtime_status='disconnected',connection_status='disconnected' WHERE id=?",
            (project,),
        )
        query(
            "UPDATE agents SET status='disconnected',disconnected_at=? "
            "WHERE project=? AND status='connected'",
            (now, project),
        )
    total_events = query(
        "SELECT COUNT(*) AS count FROM runtime_events WHERE project=?",
        (project,),
    )[0]["count"]
    return {
        "events": items,
        "next_before_id": items[-1]["id"] if len(items) == limit else None,
        "total_events": total_events,
        "runtime_status": project_state["runtime_status"],
        "heartbeat_confirmed": project_state["runtime_last_heartbeat_at"] is not None,
        "last_heartbeat_at": project_state["runtime_last_heartbeat_at"],
        "log_events_received": project_state["runtime_last_event_at"] is not None,
        "last_event_at": project_state["runtime_last_event_at"],
    }

@app.post("/projects/{project}/runtime/findings/{finding_id}/status")
def update_runtime_finding_status(
    project: str,
    finding_id: int,
    payload: RuntimeFindingStatusInput,
    actor: str = Depends(admin),
):
    project_owned_by(project, actor)
    rows = query(
        "SELECT id,status FROM runtime_findings WHERE id=? AND project=?",
        (finding_id, project),
    )
    if not rows:
        raise HTTPException(404, "Runtime finding not found")
    query(
        "UPDATE runtime_findings SET status=?,updated_at=? WHERE id=? AND project=?",
        (payload.status, time.time(), finding_id, project),
    )
    log(project, f"Runtime finding {finding_id} marked {payload.status} by {actor}")
    return {"ok": True, "finding_id": finding_id, "status": payload.status}

def scan_project_source(project: str, target: Path):
    now = time.time()
    query(
        "UPDATE source_connections SET last_scan_status='running',error_message='',updated_at=? WHERE project=?",
        (now, project),
    )
    try:
        source = query(
            """SELECT provider,repository,branch,source_path,credential_ciphertext
               FROM source_connections WHERE project=?""",
            (project,),
        )
        if source and source[0]["provider"] == "github":
            credential = decrypt_token(source[0]["credential_ciphertext"])
            revision = github_revision(
                credential,
                source[0]["repository"],
                source[0]["branch"],
            )
            updated_target = extract_repository(
                credential, source[0]["repository"], source[0]["branch"]
            )
            previous = Path(source[0]["source_path"]).resolve()
            query(
                """UPDATE source_connections SET source_path=?,source_revision=?,status='connected',updated_at=?
                   WHERE project=?""",
                (str(updated_target), revision, time.time(), project),
            )
            target = updated_target
            if valid_source_path(previous) and previous.parent == source_root():
                shutil.rmtree(previous)
        elif source and source[0]["provider"] == "local":
            revision = local_revision(target)
            query(
                "UPDATE source_connections SET source_revision=? WHERE project=?",
                (revision, project),
            )
        investigate(project, target)
        query(
            """UPDATE source_connections SET last_scan_at=?,last_scan_status='passed',
               status='connected',error_message=''
               WHERE project=?""",
            (time.time(), project),
        )
    except SourceConnectionError as exc:
        query(
            """UPDATE source_connections SET status='error',last_scan_status='failed',
               error_message=?,updated_at=?
               WHERE project=?""",
            (str(exc)[:500], time.time(), project),
        )
        raise
    except Exception as exc:
        query(
            """UPDATE source_connections SET status='error',last_scan_status='failed',
               error_message=?,updated_at=?
               WHERE project=?""",
            (f"Source scan failed ({type(exc).__name__}).", time.time(), project),
        )
        raise

@app.post("/projects/{project}/source/github/repositories")
def list_github_repositories(project: str, payload: GitHubCredentialInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    try:
        result = github_repositories(payload.github_token)
    except SourceConnectionError as exc:
        raise HTTPException(401 if "denied access" in str(exc).lower() else 502, str(exc)) from None
    return {"repositories": result}

@app.post("/projects/{project}/source/github/branches")
def list_github_branches(project: str, payload: GitHubSourceInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    try:
        result = github_branches(payload.github_token, payload.repository)
    except SourceConnectionError as exc:
        raise HTTPException(401 if "denied access" in str(exc).lower() else 502, str(exc)) from None
    return {"branches": result}

@app.post("/projects/{project}/source/github")
def connect_github_source(project: str, payload: GitHubSourceInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    now = time.time()
    query(
        """INSERT INTO source_connections(
               project,provider,repository,branch,status,updated_at
           ) VALUES(?,?,?,?,?,?)
           ON CONFLICT(project) DO UPDATE SET provider='github',repository=excluded.repository,
               branch=excluded.branch,status='connecting',error_message='',updated_at=excluded.updated_at""",
        (project, "github", payload.repository, payload.branch, "connecting", now),
    )
    extracted = None
    try:
        choices = github_repositories(payload.github_token)
        if not any(item["full_name"] == payload.repository for item in choices):
            raise SourceConnectionError("That repository is not available to this GitHub credential.")
        if payload.branch not in github_branches(payload.github_token, payload.repository):
            raise SourceConnectionError("That branch is not available in the selected repository.")
        revision = github_revision(payload.github_token, payload.repository, payload.branch)
        extracted = extract_repository(payload.github_token, payload.repository, payload.branch)
        ciphertext = encrypt_token(payload.github_token)
    except SourceConnectionError as exc:
        failed_status = "authentication_failed" if "credential" in str(exc).lower() or "denied" in str(exc).lower() else "error"
        query(
            "UPDATE source_connections SET status=?,error_message=?,updated_at=? WHERE project=?",
            (failed_status, str(exc), time.time(), project),
        )
        raise HTTPException(401 if failed_status == "authentication_failed" else 502, str(exc)) from None
    old = query(
        "SELECT source_path,provider FROM source_connections WHERE project=?",
        (project,),
    )
    query(
        """UPDATE source_connections SET provider='github',repository=?,branch=?,source_path=?,
               source_revision=?,credential_ciphertext=?,status='connected',error_message='',updated_at=?
           WHERE project=?""",
        (payload.repository, payload.branch, str(extracted), revision,
         ciphertext, time.time(), project),
    )
    query("UPDATE projects SET target_path=? WHERE id=?", (f"unavailable:{project}", project))
    if old and old[0]["provider"] == "github":
        old_path = Path(old[0]["source_path"]).resolve()
        if valid_source_path(old_path) and old_path.parent == source_root():
            shutil.rmtree(old_path)
    log(project, f"GitHub source connected: {payload.repository}@{payload.branch}")
    return {"ok": True, "source_status": "connected", "repository": payload.repository, "branch": payload.branch}

@app.post("/projects/{project}/source/local")
def connect_local_source(project: str, payload: LocalSourceInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    target = validate_target_path(payload.source_path)
    now = time.time()
    prior = query("SELECT provider,source_path FROM source_connections WHERE project=?", (project,))
    revision = local_revision(target)
    query(
        """INSERT INTO source_connections(
               project,provider,repository,branch,source_path,status,source_revision,updated_at
           ) VALUES(?,?,?,?,?,?,?,?)
           ON CONFLICT(project) DO UPDATE SET provider='local',repository='',branch='',
               source_path=excluded.source_path,status='connected',credential_ciphertext='',
              source_revision=excluded.source_revision,
               error_message='',updated_at=excluded.updated_at""",
        (project, "local", "", "", str(target), "connected", revision, now),
    )
    query("UPDATE projects SET target_path=? WHERE id=?", (str(target), project))
    if prior and prior[0]["provider"] == "github":
        old_path = Path(prior[0]["source_path"]).resolve()
        if valid_source_path(old_path) and old_path.parent == source_root():
            shutil.rmtree(old_path)
    log(project, "Local source folder connected")
    return {"ok": True, "source_status": "connected", "provider": "local"}

@app.post("/projects/{project}/source/rescan", status_code=202)
def rescan_source(project: str, tasks: BackgroundTasks, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    source = query(
        "SELECT status,source_path FROM source_connections WHERE project=?",
        (project,),
    )
    if not source or source[0]["status"] != "connected":
        raise HTTPException(409, "Connect a source folder or GitHub repository before scanning.")
    target = project_target(project)
    query(
        "UPDATE source_connections SET status='connecting',error_message='',updated_at=? WHERE project=?",
        (time.time(), project),
    )
    tasks.add_task(scan_project_source, project, target)
    log(project, f"Source scan requested by {actor}")
    return {"ok": True, "status": "queued"}

@app.post("/projects/{project}/source/disconnect")
def disconnect_source(project: str, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    prior = query(
        "SELECT provider,source_path FROM source_connections WHERE project=?",
        (project,),
    )
    if prior and prior[0]["provider"] == "github":
        old_path = Path(prior[0]["source_path"]).resolve()
        if valid_source_path(old_path) and old_path.parent == source_root():
            shutil.rmtree(old_path)
    query(
        """UPDATE source_connections SET status='disconnected',credential_ciphertext='',
               source_path='',error_message='',updated_at=? WHERE project=?""",
        (time.time(), project),
    )
    query("UPDATE projects SET target_path=? WHERE id=?", (f"unavailable:{project}", project))
    log(project, f"Source connection disconnected by {actor}")
    return {"ok": True, "source_status": "disconnected"}

@app.post("/projects/{project}/scan", status_code=202)
def start_scan(project: str, tasks: BackgroundTasks, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    target = project_target(project)
    log(project, f"Source scan requested by {actor}")
    tasks.add_task(investigate, project, target)
    return {"ok": True, "status": "queued"}

@app.get("/projects/{project}/state", dependencies=[Depends(admin)])
def state(project: str, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise HTTPException(404, "Project not found")
    events = query("SELECT * FROM events WHERE project=? ORDER BY id DESC LIMIT 100", (project,))
    observed = {
        row["rule"]: row["count"] for row in query(
            "SELECT rule,COUNT(*) AS count FROM events WHERE project=? AND rule IS NOT NULL AND ts>? GROUP BY rule",
            (project, time.time() - 7 * 86400))
    }
    runtime_findings = query(
        """SELECT id,project,title,severity,confidence,analysis_type,rule,route,event_ids,
                  first_seen,last_seen,observation_count,explanation,remediation,status,
                  simulated,scenario_id
           FROM runtime_findings WHERE project=? ORDER BY last_seen DESC,id DESC""",
        (project,),
    )
    for finding in runtime_findings:
        event_ids = json.loads(finding["event_ids"])
        finding["event_ids"] = event_ids
        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            finding["events"] = query(
                f"""SELECT id,event_id,event_type,ts,source,category,severity,message,details,rule
                    FROM runtime_events WHERE project=? AND id IN ({placeholders})
                    ORDER BY ts,id""",
                (project, *event_ids),
            )
        else:
            finding["events"] = []
    return {
        "events": [{**json.loads(e["data"]), "id": e["id"], "ts": e["ts"], "rule": e["rule"],
                    "advice": describe(e["rule"]) if e["rule"] else None} for e in events],
        "runtime_findings": runtime_findings,
        "findings": [enrich(row, observed) for row in query(
            """SELECT id,ts,file,line,line_end,message,status,diff,logs,original,patched,
                      decision_by,decision_at,applied_at,application_status,severity,category,
                      repair_status,validation_status,docker_status,semgrep_status,detection_source,
                      error_stage,error_message,retryable,confidence,finding_status,
                      rule_id,evidence,root_cause,impact,recommended_fix,security_property,
                      repair_explanation,remaining_risks,fingerprint,attack_scenario,test_steps,
                      source_revision
               FROM findings WHERE project=? ORDER BY id DESC""",
            (project,),
        )],
        "proposals": query(
            """SELECT id,finding_id,attempt,ts,original,diff,patched,explanation,
                      remaining_risks,validation_status,docker_status,semgrep_status
               FROM repair_proposals WHERE project=? ORDER BY id DESC""",
            (project,),
        ),
        "attempts": query(
            """SELECT id,finding_id,ts,stage,result,summary,details,retryable,retry_after_at
               FROM workflow_attempts WHERE project=? ORDER BY id DESC""",
            (project,),
        ),
        "timeline": query("SELECT * FROM timeline WHERE project=? ORDER BY id DESC LIMIT 100", (project,)),
    }


def one_finding(project: str, fid: int):
    rows = query("SELECT * FROM findings WHERE id=? AND project=?", (fid, project))
    if not rows:
        raise HTTPException(404, "Security issue not found")
    return rows[0]

@app.post("/projects/{project}/findings/{fid}/analyze")
def analyze_finding(project: str, fid: int, actor: str = Depends(admin)):
    ai_workflow_disabled()

@app.post("/projects/{project}/findings/{fid}/ignore")
def ignore_finding(project: str, fid: int, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    one_finding(project, fid)
    if not transition_finding(project, fid, "detected", "ignored", decision_by=actor, decision_at=time.time()):
        raise HTTPException(409, "Only an open issue without a pending fix can be dismissed.")
    log(project, f"Issue {fid} marked as not a problem by {actor}")
    return {"ok": True}

@app.post("/projects/{project}/findings/{fid}/reopen")
def reopen_finding(project: str, fid: int, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    finding = one_finding(project, fid)
    if finding["status"] not in {"ignored", "rejected"}:
        raise HTTPException(409, "This issue cannot be reopened.")
    try:
        transition_finding(project, fid, finding["status"], "detected", application_status="not_requested")
    except sqlite3.IntegrityError:
        raise HTTPException(409, "A newer scan already lists this issue.") from None
    log(project, f"Issue {fid} reopened by {actor}")
    return {"ok": True}

@app.delete("/projects/{project}")
def delete_project(project: str, actor: str = Depends(admin)):
    """Forgets a project and its history. Source files are never touched."""
    project_owned_by(project, actor)
    if project == "demo":
        raise HTTPException(409, "The sample project cannot be removed.")
    for table in ("events", "runtime_events", "runtime_findings", "findings", "timeline",
                  "workflow_attempts", "repair_proposals", "agents", "connection_tokens"):
        query(f"DELETE FROM {table} WHERE project=?", (project,))
    query("DELETE FROM projects WHERE id=?", (project,))
    return {"ok": True}

@app.post("/projects/{project}/findings/{fid}/repair", status_code=202)
def retry_finding_repair(
    project: str,
    fid: int,
    tasks: BackgroundTasks,
    actor: str = Depends(admin),
):
    ai_workflow_disabled()

@app.post("/projects/{project}/findings/{fid}/approve")
def approve(project: str, fid: int, actor: str = Depends(admin)):
    ai_workflow_disabled()

    record_attempt(
        project,
        fid,
        "approval",
        "approved",
        "You approved this fix. Phoenix is applying it now.",
        f"Approved by {actor} at {decision_at:.3f}.",
    )
    rows = query("SELECT * FROM findings WHERE id=? AND project=?", (fid, project))
    finding = rows[0]

    def application_failure(summary, details, retryable=False, status="failed"):
        transition_finding(
            project,
            fid,
            "applying",
            status,
            application_status=status,
            error_stage="patch_application",
            error_message=summary,
            retryable=int(retryable),
            finding_status="unverified",
        )
        record_attempt(
            project,
            fid,
            "patch_application",
            status,
            summary,
            details,
            retryable,
        )

    try:
        path = target_file(finding["file"], project)
    except HTTPException as exc:
        application_failure(
            "Phoenix could not safely reach the target file.",
            str(exc.detail),
        )
        raise exc
    if not finding["patched"] or not finding["base_sha"] or not finding["original"]:
        application_failure(
            "This fix is incomplete and cannot be applied.",
            "The saved proposal is missing its source, checksum, or replacement.",
        )
        raise HTTPException(409, "This fix is incomplete and cannot be applied.")

    try:
        original_bytes = path.read_bytes()
    except OSError as exc:
        application_failure(
            "Phoenix could not read the target file, so nothing was applied.",
            f"{type(exc).__name__}: {exc}",
            retryable=True,
        )
        raise HTTPException(500, "Phoenix could not read the target file.") from None
    try:
        original_text = original_bytes.decode("utf-8")
    except UnicodeDecodeError:
        application_failure(
            "Phoenix could not safely read this file format.",
            "The target file is not valid UTF-8.",
        )
        raise HTTPException(409, "Phoenix could not safely read this file format.") from None
    if sha(original_text) != finding["base_sha"]:
        application_failure(
            "The source file changed after this fix was tested. Nothing was applied.",
            "The current file checksum does not match the saved proposal.",
        )
        raise HTTPException(409, "The source file changed after this fix was tested.") from None
    if original_text != finding["original"]:
        application_failure(
            "The source file no longer matches the version used to make this fix.",
            "Saved original source differs from the current target.",
        )
        raise HTTPException(409, "The source file changed after this fix was tested.") from None

    mode = stat.S_IMODE(path.stat().st_mode)
    backup_root = BACKUP_ROOT.resolve()
    target = project_target(project)
    if backup_root == target or backup_root.is_relative_to(target):
        application_failure(
            "Phoenix could not create a safe backup location.",
            "The backup directory is inside the local target.",
        )
        raise HTTPException(500, "Phoenix could not create a safe backup location.")
    backup = (backup_root / str(fid) / finding["file"]).resolve()
    if backup.exists():  # an earlier attempt: keep it and write alongside
        backup = (backup_root / f"{fid}-{time.time_ns()}" / finding["file"]).resolve()
    if not backup.is_relative_to(backup_root):
        application_failure(
            "Phoenix could not create a safe backup location.",
            "The resolved backup path is outside the configured backup directory.",
        )
        raise HTTPException(400, "Phoenix could not create a safe backup location.")

    try:
        write_backup(backup, original_bytes)
        if sha(path.read_text(encoding="utf-8")) != finding["base_sha"]:
            application_failure(
                "The source file changed during approval. Nothing was applied.",
                "The file checksum changed after the backup was written.",
            )
            raise HTTPException(409, "The source file changed during approval.")
        atomic_write(path, finding["patched"].encode("utf-8"), mode)
    except HTTPException:
        raise
    except OSError as exc:
        try:
            current_bytes = path.read_bytes()
        except OSError:
            current_bytes = None
        if current_bytes != original_bytes and backup.is_file():
            try:
                atomic_write(path, backup.read_bytes(), mode)
            except OSError:
                pass
        try:
            restored = path.read_bytes() == original_bytes
        except OSError:
            restored = False
        status = "rolled_back" if restored and current_bytes != original_bytes else "failed"
        summary = (
            "Phoenix could not apply the fix. The original file was restored."
            if status == "rolled_back"
            else "Phoenix could not apply the fix or confirm the original file was restored."
        )
        application_failure(summary, f"{type(exc).__name__}: {exc}", status=status)
        raise HTTPException(500, summary) from None

    applied_at = time.time()
    transition_finding(
        project, fid, "applying", "applied",
        applied_at=applied_at, application_status="applied",
        error_stage=None, error_message=None, retryable=0,
    )
    record_attempt(
        project,
        fid,
        "patch_application",
        "applied",
        "The approved fix was applied. Phoenix saved a backup first.",
        f"Applied atomically at {applied_at:.3f}; backup: {backup}.",
    )

    try:
        verification = verify_stages(
            finding["patched"], finding["file"], target,
            finding.get("rule_id"), finding.get("category"),
        )
    except Exception as exc:
        verification = VerificationReport(
            StageResult(
                "failed",
                f"Phoenix could not finish the safe tests ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
            StageResult(
                "failed",
                f"Phoenix could not finish the security rescan ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
        )

    if verification.docker.passed:
        record_attempt(
            project, fid, "docker_verification", "passed",
            "Safe tests passed in Docker.", verification.docker.details,
        )
    else:
        record_attempt(
            project, fid, "docker_verification", "failed",
            "Safe tests did not pass.", verification.docker.details,
            verification.docker.retryable,
        )
    if verification.semgrep.passed:
        record_attempt(
            project, fid, "semgrep_rescan", "passed",
            "No matching security issues remain in the test copy.",
            verification.semgrep.details,
        )
    else:
        record_attempt(
            project, fid, "semgrep_rescan", "failed",
            "The security rescan did not confirm the fix.",
            verification.semgrep.details,
            verification.semgrep.retryable,
        )

    try:
        live_findings = scan(target)
        matching = [
            item for item in live_findings
            if item["file"] == finding["file"]
            and (not finding.get("rule_id") or item["rule_id"] == finding["rule_id"])
        ]
        live_semgrep = StageResult(
            "failed" if matching else "passed",
            "The security issue is still present in the project."
            if matching
            else "The updated project no longer has this security issue.",
        )
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        live_semgrep = StageResult(
            "failed",
            f"Phoenix could not rescan the updated project ({type(exc).__name__}: {str(exc)[:500]}).",
            retryable=isinstance(exc, subprocess.TimeoutExpired),
        )
    record_attempt(
        project,
        fid,
        "semgrep_rescan",
        live_semgrep.result,
        "The updated project no longer has this security issue."
        if live_semgrep.passed
        else "Phoenix could not confirm that the security issue is gone.",
        live_semgrep.details,
        live_semgrep.retryable,
    )
    verification_report = (
        verification.text
        + f"\nUpdated project rescan: {'PASS' if live_semgrep.passed else 'FAIL'}\n"
        + live_semgrep.details
    )
    verified = verification.passed and live_semgrep.passed
    if verified:
        transition_finding(
            project, fid, "applied", "verified",
            application_status="verified", docker_status="passed",
            semgrep_status="passed", logs=verification_report,
            error_stage=None, error_message=None, retryable=0,
            finding_status="verified_fixed",
        )
        record_attempt(
            project,
            fid,
            "patch_application",
            "verified",
            "The fix is applied and all checks passed.",
            "The approved change passed Docker tests and the project security rescan.",
        )
        return {
            "ok": True,
            "status": "verified",
            "message": "The fix was applied and all checks passed.",
            "verification": verification_report,
        }

    try:
        backup_bytes = backup.read_bytes()
        atomic_write(path, backup_bytes, mode)
    except OSError:
        pass
    try:
        restored = hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(original_bytes).digest()
    except OSError:
        restored = False
    if restored:
        failed_stage = (
            "docker_verification" if not verification.docker.passed
            else "semgrep_rescan"
        )
        failed_result = (
            verification.docker if failed_stage == "docker_verification"
            else live_semgrep if not live_semgrep.passed
            else verification.semgrep
        )
        transition_finding(
            project,
            fid,
            "applied",
            "rolled_back",
            application_status="rolled_back",
            docker_status=verification.docker.result,
            semgrep_status="failed" if not verification.semgrep.passed or not live_semgrep.passed else "passed",
            logs=verification_report,
            error_stage=failed_stage,
            error_message=failed_result.details[:1000],
            retryable=int(failed_result.retryable),
            finding_status="verification_failed",
        )
        record_attempt(
            project,
            fid,
            "patch_application",
            "rolled_back",
            "The fix did not pass its final checks. Phoenix restored the original file.",
            "Rollback was confirmed using the saved backup.",
        )
        raise HTTPException(
            422,
            detail={
                "status": "rolled_back",
                "message": "The fix did not pass its final checks. The original file was restored.",
                "verification": verification_report,
            },
        )
    transition_finding(
        project,
        fid,
        "applied",
        "failed",
        application_status="failed",
        docker_status=verification.docker.result,
        semgrep_status="failed" if not verification.semgrep.passed or not live_semgrep.passed else "passed",
        logs=verification_report,
        error_stage="patch_application",
        error_message="Phoenix could not confirm that the original file was restored.",
        retryable=0,
        finding_status="unverified",
    )
    record_attempt(
        project,
        fid,
        "patch_application",
        "failed",
        "Checks failed and Phoenix could not confirm the original file was restored.",
        "Stop using the changed file and restore it from the saved backup before continuing.",
    )
    raise HTTPException(
        500,
        detail={
            "status": "failed",
            "message": "Phoenix could not confirm that the original file was restored.",
            "verification": verification_report,
        },
    )

@app.post("/projects/{project}/findings/{fid}/reject")
def reject(project: str, fid: int, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    decision_at = time.time()
    if not transition_finding(
        project, fid, "awaiting_approval", "rejected",
        decision_by=actor, decision_at=decision_at, application_status="rejected",
    ):
        rows = query("SELECT id FROM findings WHERE id=? AND project=?", (fid, project))
        if not rows:
            raise HTTPException(404, "Finding not found")
        raise HTTPException(409, "Finding is not awaiting approval")
    log(project, f"Patch rejected by {actor} at {decision_at:.3f} for finding {fid}")
    return {"ok": True, "status": "rejected"}

@app.post("/projects/{project}/findings/{fid}/retest")
def retest(project: str, fid: int, actor: str = Depends(admin)):
    """Re-tests a saved proposal in a temporary copy without applying it."""
    project_owned_by(project, actor)
    rows = query(
        "SELECT file,patched,status,rule_id,category FROM findings WHERE id=? AND project=?",
        (fid, project),
    )
    if not rows:
        raise HTTPException(404, "Security issue not found")
    if not rows[0]["patched"]:
        raise HTTPException(409, "There is no saved fix to test yet.")
    target = project_target(project)
    try:
        report = verify_stages(
            rows[0]["patched"],
            rows[0]["file"],
            target,
            rows[0]["rule_id"],
            rows[0]["category"],
        )
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        report = VerificationReport(
            StageResult(
                "failed",
                f"Phoenix could not finish the safe tests ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
            StageResult(
                "failed",
                f"Phoenix could not finish the security rescan ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
        )
    for stage, result, summary in (
        ("docker_verification", report.docker, "Safe tests passed in Docker."),
        ("semgrep_rescan", report.semgrep, "No matching security issues remain."),
    ):
        record_attempt(
            project,
            fid,
            stage,
            result.result,
            summary if result.passed else f"{summary} Phoenix needs another look.",
            f"Requested by {actor}.\n{result.details}",
            result.retryable,
        )
    failed_stage = (
        "docker_verification" if not report.docker.passed else "semgrep_rescan"
    )
    failed_result = report.docker if failed_stage == "docker_verification" else report.semgrep
    if report.passed and rows[0]["status"] in {"detected", "failed", "rolled_back"}:
        transition_finding(
            project,
            fid,
            rows[0]["status"],
            "awaiting_approval",
            application_status="awaiting_approval",
            docker_status="passed",
            semgrep_status="passed",
            logs=report.text,
            error_stage=None,
            error_message=None,
            retryable=0,
        )
        record_attempt(
            project,
            fid,
            "approval",
            "waiting",
            "The fix passed its checks and is waiting for your approval.",
            "Phoenix has not changed the target file. Your approval is still required.",
        )
    else:
        query(
            """UPDATE findings SET docker_status=?,semgrep_status=?,logs=?,
                   error_stage=?,error_message=?,retryable=?
               WHERE id=? AND project=?""",
            (
                report.docker.result,
                report.semgrep.result,
                report.text,
                None if report.passed else failed_stage,
                None if report.passed else failed_result.details[:1000],
                0 if report.passed else int(failed_result.retryable),
                fid,
                project,
            ),
        )
    return {
        "passed": report.passed,
        "docker": report.docker.result,
        "semgrep": report.semgrep.result,
        "message": "Both checks passed." if report.passed else "One or more checks did not pass.",
        "logs": report.text,
    }
