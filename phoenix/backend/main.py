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
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from analysis.findings import investigate, retry_repair
from analysis.playbook import enrich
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
app.add_middleware(CORSMiddleware, allow_origins=[os.getenv("DASHBOARD_ORIGIN", "http://localhost:3001")],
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
    if request.url.path.startswith("/agent/") or request.url.path.startswith("/events"):
        now = time.time()
        source = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
        key = (source, request.url.path)
        recent = [stamp for stamp in RATE_WINDOWS[key] if now - stamp < 60]
        if len(recent) >= 60:
            return JSONResponse({"detail": "Too many requests"}, status_code=429)
        recent.append(now)
        RATE_WINDOWS[key] = recent
    return await call_next(request)

app.include_router(router)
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

def admin(x_admin_key: str = Header("")):
    if not secrets.compare_digest(x_admin_key.encode(), os.environ["PHOENIX_ADMIN_KEY"].encode()):
        raise HTTPException(401, "Invalid admin key")
    return os.getenv("PHOENIX_ADMIN_ID", "admin")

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

@app.get("/projects", dependencies=[Depends(admin)])
def projects(actor: str = Depends(admin)):
    result = []
    for row in query(
        """SELECT id,name,target_path,created_at,gemini_enabled,website_url,
                  owner_id,connection_status,last_heartbeat_at
           FROM projects ORDER BY created_at,id"""
    ):
        if row["owner_id"] != actor:
            continue
        status = row["connection_status"]
        heartbeat = row["last_heartbeat_at"]
        if status == "connected" and heartbeat and time.time() - heartbeat > 180:
            status = "disconnected"
            query(
                "UPDATE projects SET connection_status='disconnected' WHERE id=?",
                (row["id"],),
            )
        if status == "active":
            status = "pending"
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
            "connection_status": status,
            "last_heartbeat_at": row["last_heartbeat_at"],
            "gemini_enabled": bool(row["gemini_enabled"]),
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
             int(payload.allow_gemini), website_url, actor, "pending"),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "A project with that target already exists") from None
    issued = generate_project_token()
    query(
        """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
           VALUES(?,?,?,?,?)""",
        (identifier, issued.token_hash, issued.prefix, "active", time.time()),
    )
    log(identifier, f"Website project registered by {actor}")
    return {
        "id": identifier,
        "name": name,
        "target_name": target.name if target else "",
        "available": bool(target),
        "website_url": website_url,
        "connection_status": "pending",
        "gemini_enabled": payload.allow_gemini,
        "finding_count": 0,
        "event_count": 0,
        "connection_token": issued.plaintext,
        "token_prefix": issued.prefix,
    }

@app.post("/projects/{project}/gemini")
def set_project_gemini(project: str, payload: ProjectGeminiInput, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise HTTPException(404, "Project not found")
    query(
        "UPDATE projects SET gemini_enabled=? WHERE id=?",
        (int(payload.allow_gemini), project),
    )
    log(
        project,
        f"Gemini repair {'enabled' if payload.allow_gemini else 'disabled'} by {actor}",
    )
    return {"ok": True, "gemini_enabled": payload.allow_gemini}

@app.post("/projects/{project}/connection/rotate")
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
        "UPDATE projects SET connection_status='pending',last_heartbeat_at=NULL WHERE id=?",
        (project,),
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
def disconnect_connection(project: str, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    now = time.time()
    query(
        "UPDATE connection_tokens SET status='revoked',revoked_at=? WHERE project=? AND status='active'",
        (now, project),
    )
    query(
        "UPDATE projects SET connection_status='revoked' WHERE id=?",
        (project,),
    )
    query(
        "UPDATE agents SET status='disconnected',disconnected_at=? WHERE project=?",
        (now, project),
    )
    log(project, f"Website connection revoked by {actor}")
    return {"ok": True, "connection_status": "revoked"}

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
    return {
        "events": [{**json.loads(e["data"]), "id": e["id"], "ts": e["ts"], "rule": e["rule"],
                    "advice": describe(e["rule"]) if e["rule"] else None} for e in events],
        "findings": [enrich(row, observed) for row in query(
            """SELECT id,ts,file,line,line_end,message,status,diff,logs,original,patched,
                      decision_by,decision_at,applied_at,application_status,severity,category,
                      repair_status,validation_status,docker_status,semgrep_status,
                      error_stage,error_message,retryable,confidence,finding_status,
                      rule_id,evidence,root_cause,impact,recommended_fix,security_property,
                      repair_explanation,remaining_risks,fingerprint,attack_scenario,test_steps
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
    """Asks Gemini how this issue could be attacked. Changes no code."""
    project_owned_by(project, actor)
    finding = one_finding(project, fid)
    if not query("SELECT id FROM projects WHERE id=? AND gemini_enabled=1", (project,)):
        raise HTTPException(409, "Turn on AI help for this project first.")
    path = target_file(finding["file"], project)
    try:
        result = assess(path, finding)
    except GeminiRequestError as exc:
        raise HTTPException(502, str(exc)) from None
    except (OSError, UnicodeDecodeError):
        raise HTTPException(409, "Phoenix could not read that file.") from None
    query(
        """UPDATE findings SET finding_status=CASE WHEN status='detected' THEN ? ELSE finding_status END,
               confidence=?,root_cause=?,impact=?,recommended_fix=?,attack_scenario=?,test_steps=?
           WHERE id=? AND project=?""",
        (result["assessment"].lower().replace(" ", "_"), result["confidence"], result["root_cause"],
         result["impact"], result["smallest_fix"], result.get("attack_scenario", ""),
         result.get("test_steps", ""), fid, project),
    )
    log(project, f"AI attack review requested by {actor} for issue {fid}")
    return {"ok": True}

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
    for table in ("events", "findings", "timeline", "workflow_attempts", "repair_proposals",
                  "agents", "connection_tokens"):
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
    project_owned_by(project, actor)
    rows = query(
        """SELECT f.id,f.status,f.repair_status,p.gemini_enabled
           FROM findings f JOIN projects p ON p.id=f.project
           WHERE f.id=? AND f.project=?""",
        (fid, project),
    )
    if not rows:
        raise HTTPException(404, "Security issue not found")
    finding = rows[0]
    if not finding["gemini_enabled"]:
        raise HTTPException(409, "Turn on Gemini for this project before asking for a fix.")
    if finding["status"] != "detected" or finding["repair_status"] != "failed":
        raise HTTPException(409, "This security issue is not ready for another fix suggestion.")
    latest = query(
        """SELECT stage,result,retryable,retry_after_at FROM workflow_attempts
           WHERE project=? AND finding_id=? ORDER BY id DESC LIMIT 1""",
        (project, fid),
    )
    if not latest or not latest[0]["retryable"]:
        raise HTTPException(409, "Phoenix cannot retry this step. Review its details first.")
    if latest[0]["stage"] not in {"repair_generation", "patch_validation"}:
        raise HTTPException(409, "This step cannot be retried as a new fix suggestion.")
    retry_after_at = latest[0]["retry_after_at"]
    if retry_after_at and retry_after_at > time.time():
        wait_seconds = int(retry_after_at - time.time() + 0.999)
        raise HTTPException(
            429,
            f"Gemini asked Phoenix to wait {wait_seconds} more seconds before trying again.",
            headers={"Retry-After": str(wait_seconds)},
        )
    target = project_target(project)
    if not transition_finding(
        project,
        fid,
        "detected",
        "repairing",
        repair_status="generating",
        error_stage=None,
        error_message=None,
        retryable=0,
    ):
        raise HTTPException(409, "This security issue is already being handled.")
    record_attempt(
        project,
        fid,
        "repair_generation",
        "queued",
        f"{actor} asked Phoenix to try a new fix suggestion.",
        "Phoenix will keep the existing security issue and add the new attempt to its history.",
    )
    tasks.add_task(retry_repair, project, target, fid)
    return {"ok": True, "status": "queued", "message": "Phoenix is trying again."}

@app.post("/projects/{project}/findings/{fid}/approve")
def approve(project: str, fid: int, actor: str = Depends(admin)):
    project_owned_by(project, actor)
    decision_at = time.time()
    if not transition_finding(
        project, fid, "awaiting_approval", "applying",
        decision_by=actor, decision_at=decision_at, application_status="applying",
    ):
        rows = query("SELECT status FROM findings WHERE id=? AND project=?", (fid, project))
        if not rows:
            raise HTTPException(404, "Security issue not found")
        record_attempt(
            project,
            fid,
            "approval",
            "failed",
            "This fix is not waiting for your approval.",
            f"Current issue status: {rows[0]['status']}.",
        )
        raise HTTPException(409, "This fix is not waiting for your approval.")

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
