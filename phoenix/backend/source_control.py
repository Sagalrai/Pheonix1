import io
import json
import os
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import subprocess
from pathlib import Path, PurePosixPath

from cryptography.fernet import Fernet, InvalidToken

GITHUB_API = "https://api.github.com"
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 150 * 1024 * 1024
MAX_FILES = 12000
EXCLUDED_NAMES = {".git", "node_modules", ".next", "vendor", "dist", "build", "coverage"}


class SourceConnectionError(RuntimeError):
    pass


class _GitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        old_host = urllib.parse.urlparse(request.full_url).hostname
        parsed = urllib.parse.urlparse(new_url)
        if parsed.scheme != "https" or parsed.hostname not in {"api.github.com", "codeload.github.com"}:
            raise SourceConnectionError("GitHub returned an unexpected source download location.")
        forwarded_headers = dict(request.headers)
        if parsed.hostname != old_host:
            forwarded_headers = {
                key: value for key, value in forwarded_headers.items()
                if key.lower() != "authorization"
            }
        return urllib.request.Request(new_url, headers=forwarded_headers, method="GET")


def _fernet() -> Fernet:
    key = os.getenv("PHOENIX_CREDENTIAL_ENCRYPTION_KEY", "").strip()
    if not key:
        raise SourceConnectionError("GitHub credential encryption is not configured.")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise SourceConnectionError("GitHub credential encryption key is invalid.") from None


def encrypt_token(token: str) -> str:
    return _fernet().encrypt(token.encode("utf-8")).decode("ascii")


def decrypt_token(ciphertext: str) -> str:
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, ValueError):
        raise SourceConnectionError("Saved GitHub credential cannot be decrypted.") from None


def _api(path: str, token: str, *, accept: str = "application/vnd.github+json"):
    request = urllib.request.Request(
        f"{GITHUB_API}{path}",
        headers={
            "accept": accept,
            "authorization": f"Bearer {token}",
            "x-github-api-version": "2022-11-28",
            "user-agent": "Phoenix-Security",
        },
    )
    try:
        opener = urllib.request.build_opener(_GitHubRedirect())
        with opener.open(request, timeout=20) as response:
            data = response.read(2 * 1024 * 1024 + 1)
            if len(data) > 2 * 1024 * 1024:
                raise SourceConnectionError("GitHub response is too large.")
            return response.status, response.headers, data
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status in {401, 403}:
            raise SourceConnectionError("GitHub denied access. Check the token's read-only repository access.") from None
        if status == 404:
            raise SourceConnectionError("GitHub repository or branch was not found or is not accessible.") from None
        raise SourceConnectionError(f"GitHub request failed (HTTP {status}).") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise SourceConnectionError("Phoenix could not reach GitHub. Try again later.") from None


def repositories(token: str):
    result = []
    for page in range(1, 11):
        _, headers, raw = _api(
            f"/user/repos?per_page=100&page={page}&sort=updated&affiliation=owner,collaborator,organization_member",
            token,
        )
        scopes = {scope.strip().lower() for scope in (headers.get("X-OAuth-Scopes", "") or "").split(",") if scope.strip()}
        writable_scopes = {"repo", "public_repo", "workflow", "admin:repo_hook", "write:packages", "delete:packages"}
        if scopes & writable_scopes:
            raise SourceConnectionError("Use a read-only GitHub credential limited to repository contents and metadata.")
        try:
            rows = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise SourceConnectionError("GitHub returned an unreadable repository list.") from None
        if not isinstance(rows, list):
            raise SourceConnectionError("GitHub returned an unreadable repository list.")
        result.extend(
            {
                "full_name": row["full_name"],
                "private": bool(row.get("private")),
                "default_branch": row.get("default_branch", "main"),
                "html_url": row.get("html_url", ""),
            }
            for row in rows
            if isinstance(row, dict) and isinstance(row.get("full_name"), str)
        )
        if len(rows) < 100:
            break
    return result


def branches(token: str, repository: str):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise SourceConnectionError("Choose a valid GitHub repository.")
    path = "/repos/" + urllib.parse.quote(repository, safe="/") + "/branches?per_page=100"
    _, _, raw = _api(path, token)
    try:
        rows = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise SourceConnectionError("GitHub returned an unreadable branch list.") from None
    return [row["name"] for row in rows if isinstance(row, dict) and isinstance(row.get("name"), str)]


def _archive(token: str, repository: str, branch: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise SourceConnectionError("Choose a valid GitHub repository.")
    if not branch or len(branch) > 200 or branch.startswith("-"):
        raise SourceConnectionError("Choose a valid branch.")
    ref = urllib.parse.quote(branch, safe="")
    path = "/repos/" + urllib.parse.quote(repository, safe="/") + "/zipball/" + ref
    request = urllib.request.Request(
        f"{GITHUB_API}{path}",
        headers={
            "authorization": f"Bearer {token}",
            "accept": "application/vnd.github+json",
            "user-agent": "Phoenix-Security",
        },
    )
    try:
        opener = urllib.request.build_opener(_GitHubRedirect())
        with opener.open(request, timeout=30) as response:
            final = urllib.parse.urlparse(response.geturl())
            if final.scheme != "https" or final.hostname not in {"api.github.com", "codeload.github.com"}:
                raise SourceConnectionError("GitHub returned an unexpected source download location.")
            archive = response.read(MAX_ARCHIVE_BYTES + 1)
            if len(archive) > MAX_ARCHIVE_BYTES:
                raise SourceConnectionError("Repository archive exceeds the 50 MB limit.")
            return archive
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status in {401, 403}:
            raise SourceConnectionError("GitHub denied repository download access.") from None
        if status == 404:
            raise SourceConnectionError("GitHub repository or branch was not found or is not accessible.") from None
        raise SourceConnectionError(f"GitHub source download failed (HTTP {status}).") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise SourceConnectionError("Phoenix could not download the repository. Try again later.") from None


def extract_repository(token: str, repository: str, branch: str) -> Path:
    archive = _archive(token, repository, branch)
    root = Path(os.getenv("PHOENIX_SOURCE_ROOT", Path.home() / ".local/share/phoenix/sources")).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)
    project_dir = root / uuid.uuid4().hex
    temporary = Path(tempfile.mkdtemp(prefix=".phoenix-source-", dir=root))
    unpacked = 0
    count = 0
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            for entry in zipped.infolist():
                path = PurePosixPath(entry.filename)
                parts = path.parts
                if len(parts) < 2 or path.is_absolute() or ".." in parts:
                    continue
                relative = Path(*parts[1:])
                if any(part in EXCLUDED_NAMES or part.startswith(".env") for part in relative.parts):
                    continue
                if relative.name.lower().endswith((".pem", ".key", ".p12", ".pfx")):
                    continue
                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode) or entry.is_dir():
                    continue
                count += 1
                unpacked += entry.file_size
                if count > MAX_FILES or unpacked > MAX_UNPACKED_BYTES:
                    raise SourceConnectionError("Repository is too large to safely scan.")
                target = temporary / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zipped.read(entry))
        if count == 0:
            raise SourceConnectionError("Repository archive did not contain source files.")
        os.chmod(temporary, 0o700)
        temporary.replace(project_dir)
        return project_dir
    except zipfile.BadZipFile:
        raise SourceConnectionError("GitHub returned an invalid source archive.") from None
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)


def source_root() -> Path:
    return Path(os.getenv("PHOENIX_SOURCE_ROOT", Path.home() / ".local/share/phoenix/sources")).expanduser().resolve()


def local_revision(path: Path) -> str:
    try:
        resolved = path.resolve(strict=True)
        git_dir = resolved / ".git"
        if not git_dir.exists():
            return ""
        result = subprocess.run(
            ["git", "-C", str(resolved), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        revision = result.stdout.strip()
        return revision if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{7,64}", revision) else ""
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return ""


def github_revision(token: str, repository: str, branch: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        return ""
    if not branch or len(branch) > 200:
        return ""
    path = (
        "/repos/"
        + urllib.parse.quote(repository, safe="/")
        + "/commits/"
        + urllib.parse.quote(branch, safe="")
    )
    try:
        _, _, raw = _api(path, token)
        row = json.loads(raw)
        revision = row.get("sha", "") if isinstance(row, dict) else ""
        return revision if re.fullmatch(r"[0-9a-f]{7,64}", revision) else ""
    except (SourceConnectionError, json.JSONDecodeError, UnicodeDecodeError):
        return ""


def valid_source_path(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return False
    return resolved.is_relative_to(source_root()) and resolved.is_dir()
