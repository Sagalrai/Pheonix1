import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class IssuedToken:
    plaintext: str
    token_hash: str
    prefix: str


def generate_project_token() -> IssuedToken:
    plaintext = "phx_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(plaintext.encode("ascii")).hexdigest()
    return IssuedToken(plaintext, digest, plaintext[:12])


def hash_project_token(plaintext: str) -> str:
    if not isinstance(plaintext, str):
        raise ValueError("Connection token must be text")
    stripped = plaintext.strip()
    if len(stripped) > 512:
        raise ValueError("Connection token is too long")
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()
