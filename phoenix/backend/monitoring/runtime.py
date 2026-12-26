import re
from pydantic import BaseModel, Field

SECRET_PATTERNS = (
    re.compile(r"(?i)\b(authorization\s*[:=]\s*bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/-]+=*"),
    re.compile(
        r"""(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|cookie)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,\s;]+)"""
    ),
    re.compile(r"(?i)(set-cookie\s*:\s*)[^;\r\n]+"),
    re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)(\bhttps?://)[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
)

CATEGORIES = {
    "application_log",
    "api_error",
    "server_error",
    "database_error",
    "authentication_failure",
    "health",
    "security",
}
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def redact(text: str) -> str:
    value = text[:4000]
    for pattern in SECRET_PATTERNS:
        value = pattern.sub(
            lambda match: f"{match.group(1) if match.lastindex else ''}[REDACTED]",
            value,
        )
    return value


class RuntimeEvent(BaseModel):
    category: str = Field(pattern="^(application_log|api_error|server_error|database_error|authentication_failure|health|security)$")
    severity: str = Field(default="info", pattern="^(info|low|medium|high|critical)$")
    event_type: str = Field(
        default="application",
        pattern="^(http_request|api_request|page_visit|product_view|product_search|cart_add|cart_remove|checkout_view|checkout|login_success|login_failure|admin_login|admin_action|application_error|security_event|demo_activity|application)$",
    )
    event_id: str = Field(default="", pattern="^$|^[a-f0-9-]{36}$")
    message: str = Field(min_length=1, max_length=4000)
    details: str = Field(default="", max_length=12000)
    source: str = Field(default="application", min_length=1, max_length=100)
