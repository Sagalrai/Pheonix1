"""Deterministic detection rules. No LLM involved."""
import re
from urllib.parse import unquote

# name -> (pattern, what it means, what to do, severity)
SIGNATURES = {
    "SQL injection": (
        re.compile(r"'\s*(or|and)\s+[^=]*=|'\s*(--|#|/\*)|\bunion\b.+\bselect\b|;\s*drop\s+table|\bsleep\s*\(", re.I),
        "A sign-in field contained database syntax.",
        "Check that every query uses placeholders. Review the SQL injection issues.", "high"),
    "Script injection (XSS)": (
        re.compile(r"<\s*(script|img|svg|iframe)\b|javascript:|\bon(error|load)\s*=", re.I),
        "Someone submitted HTML or script where a name was expected.",
        "Make sure user text is never rendered as HTML.", "high"),
    "Path traversal": (
        re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I),
        "The input tried to reach files outside the app folder.",
        "Check any code that builds file paths from requests.", "high"),
    "Command injection": (
        re.compile(r"(;|\|\||&&|\|)\s*(cat|ls|id|whoami|curl|wget|bash|sh|powershell)\b|\$\(|`", re.I),
        "The input looked like a shell command.",
        "Make sure requests never reach a shell.", "high"),
    "NoSQL injection": (
        re.compile(r"\$(ne|gt|lt|where|regex)\b", re.I),
        "The input contained database query operators.",
        "Require plain strings and reject objects in sign-in fields.", "medium"),
    "Internal address probe": (
        re.compile(r"https?://(127\.|localhost|169\.254\.|10\.|192\.168\.)", re.I),
        "The input pointed at an internal network address.",
        "Check any feature that fetches a user-supplied URL.", "medium"),
}

BEHAVIOUR = {
    "Password guessing": (
        "Several failed sign-ins for the same account within a minute.",
        "Add a rate limit or temporary lockout, and ask for a second factor.", "medium"),
    "Password spraying": (
        "One address failed to sign in to several different accounts within a minute.",
        "Rate limit by address and block it if it continues.", "high"),
    "Access control violation": (
        "Someone requested a page or action they are not allowed to use.",
        "Confirm every protected route checks the user's role on the server.", "medium"),
}


def analyze(username: str):
    text = unquote(username)
    return next((name for name, spec in SIGNATURES.items() if spec[0].search(text)), None)


def analyze_failures(event: dict, recent: list):
    """`recent` holds earlier events from the last minute. Fires once when a threshold is crossed."""
    failed = [e for e in recent if e.get("status") == 401]
    same_user = sum(e.get("username") == event["username"] for e in failed)
    if same_user == 4:
        return "Password guessing"
    names = {e.get("username") for e in failed if e.get("ip") == event["ip"]}
    if len(names) == 4 and event["username"] not in names:
        return "Password spraying"
    return None


def describe(rule: str):
    if rule in SIGNATURES:
        _, meaning, action, severity = SIGNATURES[rule]
    else:
        meaning, action, severity = BEHAVIOUR.get(rule, ("Unusual request.", "Review the event.", "low"))
    return {"meaning": meaning, "action": action, "severity": severity}
