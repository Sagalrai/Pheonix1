"""Truthful inventory of the deterministic detectors currently shipped by Phoenix."""
import re
from pathlib import Path

from monitoring.log_analyzer import BEHAVIOUR, SIGNATURES

RULES_PATH = Path(__file__).with_name("rules.yml")
EVENT_DETECTORS = {
    "Access control violation",
    "Repeated authentication failures",
    "SQL injection indicators",
    "Cross-site scripting indicators",
    "Path traversal indicators",
    "Unusual API request frequency",
    "Repeated authorization failures",
    "Privilege escalation indicators",
    "Suspicious file upload metadata",
    "Unusual traffic pattern",
    "Unusual increase in API errors",
}

CATALOG = [
    {
        "category": "SQL injection",
        "rules": ["phoenix.sql-injection", "phoenix.sql-string-building"],
        "runtime": ["SQL injection", "SQL injection indicators"],
        "confidence": "medium",
        "limits": "Source rules and runtime input signatures cover known patterns, not every unsafe query.",
        "recommendation": "Use parameterized queries and review data flow to every database sink.",
    },
    {
        "category": "Cross-site scripting",
        "rules": ["phoenix.xss-html-sink"],
        "runtime": ["Script injection (XSS)", "Cross-site scripting indicators"],
        "confidence": "medium",
        "limits": "Detects selected HTML/script indicators and sinks; does not prove browser exploitability.",
        "recommendation": "Use context-aware output encoding and safe framework rendering.",
    },
    {
        "category": "Command injection",
        "rules": ["phoenix.command-injection"],
        "runtime": ["Command injection"],
        "confidence": "medium",
        "limits": "Detects selected shell APIs and input signatures only.",
        "recommendation": "Avoid shell interpretation and validate arguments against a strict allowlist.",
    },
    {
        "category": "Path traversal",
        "rules": ["phoenix.path-traversal"],
        "runtime": ["Path traversal", "Path traversal indicators"],
        "confidence": "medium",
        "limits": "Source rule flags tainted file operations; runtime checks recognize selected path markers.",
        "recommendation": "Resolve paths and enforce containment within the intended directory.",
    },
    {
        "category": "SSRF",
        "rules": ["phoenix.ssrf"],
        "runtime": ["Internal address probe"],
        "confidence": "medium",
        "limits": "Source rule and runtime input signatures do not validate DNS resolution or network egress.",
        "recommendation": "Allow only trusted destinations and verify resolved addresses before connecting.",
    },
    {
        "category": "Insecure deserialization",
        "rules": ["phoenix.insecure-deserialization"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Flags selected unsafe deserializer calls; input reachability is not established.",
        "recommendation": "Use data-only formats and validate deserialized structure.",
    },
    {
        "category": "File upload validation weaknesses",
        "rules": ["phoenix.unrestricted-upload"],
        "runtime": ["Suspicious file upload metadata"],
        "confidence": "low",
        "limits": "Runtime upload signals are reported validation indicators; Phoenix does not inspect actual uploaded files.",
        "recommendation": "Enforce size/type limits and store uploads outside executable paths.",
    },
    {
        "category": "Brute-force login detection",
        "rules": [],
        "runtime": ["Password guessing", "Password spraying", "Repeated authentication failures"],
        "confidence": "medium",
        "limits": "Fixed thresholds operate on received login events; no configurable policy or missing-stream inference.",
        "recommendation": "Tune account/IP thresholds and verify the application's rate limits independently.",
    },
    {
        "category": "Broken authentication",
        "rules": ["phoenix.hardcoded-password-check", "phoenix.jwt-none"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Recognizes selected source patterns, not the full authentication lifecycle.",
        "recommendation": "Use established authentication libraries and securely verify password hashes and token signatures.",
    },
    {
        "category": "Session management weaknesses",
        "rules": ["phoenix.unprotected-session-cookie"],
        "runtime": [],
        "confidence": "low",
        "limits": "Cookie rule is heuristic and does not assess session lifecycle or rotation.",
        "recommendation": "Set Secure, HttpOnly, and appropriate SameSite attributes; rotate sessions after privilege changes.",
    },
    {
        "category": "IDOR",
        "rules": ["phoenix.possible-idor"],
        "runtime": ["Repeated authorization failures"],
        "confidence": "low",
        "limits": "Runtime authorization denials are indicators; Phoenix cannot determine whether a denied request was an IDOR attempt.",
        "recommendation": "Authorize every object access against the authenticated principal.",
    },
    {
        "category": "Broken access control",
        "rules": ["phoenix.possible-idor"],
        "runtime": ["Access control violation", "Repeated authorization failures"],
        "confidence": "low",
        "limits": "Runtime signal depends on the application reporting access_denied; static lookup is heuristic.",
        "recommendation": "Enforce authorization on every server-side route and object operation.",
    },
    {
        "category": "Privilege escalation indicators",
        "rules": [],
        "runtime": ["Privilege escalation indicators"],
        "confidence": "medium",
        "limits": "Uses reported role-boundary denial telemetry and does not prove a privilege change occurred.",
        "recommendation": "Authorize privileged actions server-side, deny by default, and audit role changes.",
    },
    {
        "category": "Missing rate limits",
        "rules": ["phoenix.route-without-rate-limit"],
        "runtime": ["Unusual API request frequency", "Unusual traffic pattern"],
        "confidence": "medium",
        "limits": "Route declarations are heuristic; runtime bursts do not prove whether rate limits are configured or effective.",
        "recommendation": "Set per-route and per-identity quotas, apply burst limits, and alert on sustained threshold violations.",
    },
    {
        "category": "API authorization weaknesses",
        "rules": [],
        "runtime": ["Repeated authorization failures"],
        "confidence": "low",
        "limits": "Reported authorization denials do not establish whether endpoint authorization coverage is complete.",
        "recommendation": "Enforce authorization on every server-side route and object operation.",
    },
    {
        "category": "Mass assignment",
        "rules": ["phoenix.mass-assignment"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Detects selected direct request-object assignments; indirect assignments may not be visible.",
        "recommendation": "Copy only explicitly allowed fields after validating types and authorization.",
    },
    {
        "category": "Sensitive data exposure",
        "rules": ["phoenix.sensitive-response-field"],
        "runtime": [],
        "confidence": "low",
        "limits": "Heuristic response-field matching only; data classification and access context are not known.",
        "recommendation": "Return only required fields and keep secrets out of responses and logs.",
    },
    {
        "category": "Security misconfiguration",
        "rules": ["phoenix.wildcard-cors", "phoenix.tls-disabled"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Checks selected source patterns, not deployed configuration.",
        "recommendation": "Review deployed security settings and restrict trusted origins and TLS behavior.",
    },
    {
        "category": "Exposed secrets",
        "rules": ["phoenix.hardcoded-secret"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Credential-like source patterns only; false positives and unrecognized formats are possible.",
        "recommendation": "Move credentials to a secret store and rotate any exposed values.",
    },
    {
        "category": "Insecure CORS",
        "rules": ["phoenix.wildcard-cors"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Detects a wildcard configuration pattern in supported source files.",
        "recommendation": "Allow only trusted origins and avoid credentialed wildcard access.",
    },
    {
        "category": "Missing security headers",
        "rules": ["phoenix.disabled-content-security-policy"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Detects an explicitly disabled Content Security Policy; it does not inspect deployed response headers.",
        "recommendation": "Configure a restrictive Content Security Policy and verify deployed response headers.",
    },
    {
        "category": "Vulnerable dependencies",
        "rules": ["phoenix.unsafe-serializer-dependency"],
        "runtime": [],
        "confidence": "medium",
        "limits": "Detects one known unsafe serializer import; no general advisory database or lockfile audit is implemented.",
        "recommendation": "Remove unsafe deserialization dependencies and review lockfiles with an advisory database.",
    },
    {
        "category": "Improper error handling",
        "rules": ["phoenix.improper-error-response"],
        "runtime": ["Unusual increase in API errors"],
        "confidence": "medium",
        "limits": "The source rule catches direct exception-message responses; error bursts are heuristics or statistical deviations.",
        "recommendation": "Inspect the affected route and recent server changes; address recurring errors and alert on sustained deviations.",
    },
    {
        "category": "Weak input validation",
        "rules": ["phoenix.weak-input-validation"],
        "runtime": [],
        "confidence": "low",
        "limits": "Numeric parsing without a visible range check is a heuristic and may be validated elsewhere.",
        "recommendation": "Validate type, finiteness, range, and business constraints before using untrusted values.",
    },
    {
        "category": "Business logic vulnerabilities",
        "rules": [],
        "runtime": [],
        "confidence": "none",
        "limits": "No business-flow model or detector is implemented.",
        "recommendation": "Not assessed by Phoenix.",
    },
]


def _available_rules():
    try:
        content = RULES_PATH.read_text()
    except OSError as exc:
        raise RuntimeError(f"Unable to read Phoenix source rules: {exc}") from exc
    return set(re.findall(r"^\s*- id: (phoenix\.[\w.-]+)\s*$", content, re.MULTILINE))


def get_coverage():
    available_rules = _available_rules()
    runtime_names = set(SIGNATURES) | set(BEHAVIOUR) | EVENT_DETECTORS
    result = []
    for item in CATALOG:
        rules = [rule for rule in item["rules"] if rule in available_rules]
        runtime = [name for name in item["runtime"] if name in runtime_names]
        detectors = [
            {"name": rule, "method": "Static source analysis", "confidence": item["confidence"]}
            for rule in rules
        ] + [
            {
                "name": name,
                "method": "Authentication monitoring" if name in BEHAVIOUR else "Runtime event analysis",
                "confidence": item["confidence"],
            }
            for name in runtime
        ]
        result.append({
            "category": item["category"],
            "status": "partial" if detectors else "unsupported",
            "confidence": item["confidence"] if detectors else "none",
            "detectors": detectors,
            "limits": item["limits"],
            "recommendation": item["recommendation"],
        })
    return result
