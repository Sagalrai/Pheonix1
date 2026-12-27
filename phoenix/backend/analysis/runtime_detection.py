"""Correlates runtime telemetry into durable, explainable security findings."""
import json
import math
import re
import time
from urllib.parse import unquote

from database.models import query
from monitoring.log_analyzer import analyze

WINDOW_SECONDS = 15 * 60
ERROR_WINDOW_SECONDS = 5 * 60
BASELINE_DAYS = 14
MAX_CORRELATION_EVENTS = 500

RULES = {
    "brute-force": {
        "rule": "Repeated authentication failures",
        "title": "Repeated authentication failures",
        "threshold": 4,
        "severity": "high",
        "explanation": "Phoenix noticed failed-login activity against this account.",
        "remediation": "Apply per-account and per-source rate limits, temporary lockouts, and multifactor authentication.",
    },
    "sql-injection": {
        "rule": "SQL injection indicators",
        "title": "Database-input indicators",
        "threshold": 2,
        "severity": "high",
        "explanation": "Phoenix identified a database-input indicator affecting this endpoint.",
        "remediation": "Use parameterized queries, validate input types, and avoid constructing SQL from user-controlled text.",
    },
    "xss": {
        "rule": "Cross-site scripting indicators",
        "title": "Cross-site scripting indicators",
        "threshold": 2,
        "severity": "high",
        "explanation": "Phoenix noticed a markup or output-encoding indicator affecting this endpoint.",
        "remediation": "Treat user input as text, encode output for its rendering context, and deploy a restrictive Content Security Policy.",
    },
    "path-traversal": {
        "rule": "Path traversal indicators",
        "title": "Path traversal indicators",
        "threshold": 2,
        "severity": "high",
        "explanation": "Phoenix noticed a path-boundary indicator on this endpoint.",
        "remediation": "Normalize and constrain file paths to an approved directory, and reject traversal segments.",
    },
    "api-abuse": {
        "rule": "Unusual API request frequency",
        "title": "Unusual API request frequency",
        "threshold": 3,
        "severity": "medium",
        "explanation": "Phoenix received an API request-frequency anomaly indicator.",
        "remediation": "Set per-route and per-identity quotas, apply burst limits, and alert on sustained threshold violations.",
    },
    "idor-bola": {
        "rule": "Repeated authorization failures",
        "title": "IDOR/BOLA authorization failures",
        "threshold": 2,
        "severity": "high",
        "explanation": "Phoenix noticed an authorization-failure indicator involving a protected resource.",
        "remediation": "Enforce object-level authorization on every request using the authenticated principal and resource ownership.",
    },
    "privilege-escalation": {
        "rule": "Privilege escalation indicators",
        "title": "Privilege escalation indicators",
        "threshold": 2,
        "severity": "high",
        "explanation": "Phoenix observed a denied attempt to cross a privileged role boundary.",
        "remediation": "Authorize privileged actions server-side, deny by default, and audit role changes.",
    },
    "suspicious-upload": {
        "rule": "Suspicious file upload metadata",
        "title": "Suspicious file upload metadata",
        "threshold": 2,
        "severity": "medium",
        "explanation": "Phoenix observed a file-upload validation anomaly.",
        "remediation": "Allowlist file types, validate content and size, rename stored files, and keep uploads outside executable paths.",
    },
    "traffic-anomaly": {
        "rule": "Unusual traffic pattern",
        "title": "Unusual traffic pattern",
        "threshold": 3,
        "severity": "medium",
        "explanation": "Phoenix received an unusual traffic-pattern indicator.",
        "remediation": "Baseline normal request rates, alert on deviations, and validate upstream rate-limiting and capacity controls.",
    },
}

EVENT_RULES = {
    "failed_login": "brute-force",
    "login_failure": "brute-force",
    "database_input_indicator": "sql-injection",
    "input_validation_indicator": "xss",
    "path_access_indicator": "path-traversal",
    "request_frequency_anomaly": "api-abuse",
    "authorization_violation": "idor-bola",
    "privilege_change_anomaly": "privilege-escalation",
    "upload_validation_anomaly": "suspicious-upload",
    "traffic_pattern_anomaly": "traffic-anomaly",
}


def _metadata(event):
    try:
        value = json.loads(event["details"])
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _signal(event):
    details = _metadata(event)
    scenario = str(details.get("scenario_id", "")).lower()
    event_type = str(details.get("event_type", "")).lower()
    if scenario in RULES:
        return scenario
    status = details.get("status")
    if event_type == "admin_login" and isinstance(status, int) and status >= 400:
        return "brute-force"
    if (
        event["category"] == "authentication_failure"
        and isinstance(status, int)
        and status in {401, 403}
        and "login" in str(details.get("path", "")).lower()
    ):
        return "brute-force"
    if event_type in EVENT_RULES:
        return EVENT_RULES[event_type]
    indicator = analyze(unquote(f"{event['message']} {event['details']}"))
    if indicator == "SQL injection":
        return "sql-injection"
    if indicator == "Script injection (XSS)":
        return "xss"
    if indicator == "Path traversal":
        return "path-traversal"
    return None


def _same_group(current, candidate, signal):
    current_meta = _metadata(current)
    candidate_meta = _metadata(candidate)
    simulated = current_meta.get("is_simulated") is True
    if simulated:
        return (
            candidate_meta.get("is_simulated") is True
            and candidate_meta.get("scenario_id") == current_meta.get("scenario_id")
            and candidate_meta.get("simulation_id") == current_meta.get("simulation_id")
            and _signal(candidate) == signal
        )
    current_route = current_meta.get("affected_route") or current_meta.get("path") or ""
    candidate_route = candidate_meta.get("affected_route") or candidate_meta.get("path") or ""
    current_source = current_meta.get("simulated_source") or current["source"]
    candidate_source = candidate_meta.get("simulated_source") or candidate["source"]
    return (
        _signal(candidate) == signal
        and candidate_route == current_route
        and candidate_source == current_source
    )


def _correlated_events(event):
    rows = query(
        """SELECT id,project,ts,event_id,event_type,source,category,severity,message,details,rule
           FROM runtime_events
           WHERE project=? AND ts>=?
           ORDER BY id DESC LIMIT ?""",
        (event["project"], event["ts"] - WINDOW_SECONDS, MAX_CORRELATION_EVENTS),
    )
    return [row for row in rows if _same_group(event, row, _signal(event))]


def _route_for(events):
    routes = sorted({
        str(_metadata(event).get("affected_route") or _metadata(event).get("path") or "")
        for event in events
        if _metadata(event).get("affected_route") or _metadata(event).get("path")
    })
    if not routes:
        return ""
    return routes[0] if len(routes) == 1 else ", ".join(routes[:5])


def _is_simulated(event):
    details = _metadata(event)
    return details.get("is_simulated") is True or (
        "simulator" in event["source"].lower()
        and event["message"].lstrip().startswith("[SIMULATED]")
    )


def _baseline(event, now, *, categories=(), event_types=()):
    """Return a statistical burst assessment only when the retained history is sufficient."""
    route = _route_for([event])
    if not route:
        return None
    start = now - BASELINE_DAYS * 86400
    predicates = ["project=?", "ts>=?", "ts<?"]
    values = [event["project"], start, now - ERROR_WINDOW_SECONDS]
    if categories:
        predicates.append(f"category IN ({','.join('?' for _ in categories)})")
        values.extend(categories)
    if event_types:
        predicates.append(f"event_type IN ({','.join('?' for _ in event_types)})")
        values.extend(event_types)
    history = query(
        f"""SELECT ts,details FROM runtime_events
            WHERE {' AND '.join(predicates)}
            ORDER BY ts DESC LIMIT 5000""",
        tuple(values),
    )
    counts = {}
    days = set()
    for row in history:
        metadata = _metadata(row)
        if (metadata.get("affected_route") or metadata.get("path") or "") != route:
            continue
        bucket = int(row["ts"] // ERROR_WINDOW_SECONDS)
        counts[bucket] = counts.get(bucket, 0) + 1
        days.add(time.strftime("%Y-%m-%d", time.gmtime(row["ts"])))
    if len(days) < 5 or sum(counts.values()) < 30:
        return None
    total_buckets = max(1, int((now - start) // ERROR_WINDOW_SECONDS))
    count_sum = sum(counts.values())
    mean = count_sum / total_buckets
    variance = max(0.0, sum(value * value for value in counts.values()) / total_buckets - mean * mean)
    threshold = max(5, math.ceil(mean + 3 * math.sqrt(variance)))
    recent_predicates = ["project=?", "ts>=?"]
    recent_values = [event["project"], now - ERROR_WINDOW_SECONDS]
    if categories:
        recent_predicates.append(f"category IN ({','.join('?' for _ in categories)})")
        recent_values.extend(categories)
    if event_types:
        recent_predicates.append(f"event_type IN ({','.join('?' for _ in event_types)})")
        recent_values.extend(event_types)
    recent = query(
        f"""SELECT ts,details FROM runtime_events
            WHERE {' AND '.join(recent_predicates)}""",
        tuple(recent_values),
    )
    recent_count = sum(
        1 for row in recent
        if (_metadata(row).get("affected_route") or _metadata(row).get("path") or "") == route
    )
    if recent_count < threshold:
        return None
    return {"count": recent_count, "threshold": threshold, "mean": mean}


def _error_burst(event):
    if event["category"] not in {"api_error", "server_error", "database_error"}:
        return None
    recent = query(
        """SELECT id,project,ts,event_id,event_type,source,category,severity,message,details,rule
           FROM runtime_events
           WHERE project=? AND ts>=? AND category IN ('api_error','server_error','database_error')
           ORDER BY id DESC LIMIT 500""",
        (event["project"], event["ts"] - ERROR_WINDOW_SECONDS),
    )
    route = _route_for([event])
    matching = [
        row for row in recent
        if (_metadata(row).get("affected_route") or _metadata(row).get("path") or "") == route
    ]
    if len(matching) < 5:
        return None
    statistical = _baseline(
        event,
        event["ts"],
        categories=("api_error", "server_error", "database_error"),
    )
    if statistical:
        explanation = (
            "Phoenix detected an unusual increase in API errors compared with normal activity: "
            f"{statistical['count']} errors in five minutes versus an established baseline "
            f"(threshold {statistical['threshold']})."
        )
        analysis_type = "statistical_anomaly"
        confidence = "high"
    else:
        explanation = (
            "Phoenix observed repeated error responses on this route within five minutes. "
            "This is a heuristic alert; there is not enough historical data to establish a statistical anomaly."
        )
        analysis_type = "heuristic"
        confidence = "medium"
    return {
        "signal": "error-burst",
        "events": matching,
        "rule": "Unusual increase in API errors",
        "title": "Unusual increase in API errors",
        "severity": "medium",
        "explanation": explanation,
        "remediation": "Inspect the affected route and recent server changes; address recurring errors and alert on sustained deviations.",
        "analysis_type": analysis_type,
        "confidence": confidence,
        "route": route,
        "simulated": any(_is_simulated(row) for row in matching),
        "scenario_id": "",
    }


def _request_burst(event):
    if event["event_type"] not in {"http_request", "api_request"}:
        return None
    route = _route_for([event])
    if not route:
        return None
    recent = query(
        """SELECT id,project,ts,event_id,event_type,source,category,severity,message,details,rule
           FROM runtime_events
           WHERE project=? AND ts>=? AND event_type IN ('http_request','api_request')
           ORDER BY id DESC LIMIT 1000""",
        (event["project"], event["ts"] - ERROR_WINDOW_SECONDS),
    )
    matching = [
        row for row in recent
        if (_metadata(row).get("affected_route") or _metadata(row).get("path") or "") == route
    ]
    statistical = _baseline(
        event,
        event["ts"],
        event_types=("http_request", "api_request"),
    )
    threshold = statistical["threshold"] if statistical else 20
    if len(matching) < threshold:
        return None
    if statistical:
        explanation = (
            "Phoenix detected an unusual increase in API requests compared with normal activity: "
            f"{len(matching)} requests in five minutes versus an established baseline "
            f"(threshold {threshold})."
        )
        analysis_type = "statistical_anomaly"
        confidence = "high"
    else:
        explanation = (
            "Phoenix observed a concentrated burst of API requests on this route. "
            "This is a heuristic alert; there is not enough historical data to establish a statistical anomaly."
        )
        analysis_type = "heuristic"
        confidence = "medium"
    return {
        "signal": "request-burst",
        "events": matching,
        "rule": "Unusual API request frequency",
        "title": "Unusual API request frequency",
        "severity": "medium",
        "explanation": explanation,
        "remediation": "Set per-route and per-identity quotas, apply burst limits, and alert on sustained threshold violations.",
        "analysis_type": analysis_type,
        "confidence": confidence,
        "route": route,
        "simulated": any(_is_simulated(row) for row in matching),
        "scenario_id": "",
    }


def _persist(project, fingerprint, rule, title, severity, confidence, analysis_type,
             route, events, explanation, remediation, simulated, scenario_id,
             category="Security Indicator", classification="Potential Threat",
             description=""):
    event_ids = sorted({row["id"] for row in events})
    timestamps = [row["ts"] for row in events]
    now = max(timestamps)
    ids_json = json.dumps(event_ids)
    existing = query(
        "SELECT id,event_ids FROM runtime_findings WHERE project=? AND fingerprint=?",
        (project, fingerprint),
    )
    created = not existing
    if existing:
        finding_id = existing[0]["id"]
        current_ids = set(json.loads(existing[0]["event_ids"]))
        event_ids = sorted(current_ids | set(event_ids))
        query(
            """UPDATE runtime_findings SET title=?,severity=?,confidence=?,analysis_type=?,
                   route=?,event_ids=?,first_seen=MIN(first_seen,?),last_seen=MAX(last_seen,?),
                   observation_count=?,explanation=?,remediation=?,simulated=?,
                   scenario_id=?,category=?,classification=?,description=?,
                   status=CASE WHEN status IN ('resolved','accepted_risk','false_positive')
                       THEN 'open' ELSE status END,updated_at=?
               WHERE id=? AND project=?""",
            (
                title, severity, confidence, analysis_type, route, json.dumps(event_ids),
                min(timestamps), max(timestamps), len(event_ids), explanation, remediation,
                int(simulated), scenario_id, category, classification, description,
                now, finding_id, project,
            ),
        )
    else:
        finding_id = query(
            """INSERT INTO runtime_findings(
                   project,fingerprint,title,severity,confidence,analysis_type,rule,route,
                   event_ids,first_seen,last_seen,observation_count,explanation,remediation,
                   status,simulated,scenario_id,category,classification,description,created_at,updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?,?,?,?,?,?,?)""",
            (
                project, fingerprint, title, severity, confidence, analysis_type, rule,
                route, ids_json, min(timestamps), max(timestamps), len(event_ids),
                explanation, remediation, int(simulated), scenario_id, category,
                classification, description, now, now,
            ),
        )
    placeholders = ",".join("?" for _ in event_ids)
    query(
        f"""UPDATE runtime_events
            SET rule=?,finding_id=?,classification=?,detection_status='finding_associated'
            WHERE id IN ({placeholders}) AND project=?""",
        (rule, finding_id, classification, *event_ids, project),
    )
    return finding_id, len(event_ids), created


def analyze_runtime_event(project, event_id):
    """Evaluate one stored event and return persisted finding details when a rule matches."""
    rows = query(
        """SELECT id,project,ts,event_id,event_type,source,category,severity,message,details,rule
           FROM runtime_events WHERE id=? AND project=?""",
        (event_id, project),
    )
    if not rows:
        return None
    event = rows[0]
    for alert in (_request_burst(event), _error_burst(event)):
        if alert:
            group_key = f"{project}:{alert['signal']}:{alert['route']}"
            finding_id, count, created = _persist(
                project, group_key, alert["rule"], alert["title"],
                alert["severity"], alert["confidence"], alert["analysis_type"],
                alert["route"], alert["events"], alert["explanation"],
                alert["remediation"], alert["simulated"], alert["scenario_id"],
                category="Unusual Activity",
                classification="Unusual Activity",
                description=alert["explanation"],
            )
            return {
                "finding_id": finding_id,
                "rule": alert["rule"],
                "observation_count": count,
                "created": created,
                "category": "Unusual Activity",
                "classification": "Unusual Activity",
                "confidence": alert["confidence"],
                "severity": alert["severity"],
                "explanation": alert["explanation"],
            }

    signal = _signal(event)
    if not signal:
        return None
    spec = RULES[signal]
    events = _correlated_events(event)
    details = _metadata(event)
    scenario_id = str(details.get("scenario_id", ""))
    simulated = any(_is_simulated(row) for row in events)
    if signal == "brute-force" and not simulated and len(events) < spec["threshold"]:
        return None
    if simulated:
        fingerprint = f"{project}:simulated:{scenario_id or event['source']}"
        explanation = f"{spec['explanation']} These are explicitly labeled simulated observations, not confirmed attacks."
    else:
        route = _route_for(events)
        source = details.get("simulated_source") or event["source"]
        fingerprint = f"{project}:{spec['rule']}:{route}:{source}"
        explanation = spec["explanation"]
    route = _route_for(events)
    confidence = "high" if len(events) >= spec["threshold"] else "medium" if len(events) >= 2 else "low"
    classification = "Potential Threat"
    category = {
        "sql-injection": "SQL Injection",
        "xss": "Cross-Site Scripting",
        "path-traversal": "Path Traversal",
        "brute-force": "Authentication",
        "idor-bola": "Broken Access Control",
        "privilege-escalation": "Privilege Escalation",
        "suspicious-upload": "Suspicious Upload",
        "api-abuse": "Unusual API Activity",
        "traffic-anomaly": "Unusual Traffic",
    }.get(signal, "Security Indicator")
    finding_id, count, created = _persist(
        project, fingerprint, spec["rule"], spec["title"], spec["severity"],
        confidence, "heuristic", route, events, explanation, spec["remediation"],
        simulated, scenario_id, category, classification, explanation,
    )
    return {
        "finding_id": finding_id,
        "rule": spec["rule"],
        "observation_count": count,
        "created": created,
        "category": category,
        "classification": classification,
        "confidence": confidence,
        "severity": spec["severity"],
        "explanation": explanation,
    }
