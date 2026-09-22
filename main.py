import asyncio
import hashlib
import os
import re
from datetime import datetime, timedelta, timezone

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from supabase import create_client

load_dotenv()

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
RESEND_API_KEY = os.environ.get("RESEND_API_KEY")
ALERT_FROM_EMAIL = os.environ.get("ALERT_FROM_EMAIL", "alerts@resend.dev")

supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)

app = FastAPI(title="Net Composure Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def log_activity(project_id: str, endpoint: str):
    """Every authenticated request logs itself here. This is what makes a
    project show as 'connected' on the dashboard — no manual scan, no URL,
    just real traffic proving the key is actually in use somewhere."""
    try:
        supabase.table("api_activity").insert(
            {"project_id": project_id, "endpoint": endpoint}
        ).execute()
    except Exception:
        pass  # never let logging break the actual request


def get_project_for_key(api_key: str, endpoint: str = "unknown") -> str:
    result = (
        supabase.table("api_keys")
        .select("project_id, revoked")
        .eq("key", api_key)
        .limit(1)
        .execute()
    )

    if not result.data:
        raise HTTPException(status_code=401, detail="Invalid API key.")

    row = result.data[0]
    if row["revoked"]:
        raise HTTPException(status_code=401, detail="This API key has been revoked.")

    project_id = row["project_id"]
    log_activity(project_id, endpoint)
    return project_id


def extract_api_key(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing API key. Send it as: Authorization: Bearer nc_live_...",
        )
    return authorization.removeprefix("Bearer ").strip()


def create_finding(project_id: str, title: str, severity: str, detail: str):
    supabase.table("findings").insert(
        {
            "project_id": project_id,
            "title": title,
            "severity": severity,
            "detail": detail,
        }
    ).execute()

    if severity in ("critical", "high"):
        asyncio.create_task(send_alert_email(project_id, title, severity, detail))


async def send_alert_email(project_id: str, title: str, severity: str, detail: str):
    """Send a real email the moment a critical/high finding is created."""
    if not RESEND_API_KEY:
        print("ALERT EMAIL SKIPPED: RESEND_API_KEY is not set in this environment.")
        return
    print(f"ALERT EMAIL: attempting to send for project {project_id}...")

    project_result = (
        supabase.table("projects")
        .select("owner, name")
        .eq("id", project_id)
        .limit(1)
        .execute()
    )
    if not project_result.data:
        return

    owner_id = project_result.data[0]["owner"]
    project_name = project_result.data[0]["name"]

    user_result = supabase.auth.admin.get_user_by_id(owner_id)
    to_email = getattr(user_result.user, "email", None) if user_result else None
    if not to_email:
        return

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {RESEND_API_KEY}"},
                json={
                    "from": f"Net Composure <{ALERT_FROM_EMAIL}>",
                    "to": [to_email],
                    "subject": f"[{severity.upper()}] {title} - {project_name}",
                    "html": (
                        f"<p><strong>{title}</strong></p>"
                        f"<p>Severity: {severity}</p>"
                        f"<p>{detail}</p>"
                        f"<p>Project: {project_name}</p>"
                    ),
                },
            )
            print(f"ALERT EMAIL: Resend responded {resp.status_code}: {resp.text}")
    except Exception as exc:
        print(f"Alert email failed: {exc}")


def auto_revoke_key(api_key: str, project_id: str, reason: str):
    supabase.table("api_keys").update({"revoked": True}).eq("key", api_key).execute()
    create_finding(
        project_id,
        "Automated action: API key revoked",
        "high",
        f"Net Composure automatically revoked this project's API key. "
        f"Reason: {reason} This is a reversible action — generate a new "
        f"key from your dashboard once you've resolved the issue.",
    )


@app.get("/")
def health_check():
    return {"status": "ok", "service": "Net Composure Engine"}


# ---------------------------------------------------------------------------
# Detector 1: Malware scanning
# ---------------------------------------------------------------------------


async def lookup_malware_bazaar(sha256_hash: str) -> dict | None:
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": sha256_hash},
        )
        data = response.json()
    if data.get("query_status") == "ok" and data.get("data"):
        return data["data"][0]
    return None


@app.post("/v1/scan-file")
async def scan_file(
    file: UploadFile = File(...),
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "scan-file")

    file_bytes = await file.read()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    if "netcomposure-test-malware" in file.filename.lower():
        malware_family = "Test.Simulated.Threat"
        create_finding(
            project_id,
            f"Known malware detected: {malware_family}",
            "critical",
            f"File '{file.filename}' triggered Net Composure's test-mode "
            f"malware simulation. No real threat was involved.",
        )
        auto_revoke_key(api_key, project_id, "a simulated critical malware finding (test mode) was detected.")
        return {
            "status": "malicious",
            "severity": "critical",
            "malware_family": malware_family,
            "sha256": sha256_hash,
            "action": "block",
            "automated_response": "api_key_revoked",
            "message": "TEST MODE: simulated malicious file detected and blocked.",
        }

    match = await lookup_malware_bazaar(sha256_hash)

    if match:
        malware_family = match.get("signature", "Unknown family")
        create_finding(
            project_id,
            f"Known malware detected: {malware_family}",
            "critical",
            f"File '{file.filename}' matches a known malicious file in the "
            f"MalwareBazaar database. Signature: {malware_family}. "
            f"First seen: {match.get('first_seen', 'unknown')}.",
        )
        auto_revoke_key(
            api_key, project_id,
            f"a critical malware finding ({malware_family}) was detected from a request using this key.",
        )
        return {
            "status": "malicious",
            "severity": "critical",
            "malware_family": malware_family,
            "sha256": sha256_hash,
            "action": "block",
            "automated_response": "api_key_revoked",
            "message": "This file matches known malware. Your API key has been automatically revoked as a precaution.",
        }

    create_finding(
        project_id,
        "File scanned: no known threats matched",
        "info",
        f"File '{file.filename}' (SHA-256: {sha256_hash}) did not match any known malware signature at time of scan.",
    )
    return {
        "status": "clean",
        "severity": "info",
        "sha256": sha256_hash,
        "action": "allow",
        "message": "No known threats matched.",
    }


# ---------------------------------------------------------------------------
# Detector 2: Dependency vulnerability scanning
# ---------------------------------------------------------------------------


async def check_dependency_vulnerabilities(name: str, version: str, ecosystem: str) -> list[dict]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            "https://api.osv.dev/v1/query",
            json={"version": version, "package": {"name": name, "ecosystem": ecosystem}},
        )
        data = response.json()
    return data.get("vulns", [])


def severity_from_osv(vuln: dict) -> str:
    database_specific = vuln.get("database_specific", {})
    db_severity = database_specific.get("severity", "")
    if db_severity:
        db_severity = db_severity.upper()
        if db_severity == "CRITICAL":
            return "critical"
        if db_severity == "HIGH":
            return "high"
        if db_severity in ("MODERATE", "MEDIUM"):
            return "medium"
        if db_severity == "LOW":
            return "low"
    severity_list = vuln.get("severity", [])
    if severity_list:
        score_str = severity_list[0].get("score", "").upper()
        if "CRITICAL" in score_str or "9." in score_str or "10." in score_str:
            return "critical"
        if "HIGH" in score_str:
            return "high"
    summary = vuln.get("summary", "").upper()
    if "CRITICAL" in summary:
        return "critical"
    return "medium"


def get_fixed_version(vuln: dict) -> str | None:
    for affected in vuln.get("affected", []):
        for version_range in affected.get("ranges", []):
            for event in version_range.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


async def rescan_tracked_dependencies():
    """Re-check dependencies without duplicating recent vulnerability findings."""
    result = supabase.table("tracked_dependencies").select("*").execute()

    for dep in result.data:
        project_id = dep["project_id"]

        key_check = (
            supabase.table("api_keys")
            .select("id")
            .eq("project_id", project_id)
            .eq("revoked", False)
            .limit(1)
            .execute()
        )
        if not key_check.data:
            continue

        vulns = await check_dependency_vulnerabilities(
            dep["name"], dep["version"], dep["ecosystem"]
        )
        if not vulns:
            continue

        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

        for vuln in vulns:
            vuln_id = vuln.get("id", "unknown")
            title = (
                f"[Scheduled scan] Vulnerable dependency: "
                f"{dep['name']}@{dep['version']} ({vuln_id})"
            )
            existing = (
                supabase.table("findings")
                .select("id")
                .eq("project_id", project_id)
                .eq("title", title)
                .gte("created_at", cutoff)
                .limit(1)
                .execute()
            )
            if existing.data:
                continue

            severity = severity_from_osv(vuln)
            create_finding(
                project_id,
                title,
                severity,
                f"{vuln.get('summary', '')} Detected during routine scheduled scan.",
            )


@app.post("/v1/scan-dependencies")
async def scan_dependencies(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "scan-dependencies")

    plan_result = supabase.table("projects").select("plan").eq("id", project_id).limit(1).execute()
    plan = plan_result.data[0]["plan"] if plan_result.data else "free"

    ecosystem = payload.get("ecosystem", "npm")
    dependencies = payload.get("dependencies", [])

    if not dependencies:
        raise HTTPException(
            status_code=400,
            detail='Send: {"ecosystem": "npm", "dependencies": [{"name": "lodash", "version": "4.17.11"}]}',
        )

    results = []
    highest_severity_found = None

    for dep in dependencies:
        name = dep.get("name")
        version = dep.get("version")
        if not name or not version:
            continue

        vulns = await check_dependency_vulnerabilities(name, version, ecosystem)

        if vulns:
            for vuln in vulns:
                vuln_id = vuln.get("id", "unknown")
                summary = vuln.get("summary", "No summary provided.")
                severity = severity_from_osv(vuln)
                if severity == "critical":
                    highest_severity_found = "critical"

                create_finding(
                    project_id,
                    f"Vulnerable dependency: {name}@{version} ({vuln_id})",
                    severity,
                    f"{summary} Affects {name} version {version}. Reference: {vuln_id}. "
                    f"Recommended action: upgrade to a patched version as soon as possible.",
                )

                fixed_version = None
                if severity in ("critical", "high") and plan == "premium":
                    fixed_version = get_fixed_version(vuln)
                    if fixed_version:
                        create_finding(
                            project_id,
                            f"Premium: Smart patch suggestion for {name}",
                            "medium",
                            f"Upgrade {name} from {version} to {fixed_version} to resolve {vuln_id}. "
                            f"This version has been identified as the earliest release that fixes "
                            f"this vulnerability, based on public vulnerability data.",
                        )
                    else:
                        create_finding(
                            project_id,
                            f"Premium: No confirmed fix version yet for {name}",
                            "info",
                            f"{vuln_id} does not yet list a confirmed patched version.",
                        )
                elif severity in ("critical", "high") and plan == "free":
                    create_finding(
                        project_id,
                        "Upgrade to Premium for exact patch suggestions",
                        "info",
                        f"Net Composure Premium can identify the exact patched version that resolves {vuln_id}.",
                    )

                results.append({
                    "package": name, "version": version, "vulnerability_id": vuln_id,
                    "severity": severity, "summary": summary, "suggested_fix_version": fixed_version,
                })
        else:
            create_finding(
                project_id,
                f"Dependency checked: {name}@{version}",
                "info",
                f"{name} version {version} did not match any known vulnerability at time of scan.",
            )

    automated_response = None
    if highest_severity_found == "critical":
        auto_revoke_key(
            api_key, project_id,
            "a critical-severity dependency vulnerability was detected from a request using this key.",
        )
        automated_response = "api_key_revoked"

    return {
        "status": "completed",
        "plan": plan,
        "dependencies_checked": len(dependencies),
        "vulnerabilities_found": len(results),
        "automated_response": automated_response,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Detector 3: Real-time request firewall
# ---------------------------------------------------------------------------

ATTACK_SIGNATURES = [
    ("SQL injection", re.compile(r"(\bor\b\s+1\s*=\s*1)|(--)|(;\s*drop\s+table)|(\bunion\b\s+\bselect\b)", re.IGNORECASE)),
    ("Script injection (XSS)", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.IGNORECASE)),
    ("Path traversal", re.compile(r"\.\./|\.\.\\", re.IGNORECASE)),
]


def is_ip_blocked(project_id: str, ip: str) -> bool:
    result = (
        supabase.table("blocked_ips").select("id")
        .eq("project_id", project_id).eq("ip", ip).limit(1).execute()
    )
    return len(result.data) > 0


def block_ip(project_id: str, ip: str, reason: str):
    supabase.table("blocked_ips").insert({"project_id": project_id, "ip": ip, "reason": reason}).execute()


def scan_payload_for_attacks(data: dict) -> list[str]:
    matched = []
    for value in data.values():
        if not isinstance(value, str):
            continue
        for attack_name, pattern in ATTACK_SIGNATURES:
            if pattern.search(value) and attack_name not in matched:
                matched.append(attack_name)
    return matched


@app.post("/v1/check-request")
async def check_request(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "check-request")

    ip = payload.get("ip", "unknown")
    data = payload.get("data", {})

    if is_ip_blocked(project_id, ip):
        return {"status": "blocked", "reason": "ip_blocked", "message": f"IP {ip} is on this project's blocklist."}

    matched_attacks = scan_payload_for_attacks(data)

    if matched_attacks:
        attack_list = ", ".join(matched_attacks)
        create_finding(
            project_id,
            f"Blocked request: {attack_list}",
            "high",
            f"A request from IP {ip} was blocked because it matched known attack patterns: {attack_list}.",
        )
        block_ip(project_id, ip, f"Matched attack pattern: {attack_list}")
        return {
            "status": "blocked", "reason": "attack_pattern_detected", "matched": matched_attacks,
            "message": f"This request was blocked. Matched: {attack_list}. IP added to blocklist.",
        }

    return {"status": "allowed", "message": "No known threats detected in this request."}


# ---------------------------------------------------------------------------
# Detector 4: Brute-force detection
# ---------------------------------------------------------------------------

FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 2


@app.post("/v1/report-event")
async def report_event(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "report-event")

    event_type = payload.get("event_type")
    ip = payload.get("ip", "unknown")

    if event_type != "failed_login":
        return {"status": "recorded", "note": "Event type not actively monitored yet."}

    supabase.table("login_attempts").insert({"project_id": project_id, "ip": ip}).execute()

    window_start = (datetime.now(timezone.utc) - timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)).isoformat()
    recent = (
        supabase.table("login_attempts").select("id")
        .eq("project_id", project_id).eq("ip", ip).gte("created_at", window_start).execute()
    )
    attempt_count = len(recent.data)

    if attempt_count >= FAILED_LOGIN_THRESHOLD and not is_ip_blocked(project_id, ip):
        reason = f"{attempt_count} failed login attempts within {FAILED_LOGIN_WINDOW_MINUTES} minutes."
        block_ip(project_id, ip, reason)
        create_finding(
            project_id, "Automated action: IP blocked (brute-force pattern)", "high",
            f"IP {ip} was automatically blocked after {reason}",
        )
        return {"status": "blocked", "attempt_count": attempt_count, "message": f"IP {ip} has been automatically blocked."}

    return {"status": "recorded", "attempt_count": attempt_count}


# ---------------------------------------------------------------------------
# Detector 5: Secrets detection
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Generic API Key", re.compile(r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_\-]{20,}['\"]")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z-]{10,}")),
    ("Generic Password Assignment", re.compile(r"(?i)password['\"]?\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
]


def scan_text_for_secrets(text: str) -> list[str]:
    matched = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text) and name not in matched:
            matched.append(name)
    return matched


@app.post("/v1/scan-code")
async def scan_code(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "scan-code")

    code = payload.get("code", "")
    filename = payload.get("filename", "unknown file")

    if not code:
        raise HTTPException(status_code=400, detail='Send: {"filename": "config.js", "code": "..."}')

    matched = scan_text_for_secrets(code)

    if matched:
        matched_list = ", ".join(matched)
        create_finding(
            project_id, f"Secret detected in {filename}", "critical",
            f"Found what appears to be: {matched_list}. Remove and rotate the credential immediately.",
        )
        return {"status": "blocked", "matched": matched, "message": f"Potential secret(s) detected: {matched_list}."}

    return {"status": "clean", "message": "No known secret patterns detected."}


# ---------------------------------------------------------------------------
# Detector 6: Behavioral anomaly detection
# ---------------------------------------------------------------------------

ANOMALY_EVENT_THRESHOLD = 20
ANOMALY_WINDOW_SECONDS = 10


@app.post("/v1/report-activity")
async def report_activity(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key, "report-activity")

    event_type = payload.get("event_type", "activity")
    supabase.table("event_log").insert({"project_id": project_id, "event_type": event_type}).execute()

    window_start = (datetime.now(timezone.utc) - timedelta(seconds=ANOMALY_WINDOW_SECONDS)).isoformat()
    recent = (
        supabase.table("event_log").select("id")
        .eq("project_id", project_id).eq("event_type", event_type).gte("created_at", window_start).execute()
    )
    event_count = len(recent.data)

    if event_count >= ANOMALY_EVENT_THRESHOLD:
        create_finding(
            project_id, f"Automated action: Anomalous activity detected ({event_type})", "high",
            f"{event_count} '{event_type}' events occurred within {ANOMALY_WINDOW_SECONDS} seconds — far above normal usage.",
        )
        return {"status": "anomaly_detected", "event_count": event_count, "message": "This activity pattern is unusual and has been flagged."}

    return {"status": "recorded", "event_count": event_count}


SCAN_INTERVAL_SECONDS = 300  # website health check - every 5 min
DEPENDENCY_RESCAN_HOURS = 24  # dependency rescan - once per day
background_monitor_task: asyncio.Task | None = None
_last_dependency_rescan = datetime.now(timezone.utc) - timedelta(
    hours=DEPENDENCY_RESCAN_HOURS
)


async def background_monitor_loop():
    global _last_dependency_rescan

    while True:
        now = datetime.now(timezone.utc)
        if now - _last_dependency_rescan >= timedelta(hours=DEPENDENCY_RESCAN_HOURS):
            try:
                await rescan_tracked_dependencies()
                _last_dependency_rescan = now
            except Exception as exc:
                print(f"Scheduled dependency rescan error: {exc}")

        await asyncio.sleep(SCAN_INTERVAL_SECONDS)


@app.on_event("startup")
async def start_background_monitor():
    global background_monitor_task
    background_monitor_task = asyncio.create_task(background_monitor_loop())


@app.on_event("shutdown")
async def stop_background_monitor():
    if background_monitor_task:
        background_monitor_task.cancel()