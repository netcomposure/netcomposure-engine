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


def get_project_for_key(api_key: str) -> str:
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

    return row["project_id"]


def get_project_plan(project_id: str) -> str:
    result = (
        supabase.table("projects")
        .select("plan")
        .eq("id", project_id)
        .limit(1)
        .execute()
    )
    if not result.data:
        return "free"
    return result.data[0].get("plan", "free")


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
# Detector 1: Malware scanning (file hash lookup against MalwareBazaar)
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
    project_id = get_project_for_key(api_key)

    file_bytes = await file.read()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    match = await lookup_malware_bazaar(sha256_hash)

    if match:
        malware_family = match.get("signature", "Unknown family")
        title = f"Known malware detected: {malware_family}"
        detail = (
            f"File '{file.filename}' matches a known malicious file in the "
            f"MalwareBazaar database. Signature: {malware_family}. "
            f"First seen: {match.get('first_seen', 'unknown')}."
        )
        create_finding(project_id, title, "critical", detail)

        auto_revoke_key(
            api_key,
            project_id,
            f"a critical malware finding ({malware_family}) was detected "
            f"from a request using this key.",
        )

        return {
            "status": "malicious",
            "severity": "critical",
            "malware_family": malware_family,
            "sha256": sha256_hash,
            "action": "block",
            "automated_response": "api_key_revoked",
            "message": (
                "This file matches known malware. Your API key has been "
                "automatically revoked as a precaution. Generate a new key "
                "from your dashboard once resolved."
            ),
        }

    title = "File scanned: no known threats matched"
    detail = (
        f"File '{file.filename}' (SHA-256: {sha256_hash}) did not match any "
        f"known malware signature at time of scan. This does not guarantee "
        f"the file is safe — only that it isn't yet a known, previously "
        f"identified threat."
    )
    create_finding(project_id, title, "info", detail)

    return {
        "status": "clean",
        "severity": "info",
        "sha256": sha256_hash,
        "action": "allow",
        "message": "No known threats matched.",
    }


# ---------------------------------------------------------------------------
# Detector 2: Dependency vulnerability scanning (via OSV.dev)
# ---------------------------------------------------------------------------


async def check_dependency_vulnerabilities(
    name: str, version: str, ecosystem: str
) -> list[dict]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            "https://api.osv.dev/v1/query",
            json={
                "version": version,
                "package": {"name": name, "ecosystem": ecosystem},
            },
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
    """Premium feature: dig through OSV's affected-version ranges to find
    the exact version that resolves this vulnerability, if OSV lists one."""
    for affected in vuln.get("affected", []):
        for version_range in affected.get("ranges", []):
            for event in version_range.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


@app.post("/v1/scan-dependencies")
async def scan_dependencies(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key)
    plan = get_project_plan(project_id)

    ecosystem = payload.get("ecosystem", "npm")
    dependencies = payload.get("dependencies", [])

    if not dependencies:
        raise HTTPException(
            status_code=400,
            detail=(
                'Send a body like: {"ecosystem": "npm", "dependencies": '
                '[{"name": "lodash", "version": "4.17.11"}]}'
            ),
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

                title = f"Vulnerable dependency: {name}@{version} ({vuln_id})"
                detail = (
                    f"{summary} Affects {name} version {version}. "
                    f"Reference: {vuln_id}. Recommended action: upgrade to a "
                    f"patched version as soon as possible."
                )
                create_finding(project_id, title, severity, detail)

                fixed_version = None

                if severity in ("critical", "high") and plan == "premium":
                    fixed_version = get_fixed_version(vuln)
                    if fixed_version:
                        create_finding(
                            project_id,
                            f"Premium: Smart patch suggestion for {name}",
                            "medium",
                            f"Upgrade {name} from {version} to {fixed_version} "
                            f"to resolve {vuln_id}. This version has been "
                            f"identified as the earliest release that fixes "
                            f"this vulnerability, based on public vulnerability "
                            f"data.",
                        )
                    else:
                        create_finding(
                            project_id,
                            f"Premium: No confirmed fix version yet for {name}",
                            "info",
                            f"{vuln_id} does not yet list a confirmed patched "
                            f"version in public vulnerability data. Monitor "
                            f"for updates or consider an alternative package.",
                        )
                elif severity in ("critical", "high") and plan == "free":
                    create_finding(
                        project_id,
                        "Upgrade to Premium for exact patch suggestions",
                        "info",
                        f"Net Composure Premium can identify the exact patched "
                        f"version that resolves {vuln_id} automatically. "
                        f"Upgrade this project from its dashboard page.",
                    )

                results.append(
                    {
                        "package": name,
                        "version": version,
                        "vulnerability_id": vuln_id,
                        "severity": severity,
                        "summary": summary,
                        "suggested_fix_version": fixed_version,
                    }
                )
        else:
            title = f"Dependency checked: {name}@{version}"
            detail = (
                f"{name} version {version} did not match any known "
                f"vulnerability at time of scan."
            )
            create_finding(project_id, title, "info", detail)

    automated_response = None
    if highest_severity_found == "critical":
        auto_revoke_key(
            api_key,
            project_id,
            "a critical-severity dependency vulnerability was detected "
            "from a request using this key.",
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
# Detector 3: Active Defense — real-time request firewall
# ---------------------------------------------------------------------------

ATTACK_SIGNATURES = [
    ("SQL injection", re.compile(r"(\bor\b\s+1\s*=\s*1)|(--)|(;\s*drop\s+table)|(\bunion\b\s+\bselect\b)", re.IGNORECASE)),
    ("Script injection (XSS)", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.IGNORECASE)),
    ("Path traversal", re.compile(r"\.\./|\.\.\\", re.IGNORECASE)),
]


def is_ip_blocked(project_id: str, ip: str) -> bool:
    result = (
        supabase.table("blocked_ips")
        .select("id")
        .eq("project_id", project_id)
        .eq("ip", ip)
        .limit(1)
        .execute()
    )
    return len(result.data) > 0


def block_ip(project_id: str, ip: str, reason: str):
    supabase.table("blocked_ips").insert(
        {"project_id": project_id, "ip": ip, "reason": reason}
    ).execute()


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
    project_id = get_project_for_key(api_key)

    ip = payload.get("ip", "unknown")
    data = payload.get("data", {})

    if is_ip_blocked(project_id, ip):
        return {
            "status": "blocked",
            "reason": "ip_blocked",
            "message": f"IP {ip} is on this project's blocklist.",
        }

    matched_attacks = scan_payload_for_attacks(data)

    if matched_attacks:
        attack_list = ", ".join(matched_attacks)
        title = f"Blocked request: {attack_list}"
        detail = (
            f"A request from IP {ip} was blocked because it matched known "
            f"attack patterns: {attack_list}. The request was rejected "
            f"before reaching your application."
        )
        create_finding(project_id, title, "high", detail)
        block_ip(project_id, ip, f"Matched attack pattern: {attack_list}")

        return {
            "status": "blocked",
            "reason": "attack_pattern_detected",
            "matched": matched_attacks,
            "message": (
                f"This request was blocked. It matched known attack "
                f"patterns: {attack_list}. The sending IP has been added "
                f"to your blocklist."
            ),
        }

    return {"status": "allowed", "message": "No known threats detected in this request."}


# ---------------------------------------------------------------------------
# Detector 4: Brute-force / repeated-failure detection
# ---------------------------------------------------------------------------

FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 2


@app.post("/v1/report-event")
async def report_event(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key)

    event_type = payload.get("event_type")
    ip = payload.get("ip", "unknown")

    if event_type != "failed_login":
        return {"status": "recorded", "note": "Event type not actively monitored yet."}

    supabase.table("login_attempts").insert(
        {"project_id": project_id, "ip": ip}
    ).execute()

    window_start = (
        datetime.now(timezone.utc) - timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)
    ).isoformat()

    recent_attempts = (
        supabase.table("login_attempts")
        .select("id")
        .eq("project_id", project_id)
        .eq("ip", ip)
        .gte("created_at", window_start)
        .execute()
    )

    attempt_count = len(recent_attempts.data)

    if attempt_count >= FAILED_LOGIN_THRESHOLD:
        if not is_ip_blocked(project_id, ip):
            reason = (
                f"{attempt_count} failed login attempts within "
                f"{FAILED_LOGIN_WINDOW_MINUTES} minutes."
            )
            block_ip(project_id, ip, reason)

            create_finding(
                project_id,
                "Automated action: IP blocked (brute-force pattern)",
                "high",
                f"IP {ip} was automatically blocked after {reason} "
                f"This pattern is consistent with a brute-force or "
                f"credential-stuffing attack.",
            )

            return {
                "status": "blocked",
                "attempt_count": attempt_count,
                "message": f"IP {ip} has been automatically blocked.",
            }

    return {"status": "recorded", "attempt_count": attempt_count}