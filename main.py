import hashlib
import os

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
    """Look up which project owns this API key. Reject if missing or revoked."""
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
    """Free-tier auto-remediation: automatically revoke a key that reported
    a critical, confirmed threat. Reversible — the developer can always
    generate a new key from their dashboard."""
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
    """Check a file hash against MalwareBazaar's free public database."""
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
    """Query OSV.dev for known vulnerabilities in a specific package version."""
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
    """OSV entries store severity in different places depending on which
    source database the entry came from. Check all the common locations."""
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


@app.post("/v1/scan-dependencies")
async def scan_dependencies(
    payload: dict,
    authorization: str | None = Header(default=None),
):
    api_key = extract_api_key(authorization)
    project_id = get_project_for_key(api_key)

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

                results.append(
                    {
                        "package": name,
                        "version": version,
                        "vulnerability_id": vuln_id,
                        "severity": severity,
                        "summary": summary,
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
        "dependencies_checked": len(dependencies),
        "vulnerabilities_found": len(results),
        "automated_response": automated_response,
        "results": results,
    }