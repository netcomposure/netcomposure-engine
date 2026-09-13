import hashlib
import os
from datetime import datetime, timezone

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


def create_finding(project_id: str, title: str, severity: str, detail: str):
    supabase.table("findings").insert(
        {
            "project_id": project_id,
            "title": title,
            "severity": severity,
            "detail": detail,
        }
    ).execute()


@app.get("/")
def health_check():
    return {"status": "ok", "service": "Net Composure Engine"}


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

        return {
            "status": "malicious",
            "severity": "critical",
            "malware_family": malware_family,
            "sha256": sha256_hash,
            "action": "block",
            "message": (
                "This file matches known malware. Your app should reject or "
                "quarantine it immediately."
            ),
        }

    title = f"File scanned: no known threats matched"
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