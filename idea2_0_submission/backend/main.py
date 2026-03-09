import json
import os
import uuid
from datetime import datetime
from typing import Dict, List, Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from analyzer.classifier import APIClassifier
from analyzer.posture_evaluator import PostureEvaluator
from database import APIEndpointModel, AuditLogModel, ScanHistoryModel, get_db, init_db
from discovery.log_processor import LogProcessor

# Initialize Database on Startup
init_db()

app = FastAPI(title="Aegis-API Production Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Discovery Engines
log_proc = LogProcessor()
classifier = APIClassifier()
evaluator = PostureEvaluator()

FAKE_BANK_GATEWAY = os.getenv("FAKE_BANK_GATEWAY", "http://localhost:9000")
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def _parse_api_keys(raw: str) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for chunk in raw.split(","):
        item = chunk.strip()
        if not item:
            continue
        if ":" in item:
            key, role = item.split(":", 1)
        else:
            key, role = item, "viewer"

        normalized_key = key.strip()
        normalized_role = role.strip().lower()
        if not normalized_key:
            continue
        if normalized_role not in ROLE_RANK:
            normalized_role = "viewer"
        parsed[normalized_key] = normalized_role

    return parsed


API_KEYS = _parse_api_keys(os.getenv("AEGIS_API_KEYS", ""))
AUTH_ENABLED = bool(API_KEYS)


def _auth_context(actor: str, role: str, authenticated: bool) -> Dict[str, object]:
    return {
        "actor": actor,
        "role": role,
        "authenticated": authenticated,
    }


def _system_context() -> Dict[str, object]:
    return _auth_context(actor="system", role="admin", authenticated=False)


def get_auth_context(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> Dict[str, object]:
    if not AUTH_ENABLED:
        return _auth_context(actor="dev-mode", role="admin", authenticated=False)

    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header",
        )

    key = x_api_key.strip()
    role = API_KEYS.get(key)
    if not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )

    tail = key[-4:] if len(key) >= 4 else key
    actor = f"api-key:***{tail}"
    return _auth_context(actor=actor, role=role, authenticated=True)


def require_min_role(min_role: str):
    required_rank = ROLE_RANK[min_role]

    def _dependency(auth: Dict[str, object] = Depends(get_auth_context)) -> Dict[str, object]:
        auth_role = str(auth.get("role", "viewer")).lower()
        if ROLE_RANK.get(auth_role, 0) < required_rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"{min_role} role required",
            )
        return auth

    return _dependency


def _record_audit(
    db: Session,
    action: str,
    auth: Dict[str, object],
    target: str = "",
    outcome: str = "success",
    details: str = "",
) -> None:
    db.add(
        AuditLogModel(
            action=action,
            actor=str(auth.get("actor", "unknown")),
            role=str(auth.get("role", "viewer")),
            target=target,
            outcome=outcome,
            details=details[:2000] if details else None,
        )
    )


def _build_breakdown(classifications: List[Dict]) -> Dict[str, int]:
    return {
        "active": sum(1 for c in classifications if c["status"] == "active"),
        "zombie": sum(1 for c in classifications if c["status"] == "zombie"),
        "shadow": sum(1 for c in classifications if c["status"] == "shadow"),
        "orphaned": sum(1 for c in classifications if c["status"] == "orphaned"),
    }


def _fetch_gateway_registry() -> tuple[List[str], Dict[str, Dict]]:
    """Fetch API registry from the fake bank gateway.
    Returns (documented_paths, registry_map) where registry_map is keyed by path."""
    try:
        resp = httpx.get(f"{FAKE_BANK_GATEWAY}/gateway/registry", timeout=5.0)
        resp.raise_for_status()
        registry = resp.json()
        documented = [r["path"] for r in registry if r.get("is_documented")]
        registry_map = {r["path"]: r for r in registry}
        return documented, registry_map
    except Exception as e:
        print(f"[Aegis] Gateway unreachable ({e}), using fallback documented paths")
        fallback = [
            "/api/v1/user/profile",
            "/api/v1/legacy/export",
            "/api/v2/payment/verify",
        ]
        return fallback, {}


def _owner_from_path(path: str) -> str:
    if "payment" in path or "transfer" in path:
        return "Finance-Core"
    if "account" in path or "balance" in path:
        return "Core-Banking"
    if "card" in path:
        return "Card-Services"
    if "loan" in path:
        return "Lending-Division"
    if "kyc" in path:
        return "Compliance-KYC"
    if "admin" in path or "user" in path:
        return "Identity-Provider"
    if "internal" in path or "debug" in path or "metrics" in path:
        return "DevOps-Internal"
    if "notification" in path:
        return "Notification-Service"
    return "Unknown"


def _posture_input_for_path(path: str, registry_map: Dict[str, Dict]) -> Dict[str, object]:
    if path in registry_map:
        reg = registry_map[path]
        return {
            "authentication": reg.get("authentication", False),
            "encryption": reg.get("encryption", True),
            "rate_limiting": reg.get("rate_limiting", False),
            "pii_exposure": reg.get("pii_exposure", False),
            "deployed_date": reg.get("deployed_date"),
        }

    # Undocumented/shadow — assume worst-case
    return {
        "authentication": False,
        "encryption": False,
        "rate_limiting": False,
        "pii_exposure": "debug" in path or "admin" in path or "dump" in path,
    }


def _persist_scan_inventory(
    db: Session,
    classifications: List[Dict],
    documented_paths: List[str],
    registry_map: Dict[str, Dict],
) -> None:
    documented_set = set(documented_paths)
    for item in classifications:
        path = item["path"]
        existing = db.query(APIEndpointModel).filter(APIEndpointModel.path == path).first()

        posture = evaluator.evaluate(_posture_input_for_path(path, registry_map))
        method = registry_map.get(path, {}).get("method", "GET")
        owner = _owner_from_path(path)

        if existing:
            existing.status = item["status"]
            existing.last_active = datetime.utcnow()
            existing.score = posture["score"]
            existing.grade = posture["grade"]
            existing.owner = owner
            existing.method = method
            existing.is_documented = path in documented_set
        else:
            db.add(
                APIEndpointModel(
                    id=str(uuid.uuid4())[:8],
                    path=path,
                    method=method,
                    status=item["status"],
                    score=posture["score"],
                    grade=posture["grade"],
                    owner=owner,
                    discovered_at=datetime.utcnow(),
                    is_documented=path in documented_set,
                )
            )


def _execute_scan(db: Session, auth: Dict[str, object]) -> Dict[str, object]:
    documented_paths, registry_map = _fetch_gateway_registry()
    observed = log_proc.get_observed_endpoints()
    classifications = classifier.classify(documented_paths, observed)
    breakdown = _build_breakdown(classifications)

    scan_id = str(uuid.uuid4())[:8]
    scan_ts = datetime.utcnow()

    try:
        _persist_scan_inventory(db, classifications, documented_paths, registry_map)
        db.add(
            ScanHistoryModel(
                scan_id=scan_id,
                timestamp=scan_ts,
                endpoint_count=len(classifications),
                active_count=breakdown["active"],
                zombie_count=breakdown["zombie"],
                shadow_count=breakdown["shadow"],
                orphaned_count=breakdown["orphaned"],
            )
        )
        _record_audit(
            db,
            action="scan.run",
            auth=auth,
            target=scan_id,
            outcome="success",
            details=json.dumps({"count": len(classifications), "breakdown": breakdown}),
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            _record_audit(
                db,
                action="scan.run",
                auth=auth,
                target=scan_id,
                outcome="failed",
                details=str(exc),
            )
            db.commit()
        except Exception:
            db.rollback()
        raise

    return {
        "message": "Global scan completed",
        "count": len(classifications),
        "scan_id": scan_id,
        "timestamp": scan_ts.isoformat(),
        "breakdown": breakdown,
    }


@app.get("/")
async def root():
    return {
        "status": "online",
        "system": "Aegis-API Production",
        "db": "connected",
        "auth_enabled": AUTH_ENABLED,
    }


@app.get("/auth/status")
async def auth_status(auth: Dict[str, object] = Depends(get_auth_context)):
    return {
        "auth_enabled": AUTH_ENABLED,
        "actor": auth.get("actor"),
        "role": auth.get("role"),
        "authenticated": bool(auth.get("authenticated", False)),
    }


@app.get("/inventory")
async def get_inventory(
    db: Session = Depends(get_db),
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    endpoints = db.query(APIEndpointModel).all()
    if not endpoints:
        # Initial boot discovery if DB is empty
        _execute_scan(db, _system_context())
        endpoints = db.query(APIEndpointModel).all()
    return endpoints


@app.get("/summary")
async def get_summary(
    db: Session = Depends(get_db),
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    endpoints = db.query(APIEndpointModel).all()
    latest_scan = db.query(ScanHistoryModel).order_by(ScanHistoryModel.timestamp.desc()).first()

    summary = {
        "total": len(endpoints),
        "active": 0,
        "zombie": 0,
        "shadow": 0,
        "orphaned": 0,
        "deprecated": 0,
        "last_scan": latest_scan.timestamp.isoformat() if latest_scan else None,
    }

    for ep in endpoints:
        status_key = (ep.status or "").lower()
        if status_key in summary:
            summary[status_key] += 1

    return summary


@app.post("/scan")
async def run_scan(
    db: Session = Depends(get_db),
    auth: Dict[str, object] = Depends(require_min_role("analyst")),
):
    return _execute_scan(db, auth)


@app.get("/scan-history")
async def get_scan_history(
    limit: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    rows = (
        db.query(ScanHistoryModel)
        .order_by(ScanHistoryModel.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "scan_id": row.scan_id,
            "timestamp": row.timestamp.isoformat(),
            "count": row.endpoint_count,
            "breakdown": {
                "active": row.active_count,
                "zombie": row.zombie_count,
                "shadow": row.shadow_count,
                "orphaned": row.orphaned_count,
            },
        }
        for row in rows
    ]


@app.get("/api-logs")
async def get_api_logs_by_query(
    path: str = Query(..., description="Endpoint path to inspect"),
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    """Get raw traffic logs by endpoint path as query parameter."""
    normalized_path = path if path.startswith("/") else f"/{path}"
    log_proc.fetch_logs_from_gateway()
    raw = log_proc.get_raw_logs_for_path(normalized_path)
    return {
        "path": normalized_path,
        "total_entries": len(raw),
        "logs": raw[:100],
    }


@app.get("/api-logs/{path:path}")
async def get_api_logs(
    path: str,
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    """Get raw traffic logs for a specific endpoint path."""
    normalized_path = path if path.startswith("/") else f"/{path}"
    log_proc.fetch_logs_from_gateway()
    raw = log_proc.get_raw_logs_for_path(normalized_path)
    return {
        "path": normalized_path,
        "total_entries": len(raw),
        "logs": raw[:100],
    }


@app.post("/decommission/{api_id}")
async def decommission_api(
    api_id: str,
    db: Session = Depends(get_db),
    auth: Dict[str, object] = Depends(require_min_role("admin")),
):
    endpoint = db.query(APIEndpointModel).filter(APIEndpointModel.id == api_id).first()
    if not endpoint:
        _record_audit(
            db,
            action="api.decommission",
            auth=auth,
            target=api_id,
            outcome="failed",
            details="API Record not found",
        )
        db.commit()
        raise HTTPException(status_code=404, detail="API Record not found")

    if endpoint.status == "deprecated":
        _record_audit(
            db,
            action="api.decommission",
            auth=auth,
            target=endpoint.path,
            outcome="noop",
            details="Endpoint already decommissioned",
        )
        db.commit()
        return {"message": f"Endpoint {endpoint.path} is already decommissioned"}

    endpoint.status = "deprecated"
    _record_audit(
        db,
        action="api.decommission",
        auth=auth,
        target=endpoint.path,
        outcome="success",
        details="Endpoint status changed to deprecated",
    )
    db.commit()
    return {"message": f"Endpoint {endpoint.path} successfully decommissioned"}


@app.get("/scan-details")
async def scan_details(
    db: Session = Depends(get_db),
    _auth: Dict[str, object] = Depends(require_min_role("viewer")),
):
    """Return detailed classification info for the most recent scan."""
    documented_paths, registry_map = _fetch_gateway_registry()
    observed = log_proc.get_observed_endpoints()
    classifications = classifier.classify(documented_paths, observed)

    result = []
    for item in classifications:
        path = item["path"]
        posture = evaluator.evaluate(_posture_input_for_path(path, registry_map))

        result.append({
            **item,
            "posture": posture,
        })

    return result


@app.get("/audit-logs")
async def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    _auth: Dict[str, object] = Depends(require_min_role("admin")),
):
    rows = (
        db.query(AuditLogModel)
        .order_by(AuditLogModel.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": row.id,
            "timestamp": row.timestamp.isoformat(),
            "action": row.action,
            "actor": row.actor,
            "role": row.role,
            "target": row.target,
            "outcome": row.outcome,
            "details": row.details,
        }
        for row in rows
    ]


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8080)
