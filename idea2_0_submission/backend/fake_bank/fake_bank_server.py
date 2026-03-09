"""
Fake Bank API Server — Simulates a bank's API gateway for Zombie API testing.

Runs on port 9000 and exposes:
- 16 realistic banking API endpoints (active, zombie, shadow, orphaned)
- /gateway/registry — full API metadata for scanner consumption
- /gateway/logs — synthetic access logs
- /gateway/health — health check
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime
import random
import uvicorn

from fake_bank.log_generator import generate_logs, get_gateway_registry

app = FastAPI(title="Nexus National Bank — API Gateway (Simulated)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pre-generate logs on startup so they stay consistent within a session
_cached_logs = None

def _get_logs():
    global _cached_logs
    if _cached_logs is None:
        _cached_logs = generate_logs()
    return _cached_logs


# ───────────────────────── Gateway Introspection ─────────────────────────

@app.get("/gateway/health")
async def health():
    return {"status": "healthy", "bank": "Nexus National Bank", "gateway_version": "3.2.1", "timestamp": datetime.utcnow().isoformat()}

@app.get("/gateway/registry")
async def registry():
    return get_gateway_registry()

@app.get("/gateway/logs")
async def logs(limit: int = 10000):
    all_logs = _get_logs()
    return all_logs[:limit]

@app.post("/gateway/logs/refresh")
async def refresh_logs():
    global _cached_logs
    _cached_logs = generate_logs()
    return {"message": "Logs regenerated", "count": len(_cached_logs)}


# ───────────────────────── Active APIs (v2) ─────────────────────────

@app.get("/api/v2/accounts/balance")
async def get_balance():
    return {
        "account_id": "NXB-20481357",
        "holder": "Priya Sharma",
        "balance": round(random.uniform(15000, 850000), 2),
        "currency": "INR",
        "as_of": datetime.utcnow().isoformat()
    }

@app.get("/api/v2/accounts/transactions")
async def get_transactions():
    txn_types = ["CREDIT", "DEBIT", "TRANSFER", "REFUND"]
    merchants = ["Amazon Pay", "Flipkart", "Zomato", "IRCTC", "PhonePe", "Google Pay", "BigBasket", "Swiggy"]
    return {
        "account_id": "NXB-20481357",
        "transactions": [
            {
                "txn_id": f"TXN-{random.randint(100000, 999999)}",
                "type": random.choice(txn_types),
                "amount": round(random.uniform(50, 25000), 2),
                "merchant": random.choice(merchants),
                "timestamp": datetime.utcnow().isoformat(),
                "status": "completed"
            }
            for _ in range(10)
        ]
    }

@app.post("/api/v2/payments/transfer")
async def payment_transfer():
    return {
        "transfer_id": f"PAY-{random.randint(100000, 999999)}",
        "status": "SUCCESS",
        "amount": round(random.uniform(100, 50000), 2),
        "from_account": "NXB-20481357",
        "to_account": "NXB-77823901",
        "timestamp": datetime.utcnow().isoformat()
    }

@app.post("/api/v2/payments/verify")
async def payment_verify():
    return {
        "verification_id": f"VRF-{random.randint(100000, 999999)}",
        "status": "VERIFIED",
        "risk_score": round(random.uniform(0.01, 0.35), 3),
        "timestamp": datetime.utcnow().isoformat()
    }

@app.get("/api/v2/cards/status")
async def card_status():
    return {
        "card_number": "**** **** **** 4521",
        "card_type": "VISA Platinum",
        "status": "ACTIVE",
        "credit_limit": 500000,
        "available_credit": round(random.uniform(100000, 450000), 2),
        "next_billing": "2026-04-01"
    }

@app.get("/api/v2/loans/status")
async def loan_status():
    return {
        "loan_id": "LN-90234",
        "type": "Home Loan",
        "principal": 3500000,
        "outstanding": round(random.uniform(1500000, 3200000), 2),
        "emi": 28450,
        "next_due": "2026-04-05",
        "status": "ACTIVE"
    }


# ───────────────────────── Zombie APIs (v1 — Legacy) ─────────────────────────

@app.get("/api/v1/accounts/balance")
async def legacy_balance():
    return {
        "acc": "20481357",
        "bal": round(random.uniform(10000, 500000), 2),
        "note": "DEPRECATED — Use /api/v2/accounts/balance",
        "warning": "This endpoint lacks authentication and exposes PII"
    }

@app.post("/api/v1/loans/apply")
async def legacy_loan_apply():
    return {
        "application_id": f"LA-{random.randint(1000, 9999)}",
        "status": "QUEUED",
        "note": "DEPRECATED — This endpoint is no longer actively maintained",
        "warning": "No encryption, no authentication"
    }

@app.post("/api/v1/legacy/export")
async def legacy_export():
    return {
        "export_id": f"EXP-{random.randint(1000, 9999)}",
        "format": "CSV",
        "records": random.randint(100, 5000),
        "note": "DEPRECATED — Contains unmasked PII data"
    }

@app.get("/api/v1/reports/quarterly")
async def legacy_reports():
    return {
        "report_id": f"RPT-{random.randint(1000, 9999)}",
        "quarter": "Q4-2024",
        "status": "STALE",
        "note": "DEPRECATED — No longer updated"
    }


# ───────────────────────── Shadow APIs (Undocumented) ─────────────────────────

@app.get("/internal/debug/dump")
async def debug_dump():
    return {
        "server_info": {
            "hostname": "prod-api-node-03",
            "uptime_hours": random.randint(100, 5000),
            "memory_mb": random.randint(2000, 8000),
            "active_connections": random.randint(10, 500),
        },
        "env_vars": {
            "DB_HOST": "db-master.internal.nexusbank.com",
            "REDIS_URL": "redis://cache-01.internal:6379",
            "SECRET_KEY": "nxb-prod-s3cr3t-k3y-2025-EXPOSED",
        },
        "warning": "CRITICAL: This debug endpoint exposes server internals and secrets!"
    }

@app.get("/internal/metrics/raw")
async def raw_metrics():
    return {
        "cpu_percent": round(random.uniform(15, 85), 1),
        "memory_percent": round(random.uniform(40, 90), 1),
        "disk_io_mbps": round(random.uniform(5, 200), 1),
        "active_threads": random.randint(20, 200),
        "request_queue_depth": random.randint(0, 50),
    }

@app.post("/temp/test-endpoint")
async def temp_test():
    return {
        "status": "ok",
        "note": "Developer test endpoint — should not exist in production",
        "created_by": "dev-team-alpha",
    }

@app.get("/api/v1/admin/users")
async def admin_users():
    return {
        "users": [
            {"id": 1, "username": "admin",       "role": "SUPER_ADMIN", "email": "admin@nexusbank.com"},
            {"id": 2, "username": "ops_manager",  "role": "ADMIN",       "email": "ops@nexusbank.com"},
            {"id": 3, "username": "dev_lead",      "role": "DEVELOPER",   "email": "devlead@nexusbank.com"},
        ],
        "warning": "No authentication required -- full user list exposed!"
    }


# ───────────────────────── Orphaned APIs (Documented, Never Deployed) ─────────────────────────

@app.post("/api/v2/kyc/verify")
async def kyc_verify():
    raise HTTPException(status_code=503, detail="Service not deployed — KYC microservice never went live")

@app.post("/api/v2/notifications/push")
async def notifications_push():
    raise HTTPException(status_code=503, detail="Service not deployed — Notification service deployment failed")


# ───────────────────────── Entry Point ─────────────────────────

if __name__ == "__main__":
    print("\nNexus National Bank -- Simulated API Gateway")
    print("=" * 50)
    print(f"  Server:    http://localhost:9000")
    print(f"  Registry:  http://localhost:9000/gateway/registry")
    print(f"  Logs:      http://localhost:9000/gateway/logs")
    print(f"  Health:    http://localhost:9000/gateway/health")
    print("=" * 50 + "\n")
    uvicorn.run(app, host="0.0.0.0", port=9000)
