"""
Synthetic Access Log Generator for the Fake Bank API Gateway.

Generates realistic traffic patterns:
- Active APIs: 100-2000 hits in the last 7 days
- Zombie APIs: 0-5 hits, all older than 30-90 days  
- Shadow APIs: moderate traffic, never in documentation
- Orphaned APIs: in documentation, zero traffic
"""

import random
from datetime import datetime, timedelta
from typing import List, Dict


# ---------- Endpoint Registry ----------

DOCUMENTED_APIS = [
    # Active — documented & high traffic
    {"path": "/api/v2/accounts/balance",       "method": "GET",  "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": False, "deployed": "2025-06-15"},
    {"path": "/api/v2/accounts/transactions",  "method": "GET",  "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": True,  "deployed": "2025-06-15"},
    {"path": "/api/v2/payments/transfer",      "method": "POST", "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": False, "deployed": "2025-07-01"},
    {"path": "/api/v2/payments/verify",        "method": "POST", "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": False, "deployed": "2025-07-01"},
    {"path": "/api/v2/cards/status",           "method": "GET",  "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": False, "deployed": "2025-08-10"},
    {"path": "/api/v2/loans/status",           "method": "GET",  "auth": True,  "encryption": True,  "rate_limit": False, "pii_exposure": False, "deployed": "2025-09-22"},

    # Zombie — documented but very low / stale traffic
    {"path": "/api/v1/accounts/balance",       "method": "GET",  "auth": False, "encryption": True,  "rate_limit": False, "pii_exposure": True,  "deployed": "2023-01-10"},
    {"path": "/api/v1/loans/apply",            "method": "POST", "auth": False, "encryption": False, "rate_limit": False, "pii_exposure": True,  "deployed": "2022-11-05"},
    {"path": "/api/v1/legacy/export",          "method": "POST", "auth": False, "encryption": True,  "rate_limit": False, "pii_exposure": True,  "deployed": "2022-03-18"},
    {"path": "/api/v1/reports/quarterly",      "method": "GET",  "auth": False, "encryption": True,  "rate_limit": False, "pii_exposure": False, "deployed": "2022-06-01"},

    # Orphaned — documented but never got real traffic / broken deployment
    {"path": "/api/v2/kyc/verify",             "method": "POST", "auth": True,  "encryption": True,  "rate_limit": True,  "pii_exposure": True,  "deployed": None},
    {"path": "/api/v2/notifications/push",     "method": "POST", "auth": True,  "encryption": True,  "rate_limit": False, "pii_exposure": False, "deployed": None},
]

UNDOCUMENTED_APIS = [
    # Shadow — traffic exists but not documented
    {"path": "/internal/debug/dump",           "method": "GET",  "auth": False, "encryption": False, "rate_limit": False, "pii_exposure": True,  "deployed": "2024-02-14"},
    {"path": "/internal/metrics/raw",          "method": "GET",  "auth": False, "encryption": False, "rate_limit": False, "pii_exposure": False, "deployed": "2024-05-20"},
    {"path": "/temp/test-endpoint",            "method": "POST", "auth": False, "encryption": False, "rate_limit": False, "pii_exposure": False, "deployed": "2025-01-03"},
    {"path": "/api/v1/admin/users",            "method": "GET",  "auth": False, "encryption": True,  "rate_limit": False, "pii_exposure": True,  "deployed": "2023-09-11"},
]

ALL_APIS = DOCUMENTED_APIS + UNDOCUMENTED_APIS


# ---------- Traffic Profile Definitions ----------

TRAFFIC_PROFILES = {
    # Active: heavy recent traffic
    "/api/v2/accounts/balance":       {"min_hits": 800,  "max_hits": 2000, "days_back": 7,  "status_dist": [200]*95 + [401]*3 + [500]*2},
    "/api/v2/accounts/transactions":  {"min_hits": 500,  "max_hits": 1500, "days_back": 7,  "status_dist": [200]*90 + [400]*5 + [401]*3 + [500]*2},
    "/api/v2/payments/transfer":      {"min_hits": 300,  "max_hits": 900,  "days_back": 7,  "status_dist": [200]*85 + [400]*8 + [401]*4 + [500]*3},
    "/api/v2/payments/verify":        {"min_hits": 400,  "max_hits": 1100, "days_back": 7,  "status_dist": [200]*92 + [400]*5 + [500]*3},
    "/api/v2/cards/status":           {"min_hits": 200,  "max_hits": 600,  "days_back": 7,  "status_dist": [200]*94 + [401]*4 + [500]*2},
    "/api/v2/loans/status":           {"min_hits": 100,  "max_hits": 350,  "days_back": 7,  "status_dist": [200]*96 + [400]*2 + [500]*2},

    # Zombie: very few hits, all STALE (min_days_back ensures timestamps are old)
    "/api/v1/accounts/balance":       {"min_hits": 2,    "max_hits": 5,    "days_back": 90,  "min_days_back": 35,  "status_dist": [200]*80 + [500]*20},
    "/api/v1/loans/apply":            {"min_hits": 1,    "max_hits": 3,    "days_back": 120, "min_days_back": 60,  "status_dist": [200]*50 + [500]*50},
    "/api/v1/legacy/export":          {"min_hits": 1,    "max_hits": 4,    "days_back": 75,  "min_days_back": 40,  "status_dist": [200]*70 + [500]*30},
    "/api/v1/reports/quarterly":      {"min_hits": 1,    "max_hits": 3,    "days_back": 150, "min_days_back": 90,  "status_dist": [200]*60 + [500]*40},

    # Shadow: moderate traffic, undocumented
    "/internal/debug/dump":           {"min_hits": 50,   "max_hits": 150,  "days_back": 14,  "status_dist": [200]*98 + [500]*2},
    "/internal/metrics/raw":          {"min_hits": 200,  "max_hits": 500,  "days_back": 7,   "status_dist": [200]*99 + [500]*1},
    "/temp/test-endpoint":            {"min_hits": 5,    "max_hits": 20,   "days_back": 30,  "status_dist": [200]*70 + [400]*20 + [500]*10},
    "/api/v1/admin/users":            {"min_hits": 30,   "max_hits": 80,   "days_back": 14,  "status_dist": [200]*90 + [401]*5 + [403]*5},

    # Orphaned: zero traffic
    "/api/v2/kyc/verify":             {"min_hits": 0,    "max_hits": 0,    "days_back": 0,   "status_dist": []},
    "/api/v2/notifications/push":     {"min_hits": 0,    "max_hits": 0,    "days_back": 0,   "status_dist": []},
}

SOURCE_IPS = [
    "10.0.1.15", "10.0.1.22", "10.0.2.8", "10.0.2.44", "10.0.3.5",
    "10.0.3.101", "192.168.1.10", "192.168.1.55", "172.16.0.3", "172.16.0.88",
    "10.0.4.200", "10.0.5.12", "192.168.2.33", "172.16.1.7",
]


def generate_logs() -> List[Dict]:
    """Generate all synthetic access logs based on traffic profiles."""
    now = datetime.utcnow()
    all_logs = []

    for path, profile in TRAFFIC_PROFILES.items():
        hit_count = random.randint(profile["min_hits"], profile["max_hits"])
        if hit_count == 0:
            continue

        api_meta = next((a for a in ALL_APIS if a["path"] == path), None)
        method = api_meta["method"] if api_meta else "GET"

        for _ in range(hit_count):
            # Spread timestamps across the window
            # min_days_back ensures zombie timestamps are always old
            min_offset = profile.get("min_days_back", 0) * 86400
            max_offset = profile["days_back"] * 86400
            offset_seconds = random.randint(min_offset, max(min_offset, max_offset))
            timestamp = now - timedelta(seconds=offset_seconds)

            status_code = random.choice(profile["status_dist"]) if profile["status_dist"] else 200
            response_ms = random.randint(12, 800) if status_code == 200 else random.randint(50, 3000)

            all_logs.append({
                "timestamp": timestamp.isoformat(),
                "path": path,
                "method": method,
                "status_code": status_code,
                "response_ms": response_ms,
                "source_ip": random.choice(SOURCE_IPS),
            })

    # Sort by timestamp descending (most recent first)
    all_logs.sort(key=lambda x: x["timestamp"], reverse=True)
    return all_logs


def get_gateway_registry() -> List[Dict]:
    """Return the full API registry with metadata for the gateway."""
    registry = []
    documented_paths = {a["path"] for a in DOCUMENTED_APIS}

    for api in ALL_APIS:
        registry.append({
            "path": api["path"],
            "method": api["method"],
            "is_documented": api["path"] in documented_paths,
            "authentication": api["auth"],
            "encryption": api["encryption"],
            "rate_limiting": api["rate_limit"],
            "pii_exposure": api["pii_exposure"],
            "deployed_date": api["deployed"],
        })

    return registry
