"""
Log Processor — Fetches and aggregates access logs from the fake bank gateway.
Falls back to static demo data if the gateway is unreachable.
"""

import httpx
from datetime import datetime, timedelta
from typing import List, Dict
from collections import defaultdict


GATEWAY_URL = "http://localhost:9000"


class LogProcessor:
    def __init__(self):
        self._cached_raw_logs: List[Dict] = []
        self._aggregated: List[Dict] = []

    def fetch_logs_from_gateway(self) -> bool:
        """Fetch live synthetic logs from the fake bank gateway."""
        try:
            resp = httpx.get(f"{GATEWAY_URL}/gateway/logs", params={"limit": 10000}, timeout=5.0)
            resp.raise_for_status()
            self._cached_raw_logs = resp.json()
            self._aggregate()
            return True
        except Exception as e:
            print(f"[LogProcessor] Gateway unreachable ({e}), using fallback data")
            self._use_fallback()
            return False

    def _aggregate(self):
        """Aggregate raw log entries into per-endpoint summaries."""
        buckets: Dict[str, Dict] = defaultdict(lambda: {
            "path": "",
            "method": "GET",
            "count": 0,
            "last_seen": None,
            "first_seen": None,
            "error_count": 0,
            "avg_response_ms": 0,
            "source_ips": set(),
        })

        for entry in self._cached_raw_logs:
            path = entry["path"]
            ts = entry.get("timestamp", "")
            bucket = buckets[path]
            bucket["path"] = path
            bucket["method"] = entry.get("method", "GET")
            bucket["count"] += 1
            bucket["avg_response_ms"] += entry.get("response_ms", 100)
            bucket["source_ips"].add(entry.get("source_ip", "unknown"))

            if entry.get("status_code", 200) >= 400:
                bucket["error_count"] += 1

            if ts:
                try:
                    dt = datetime.fromisoformat(ts)
                    if bucket["last_seen"] is None or dt > bucket["last_seen"]:
                        bucket["last_seen"] = dt
                    if bucket["first_seen"] is None or dt < bucket["first_seen"]:
                        bucket["first_seen"] = dt
                except ValueError:
                    pass

        # Finalize
        self._aggregated = []
        for path, b in buckets.items():
            if b["count"] > 0:
                b["avg_response_ms"] = round(b["avg_response_ms"] / b["count"])
            b["source_ips"] = list(b["source_ips"])
            if b["last_seen"]:
                b["last_seen"] = b["last_seen"].isoformat()
            if b["first_seen"]:
                b["first_seen"] = b["first_seen"].isoformat()
            self._aggregated.append(b)

    def _use_fallback(self):
        """Static fallback data when gateway is not running."""
        now = datetime.utcnow()
        self._aggregated = [
            {"path": "/api/v1/user/profile",   "method": "GET",  "count": 1402, "last_seen": now.isoformat(), "error_count": 5,  "avg_response_ms": 120, "source_ips": ["10.0.1.15"]},
            {"path": "/api/v1/legacy/export",  "method": "POST", "count": 5,    "last_seen": (now - timedelta(days=40)).isoformat(), "error_count": 2,  "avg_response_ms": 890, "source_ips": ["10.0.2.8"]},
            {"path": "/internal/debug/dump",   "method": "GET",  "count": 89,   "last_seen": now.isoformat(), "error_count": 1,  "avg_response_ms": 45,  "source_ips": ["10.0.3.5"]},
            {"path": "/api/v2/new-feature",    "method": "PUT",  "count": 450,  "last_seen": now.isoformat(), "error_count": 10, "avg_response_ms": 200, "source_ips": ["10.0.1.22"]},
            {"path": "/temp/test-endpoint",    "method": "POST", "count": 1,    "last_seen": (now - timedelta(days=60)).isoformat(), "error_count": 0,  "avg_response_ms": 300, "source_ips": ["192.168.1.10"]},
        ]

    def get_observed_endpoints(self) -> List[Dict]:
        """Returns aggregated endpoint traffic data. Fetches from gateway first."""
        self.fetch_logs_from_gateway()
        return self._aggregated

    def get_raw_logs_for_path(self, path: str) -> List[Dict]:
        """Get raw log entries for a specific endpoint path."""
        return [e for e in self._cached_raw_logs if e["path"] == path]
