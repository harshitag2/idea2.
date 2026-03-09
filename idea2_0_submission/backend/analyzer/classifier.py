"""
API Classifier — Determines API status based on documentation state and traffic patterns.

Classification Logic:
  Active:    Documented + recent traffic (>50 hits in last 30 days)
  Zombie:    Documented + stale traffic (last activity >30 days ago OR <10 hits total)
  Orphaned:  Documented + zero traffic (never observed in logs)
  Shadow:    Undocumented + observed in traffic logs
  Deprecated: Manually decommissioned
"""

from datetime import datetime, timedelta
from typing import List, Dict, Optional, Set


ZOMBIE_DAYS_THRESHOLD = 30       # No traffic in this many days = zombie
ZOMBIE_COUNT_THRESHOLD = 10      # Fewer than this many total hits = zombie


class APIClassifier:
    def classify(self, documented_paths: List[str], observed_traffic: List[Dict]) -> List[Dict]:
        """
        Classify all APIs by cross-referencing documented endpoints with observed traffic.
        
        Args:
            documented_paths: List of endpoint paths from gateway registry marked as documented
            observed_traffic: Aggregated traffic data from LogProcessor
            
        Returns:
            List of classification dicts with path, status, reason, and traffic_summary
        """
        results = []
        now = datetime.utcnow()
        observed_map = {t["path"]: t for t in observed_traffic}
        documented_set: Set[str] = set(documented_paths)

        # 1) Check all documented APIs
        for path in documented_paths:
            if path in observed_map:
                traffic = observed_map[path]
                count = traffic.get("count", 0)
                last_seen_str = traffic.get("last_seen")
                days_since_last_seen = self._calc_days_ago(last_seen_str, now)

                traffic_summary = {
                    "total_hits": count,
                    "last_seen": last_seen_str,
                    "days_inactive": days_since_last_seen,
                    "error_count": traffic.get("error_count", 0),
                    "avg_response_ms": traffic.get("avg_response_ms", 0),
                }

                if days_since_last_seen is not None and days_since_last_seen > ZOMBIE_DAYS_THRESHOLD:
                    results.append({
                        "path": path,
                        "status": "zombie",
                        "reason": f"No traffic in {days_since_last_seen} days (threshold: {ZOMBIE_DAYS_THRESHOLD}d)",
                        "traffic_summary": traffic_summary,
                    })
                elif count < ZOMBIE_COUNT_THRESHOLD:
                    results.append({
                        "path": path,
                        "status": "zombie",
                        "reason": f"Only {count} total hits detected (threshold: {ZOMBIE_COUNT_THRESHOLD})",
                        "traffic_summary": traffic_summary,
                    })
                else:
                    results.append({
                        "path": path,
                        "status": "active",
                        "reason": f"Healthy traffic: {count} hits, last seen {days_since_last_seen or 0}d ago",
                        "traffic_summary": traffic_summary,
                    })
            else:
                # Documented but absolutely no traffic
                results.append({
                    "path": path,
                    "status": "orphaned",
                    "reason": "Documented in registry but zero traffic observed",
                    "traffic_summary": {"total_hits": 0, "last_seen": None, "days_inactive": None, "error_count": 0, "avg_response_ms": 0},
                })

        # 2) Check for Shadow APIs (observed but NOT documented)
        for path, traffic in observed_map.items():
            if path not in documented_set:
                count = traffic.get("count", 0)
                last_seen_str = traffic.get("last_seen")
                results.append({
                    "path": path,
                    "status": "shadow",
                    "reason": f"Undocumented endpoint with {count} hits observed in traffic",
                    "traffic_summary": {
                        "total_hits": count,
                        "last_seen": last_seen_str,
                        "days_inactive": self._calc_days_ago(last_seen_str, now),
                        "error_count": traffic.get("error_count", 0),
                        "avg_response_ms": traffic.get("avg_response_ms", 0),
                    },
                })

        return results

    @staticmethod
    def _calc_days_ago(iso_str: Optional[str], now: datetime) -> Optional[int]:
        """Calculate how many days ago a timestamp was."""
        if not iso_str:
            return None
        try:
            dt = datetime.fromisoformat(iso_str)
            delta = now - dt
            return max(0, delta.days)
        except (ValueError, TypeError):
            return None
