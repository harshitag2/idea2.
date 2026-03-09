"""Direct classification debug — writes to file to avoid log noise."""
import httpx, json, sys
from collections import defaultdict
from datetime import datetime

GATEWAY = "http://localhost:9000"
out = []

def log(msg): out.append(msg)

try:
    r = httpx.get(f"{GATEWAY}/gateway/logs", params={"limit": 2000}, timeout=5)
    logs = r.json()
    r2 = httpx.get(f"{GATEWAY}/gateway/registry", timeout=5)
    registry = r2.json()
except Exception as e:
    with open("debug_output.txt", "w") as f: f.write(f"Gateway error: {e}")
    sys.exit(1)

buckets = defaultdict(lambda: {"count": 0, "last_seen": None, "method": "GET"})
for entry in logs:
    path = entry["path"]
    buckets[path]["count"] += 1
    buckets[path]["path"] = path
    buckets[path]["method"] = entry.get("method", "GET")
    ts = entry.get("timestamp", "")
    if ts:
        dt = datetime.fromisoformat(ts)
        if buckets[path]["last_seen"] is None or dt > buckets[path]["last_seen"]:
            buckets[path]["last_seen"] = dt

now = datetime.utcnow()
log("=== Aggregated Traffic ===")
for path in sorted(buckets.keys()):
    b = buckets[path]
    days = (now - b["last_seen"]).days if b["last_seen"] else "N/A"
    log(f"  {path:45s}  hits={b['count']:5d}  last_seen_days_ago={days}")

doc_paths = [r["path"] for r in registry if r.get("is_documented")]
log(f"\n=== Documented Paths ({len(doc_paths)}) ===")
for p in doc_paths:
    log(f"  {p:45s}  has_traffic={p in buckets}")

observed = []
for path, b in buckets.items():
    observed.append({
        "path": path, "method": b["method"], "count": b["count"],
        "last_seen": b["last_seen"].isoformat() if b["last_seen"] else None,
    })

sys.path.insert(0, ".")
from analyzer.classifier import APIClassifier
classifier = APIClassifier()
results = classifier.classify(doc_paths, observed)

log(f"\n=== Classification Results ===")
for r in results:
    log(f"  [{r['status']:10s}] {r['path']:45s}  {r['reason']}")

with open("debug_output.txt", "w") as f:
    f.write("\n".join(out))
print("Wrote debug_output.txt")
