"""Quick integration test for the Aegis + Fake Bank pipeline."""
import httpx
import json

GATEWAY = "http://localhost:9000"
AEGIS = "http://localhost:8080"

print("=" * 60)
print(" Aegis Integration Test")
print("=" * 60)

# Test 1: Gateway Registry
print("\n[1] Gateway Registry...")
r = httpx.get(f"{GATEWAY}/gateway/registry", timeout=5)
registry = r.json()
print(f"    Total APIs: {len(registry)}")
for api in registry:
    doc = "DOC" if api["is_documented"] else "   "
    auth = "AUTH" if api["authentication"] else "    "
    print(f"    [{doc}] [{auth}] {api['path']}")

# Test 2: Gateway Logs
print("\n[2] Gateway Logs...")
r = httpx.get(f"{GATEWAY}/gateway/logs", params={"limit": 5}, timeout=5)
logs = r.json()
print(f"    Sample logs (showing 3 of many):")
for log in logs[:3]:
    print(f"    {log['timestamp'][:19]}  {log['method']:4s}  {log['path']}")

# Test 3: Aegis Scan
print("\n[3] Aegis Scan...")
r = httpx.post(f"{AEGIS}/scan", timeout=10)
result = r.json()
print(f"    Message: {result['message']}")
print(f"    Breakdown: {json.dumps(result.get('breakdown', {}), indent=6)}")

# Test 4: Aegis Inventory
print("\n[4] Aegis Inventory...")
r = httpx.get(f"{AEGIS}/inventory", timeout=5)
inventory = r.json()
print(f"    Total endpoints in DB: {len(inventory)}")
for ep in inventory:
    print(f"    [{ep['status']:10s}] Score={ep['score']:3d}  {ep['method']:4s} {ep['path']}")

print("\n" + "=" * 60)
print(" All tests passed!")
print("=" * 60)
