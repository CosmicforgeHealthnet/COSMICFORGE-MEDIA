#!/usr/bin/env python3
"""Shadow verification: read back EVERY migrated KarryGo file through CF Media's compat API, using the
real service credentials from CF Media's .env, exactly as the owning service would. Stdlib only.
Prints counts and ids only, never secrets or file contents.
Usage (on the VPS): python3 karrygo-shadow-verify.py /opt/cosmicforge-media/.env http://127.0.0.1:18200
"""
import base64, hashlib, hmac, json, secrets, subprocess, sys, time, urllib.request, urllib.error

env_path, base = sys.argv[1], sys.argv[2].rstrip("/")
env = dict(l.rstrip("\n").split("=", 1) for l in open(env_path) if "=" in l and not l.startswith("#"))
def pairs(v): return dict(p.strip().replace(":", "=", 1).split("=", 1) for p in v.split(",") if p.strip())
tokens, secrets_ = pairs(env.get("MEDIA_FILE_SERVICE_TOKENS", "")), pairs(env.get("MEDIA_FILE_SERVICE_SECRETS", ""))
jwt_secret = env.get("PARTNER_JWT_SECRET", "")

def sql(q):
    out = subprocess.run(["docker", "exec", "cfmedia-postgres", "psql", "-U", "cfmedia", "-d", "cfmedia", "-At", "-c",
                          f"select coalesce(json_agg(t),'[]') from ({q}) t"], capture_output=True, text=True, check=True).stdout
    return json.loads(out)

def call(method, path, headers=None, body=b""):
    req = urllib.request.Request(base + path, data=body if method != "GET" else None, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def partner_jwt(pid):
    h, p = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()), b64u(json.dumps({"partner_id": pid, "exp": int(time.time()) + 300}).encode())
    return f"{h}.{p}.{b64u(hmac.new(jwt_secret.encode(), f'{h}.{p}'.encode(), hashlib.sha256).digest())}"

def signed(service, method, path, org, body=b"", extra=None):
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    canon = "\n".join(["2", service, method, path, ts, nonce, hashlib.sha256(body).hexdigest()])
    sig = hmac.new(secrets_[service].encode(), canon.encode(), hashlib.sha256).hexdigest()
    h = {"X-Service-Name": service, "X-Service-Timestamp": ts, "X-Service-Nonce": nonce, "X-Service-Signature-Version": "2",
         "X-Service-Signature": sig, "X-Organization-ID": org}
    h.update(extra or {})
    return call(method, path, h, body)

results, problems = {}, []
def tally(kind, ok, ident, why=""):
    results[f"{kind}:{'OK' if ok else 'FAIL'}"] = results.get(f"{kind}:{'OK' if ok else 'FAIL'}", 0) + 1
    if not ok: problems.append(f"{kind} {ident} {why}")
sha = lambda b: hashlib.sha256(b).hexdigest()

for a in sql("select id::text, owner_service, owner_id, purpose, checksum_sha256, size_bytes from karrygo.media_assets where deleted_at is null"):
    svc = a["owner_service"]
    if svc == "partner-service": h = {"Authorization": "Bearer " + partner_jwt(a["owner_id"])}
    elif svc in tokens: h = {"Authorization": "Bearer " + tokens[svc], "X-Karrygo-Service": svc}
    else: tally("legacy_content", False, a["id"], f"no credential for {svc}"); continue
    st, body = call("GET", f"/api/v1/media-files/files/{a['id']}/content", h)
    tally("legacy_content", st == 200 and sha(body) == a["checksum_sha256"].lower() and len(body) == a["size_bytes"], a["id"], f"status {st}")
    st, meta = call("GET", f"/api/v1/media-files/files/{a['id']}", h)
    m = json.loads(meta).get("data", {}) if st == 200 else {}
    tally("legacy_metadata", st == 200 and m.get("id") == a["id"] and m.get("checksum_sha256") == a["checksum_sha256"], a["id"], f"status {st}")
    if a["purpose"] == "profile_photo":
        st, body = call("GET", f"/api/v1/media-files/{a['id']}/download")
        tally("public_download", st == 200 and sha(body) == a["checksum_sha256"].lower(), a["id"], f"status {st}")

for o in sql("select id, organization_id, owner_service, checksum_sha256 from karrygo.media_objects where upload_status='COMPLETED' and deletion_state='ACTIVE'"):
    svc, org = o["owner_service"], o["organization_id"]
    if svc not in secrets_: tally("private_content", False, o["id"], f"no secret for {svc}"); continue
    p = f"/api/v1/media-files/internal/media/objects/{o['id']}"
    st, g = signed(svc, "POST", p + "/download-authorizations", org)
    if st != 200: tally("private_content", False, o["id"], f"grant status {st} {g[:80]!r}"); continue
    tok = json.loads(g)["data"]["downloadToken"]
    st, body = signed(svc, "GET", p + "/content", org, extra={"X-Download-Token": tok})
    tally("private_content", st == 200 and sha(body) == o["checksum_sha256"].lower(), o["id"], f"status {st}")
    st, _ = signed(svc, "GET", p, "org_not_the_owner")
    tally("private_tenant_isolation", st == 404, o["id"], f"status {st}")

print(json.dumps({"results": results, "problems": problems}, indent=2))
sys.exit(1 if problems else 0)
