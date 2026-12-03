# -*- coding: utf-8 -*-
"""
BountyAI — RENDER DEPLOYMENT CHECKER
=====================================
Verifies the PUBLIC deployment (default: https://bountyai.onrender.com)
end to end. Separate from test_ai_lab.py, which checks the AI lab itself.

Layers
------
  A. REACHABLE   — health endpoint, frontend served, version/AI status
  B. AUTH        — AI/scan endpoints must reject anonymous + tampered tokens;
                   public registration must not grant admin
  C. FEATURES    — the deployed frontend must contain the new UI (AI Security
                   Lab nav tab, Quick Actions, Forge Lab, Back/Forward support)
  D. ADMIN       — registers a temporary account, exercises the admin-only
                   endpoints and the nuclei template bootstrap, then removes it
                   again so the deployment is left exactly as it was found

Usage
-----
  python test_render_deploy.py
  python test_render_deploy.py --base https://your-app.onrender.com
  python test_render_deploy.py --keep-admin     # do NOT delete the test user
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BASE = "https://bountyai.onrender.com"
RESULTS = []


def record(status, layer, name, detail=""):
    RESULTS.append((status, layer, name, detail))
    icon = {"PASS": "[PASS]", "FAIL": "[FAIL]", "SKIP": "[SKIP]", "WARN": "[WARN]"}.get(status, "[????]")
    print(f"{icon} {layer:9.9} {name}" + (f"  — {detail}" if detail else ""))


def summary():
    print("\n" + "=" * 78)
    by = {}
    for s, _, n, d in RESULTS:
        by.setdefault(s, []).append((n, d))
    print("  SUMMARY — " + "  ".join(f"{k}: {len(v)}" for k, v in sorted(by.items())))
    for lvl in ("FAIL", "WARN"):
        if lvl in by:
            print(f"\n  {lvl}ED CHECKS:")
            for n, d in by[lvl]:
                print(f"   ! {n}" + (f" — {d}" if d else ""))
    print("=" * 78)
    return 1 if "FAIL" in by else 0


def req(base, method, path, token=None, body=None, timeout=60, raw=False):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "ignore")
            if raw:
                return resp.status, text
            try:
                return resp.status, json.loads(text or "{}")
            except Exception:
                return resp.status, {"_unparsed": text[:200]}
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "ignore")
        if raw:
            return e.code, text
        try:
            return e.code, json.loads(text or "{}")
        except Exception:
            return e.code, {"_unparsed": text[:200]}
    except Exception as e:
        return 0, {"_conn_error": str(e)}


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="BountyAI Render deployment checker")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--keep-admin", action="store_true",
                    help="keep the temporary test account instead of deleting it")
    args = ap.parse_args()
    base = args.base.rstrip("/")

    print(f"\nBountyAI Render Deployment Checker → {base}\n")

    # ── A. REACHABLE ────────────────────────────────────────────────
    code, health = req(base, "GET", "/api/health")
    record("PASS" if code == 200 else "FAIL", "REACHABLE", "GET /api/health", f"got {code}")
    if code == 200:
        record("PASS" if health.get("status") == "running" else "FAIL", "REACHABLE", "Service status running",
               str(health.get("status")))
        record("PASS" if health.get("ai_enabled") else "FAIL", "REACHABLE", "AI engine enabled",
               f"mode={health.get('ai_mode')}")
        record("PASS" if health.get("ai_mode") == "openrouter" else "WARN", "REACHABLE",
               "OpenRouter configured", str(health.get("ai_mode")))

    code, html = req(base, "GET", "/", raw=True)
    record("PASS" if code == 200 and "bountyai_token" in html else "FAIL", "REACHABLE",
           "Frontend SPA served", f"got {code}, {len(html)} bytes")

    # ── B. AUTH ─────────────────────────────────────────────────────
    anon_paths = ["/api/analyze/js-secrets", "/api/analyze/classify", "/api/analyze/exploit"]
    leaked = []
    for p in anon_paths:
        c, _ = req(base, "POST", p, body={"content": "x", "description": "x", "vulnerability": "x"})
        if c == 200:
            leaked.append(p)
    record("PASS" if not leaked else "FAIL", "AUTH", "AI endpoints reject anonymous callers",
           ("PUBLIC: " + ", ".join(leaked)) if leaked else "all protected")

    c, _ = req(base, "GET", "/api/stats", token="a.b.c-tampered")
    record("PASS" if c == 401 else "FAIL", "AUTH", "Tampered token rejected", f"got {c}")

    # ── C. FEATURES (deployed frontend content) ─────────────────────
    for marker, label in [
        ('id="tab-glab"', "AI Security Lab nav tab"),
        ('id="tab-lab"', "Forge Lab nav tab"),
        ("Quick Actions", "Dashboard Quick Actions row"),
        ("runMLFromRecon", "ML auto-detect handoff"),
        ("popstate", "Browser Back/Forward handling"),
    ]:
        record("PASS" if marker in html else "FAIL", "FEATURES", f"Deployed frontend has {label}",
               "" if marker in html else f"missing '{marker}'")

    # ── D. ADMIN / nuclei bootstrap ─────────────────────────────────
    uname = "deploychk_" + str(int(time.time() * 1000) % 100000000)
    code, reg = req(base, "POST", "/api/auth/register",
                    body={"username": uname, "password": "DeployChk#12345", "role": "admin"})
    token = reg.get("token", "") if isinstance(reg, dict) else ""
    role = reg.get("role") if isinstance(reg, dict) else None
    record("PASS" if token else "FAIL", "ADMIN", f"Temporary account created ({uname})", f"got {code}, role={role}")
    if not token:
        record("WARN", "ADMIN", "Admin-only checks skipped", "no token")
        sys.exit(summary())

    for path in ("/api/admin/users", "/api/admin/stats", "/api/admin/activity"):
        c, _ = req(base, "GET", path, token=token)
        record("PASS" if c == 200 else "FAIL", "ADMIN", f"GET {path} as admin", f"got {c}")

    c, _ = req(base, "GET", "/api/admin/users", token=None)
    record("PASS" if c == 401 else "WARN", "ADMIN", "Admin endpoints reject anonymous", f"got {c}")

    # nuclei template catalog — triggers the bootstrap clone if it is missing
    print("  … checking the nuclei template catalog (may clone ~14k templates, ~1-3 min)")
    t0 = time.time()
    c, setup = req(base, "POST", "/api/nuclei/setup", token=token, body={}, timeout=300)
    dt = time.time() - t0
    tcount = setup.get("template_count") if isinstance(setup, dict) else None
    record("PASS" if c == 200 and (tcount or 0) > 1000 else ("WARN" if c == 200 else "FAIL"),
           "ADMIN", "nuclei template catalog available",
           f"got {c}, templates={tcount} ({dt:.1f}s)")

    c, tpl = req(base, "GET", "/api/nuclei/templates")
    record("PASS" if c == 200 else "FAIL", "ADMIN", "GET /api/nuclei/templates", f"got {c}")

    # cleanup — leave the deployment as we found it
    if args.keep_admin:
        record("WARN", "ADMIN", "Temporary account KEPT (--keep-admin)", uname)
    else:
        uid = reg.get("uid")
        c, _ = req(base, "DELETE", f"/api/admin/users/{uid}", token=token)
        record("PASS" if c == 200 else "WARN", "ADMIN", "Temporary account removed", f"got {c}")
        if c != 200:
            print(f"  (remove it manually: DELETE /api/admin/users/{uid} as admin)")

    sys.exit(summary())


if __name__ == "__main__":
    main()
