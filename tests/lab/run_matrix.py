#!/usr/bin/env python3
"""Runs the Watchtower pipeline against the test laboratory and writes the test matrix.

Everything in the matrix comes from Watchtower's own API after real scans by the real tools: this
script only starts scans, switches lab state (DNS zone, an environment on or off) and compares what
Watchtower recorded with tests/lab/expected.json. It invents nothing; a check that cannot be
evaluated is reported as FAIL with the reason.

Run on the lab host:  ./lab.sh matrix          (or: python3 run_matrix.py [--skip-full])
Needs: the lab up (./lab.sh up clean exposed redis httpd grafana thinkphp) and the test copy of
Watchtower up (./lab.sh watchtower up), freshly created (no account yet).
"""
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get("WATCHTOWER_URL", "http://127.0.0.1:8080")
SINK = os.environ.get("SINK_URL", "http://127.0.0.1:8081")
EMAIL, PASSWORD = "lab-admin@example.com", "lab-only-correct-horse-battery-staple"
EXPECTED = json.load(open(os.path.join(HERE, "expected.json")))
rows = []  # (area, check, expected, actual, ok)
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf = ""


def call(method, path, body=None, raw=False, base=BASE):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Accept", "application/json")
    req.add_header("Origin", BASE)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if csrf and method != "GET":
        req.add_header("X-CSRF-Token", csrf)
    try:
        with opener.open(req, timeout=60) as r:
            txt = r.read().decode()
            return r.status, (txt if raw else (json.loads(txt) if txt else None))
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try:
            return e.code, json.loads(txt)
        except ValueError:
            return e.code, txt


def must(method, path, body=None, want=(200, 201, 202)):
    st, out = call(method, path, body)
    if st not in want:
        sys.exit(f"{method} {path} -> {st}: {out}")
    return out


def record(area, check, expected, actual, ok):
    rows.append((area, check, str(expected), str(actual), bool(ok)))
    print(("PASS " if ok else "FAIL ") + f"[{area}] {check}: expected {expected}; actual {actual}", flush=True)


def lab(*args):
    subprocess.run([os.path.join(HERE, "lab.sh"), *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def scan(pid, label, timeout=7200):
    t0 = time.time()
    s = must("POST", f"/api/v1/projects/{pid}/scans")
    sid = s["id"]
    last = ""
    while time.time() - t0 < timeout:
        d = must("GET", f"/api/v1/scans/{sid}")
        sc = d["scan"]
        step = sc.get("current_step") or ""
        if step != last and "%" in step:
            last = step
        if sc["state"] not in ("QUEUED", "RUNNING"):
            dur = int(time.time() - t0)
            print(f"  scan '{label}': {sc['state']} in {dur}s", flush=True)
            return sid, sc, d, dur, last
        time.sleep(4)
    sys.exit(f"scan {label} did not finish in {timeout}s")


def execs(detail):
    return {f"{e['tool_id']}:{e['input']}": e for e in detail.get("executions", detail.get("tool_executions", []))}


def assets(pid, **f):
    q = "&".join(f"{k}={urllib.request.quote(str(v))}" for k, v in {"project_id": pid, "limit": 200, **f}.items())
    return must("GET", f"/api/v1/assets?{q}")["items"]


def vulns(pid, **f):
    q = "&".join(f"{k}={v}" for k, v in {"project_id": pid, "limit": 1000, **f}.items())
    return must("GET", f"/api/v1/vulnerabilities?{q}")["items"]


def sink_requests():
    st, out = call("GET", "/__requests", base=SINK)
    return out or []


def main():
    global csrf
    skip_full = "--skip-full" in sys.argv
    st = must("GET", "/api/v1/setup/status")
    if st.get("needs_setup", st.get("setup_required", True)):
        token = os.environ.get("SETUP_TOKEN", "")
        must("POST", "/api/v1/setup", {"setup_token": token, "email": EMAIL, "display_name": "Lab Admin", "password": PASSWORD})
    sess = must("POST", "/api/v1/auth/login", {"email": EMAIL, "password": PASSWORD})
    csrf = sess.get("csrf_token") or must("GET", "/api/v1/auth/session")["csrf_token"]

    # ---- tools: point DNS at the lab, bound the port list ----
    for _ in range(40):
        tl = {t["id"]: t for t in must("GET", "/api/v1/tools")["items"]}
        if all(tl[i]["health"] == "ok" for i in ("dnsx", "naabu", "httpx", "nuclei")):
            break
        time.sleep(3)
    record("tools", "nuclei detected by the worker", EXPECTED["nuclei_version"], ",".join(w["version"] for w in tl["nuclei"]["workers"]),
           any(w["version"] == EXPECTED["nuclei_version"] for w in tl["nuclei"]["workers"]))
    must("PATCH", "/api/v1/tools/dnsx", {"config": {**tl["dnsx"]["config"], "resolvers": ["10.214.88.53"]}})
    # The lab has no route to the Internet, so the tools that only ask Internet services cannot work here.
    for offline in ("crtsh", "wayback", "amass"):
        if offline in tl:
            must("PATCH", f"/api/v1/tools/{offline}", {"enabled": False})
    must("PATCH", "/api/v1/tools/naabu", {"config": {**tl["naabu"]["config"], "ports": ["22", "80", "443", "6379", "8080"]}})
    # The lab is ours and local: let Nuclei go as fast as the settings allow (the default is 100 requests/second).
    must("PATCH", "/api/v1/tools/nuclei", {"config": {**tl["nuclei"]["config"], "rate_limit": 500, "concurrency": 50, "bulk_size": 50}})
    st, _ = call("PATCH", "/api/v1/tools/nuclei", {"config": {**tl["nuclei"]["config"], "exclude_tags": ["-x; id"]}})
    record("tools", "a malformed template tag is rejected", 422, st, st == 422)

    # ---- notifications: a Mattermost-style webhook and a Telegram bot, both pointed at the sink ----
    must("POST", "/api/v1/notification-channels", {"kind": "mattermost", "name": "Lab Mattermost", "secret": "http://10.214.88.90:9000/hooks/lab-mm", "vuln_min_severity": "high"})
    must("POST", "/api/v1/notification-channels", {"kind": "telegram", "name": "Lab Telegram", "secret": "123456789:LABlabLABlabLABlabLABlabLABlabLAB", "config": {"chat_id": "-1001234567890"}, "vuln_min_severity": "critical"})

    # ---- project: fast policy so that the repeated scans stay short ----
    names = EXPECTED["explicit_targets"]
    proj = must("POST", "/api/v1/projects", {
        "name": "Vuln Lab", "targets": [{"value": "vulnlab.test"}] + [{"value": n + ".vulnlab.test", "include_subdomains": False} for n in names],
        "max_intrusiveness": 3, "scan_interval_seconds": None, "inactive_after_misses": 1, "notify_baseline": True,
        "tools": {"subfinder": False, "dnsx-bruteforce": True, "dnsx": True, "naabu": True, "httpx": True, "nuclei": True},
        "vuln_policy": {"include_tags": EXPECTED["fast_policy_tags"]}})
    pid = proj["id"]

    # ================= scan 1: discovery, ports, HTTP, vulnerability assessment =================
    sid1, sc1, d1, dur1, _ = scan(pid, "1 baseline")
    ex = execs(d1)
    record("pipeline", "scan 1 state", "COMPLETED", sc1["state"], sc1["state"] == "COMPLETED")
    up = ex.get("nuclei:update templates", {})
    record("templates", "templates installed before the first check", "COMPLETED + 'Templates installed'", f"{up.get('state')} {up.get('detail')}",
           up.get("state") == "COMPLETED" and "Templates" in (up.get("detail") or ""))
    chk = ex.get("nuclei:check for vulnerabilities", {})
    record("pipeline", "vulnerability check completed and describes its coverage", "COMPLETED, detail names hosts checked and skipped", f"{chk.get('state')}: {chk.get('detail')}",
           chk.get("state") == "COMPLETED" and "checked with templates" in (chk.get("detail") or ""))
    ns = must("GET", "/api/v1/nuclei")
    record("templates", "catalogue indexed", "> 5000 templates, version recorded", f"{ns['templates_total']} templates, {ns['templates_version']}", ns["templates_total"] > 5000 and ns["templates_version"])
    tpl = must("GET", "/api/v1/nuclei/templates?q=CVE-2021-41773")
    hit = [t for t in tpl["items"] if t["id"] == "CVE-2021-41773"]
    record("templates", "catalogue search finds CVE-2021-41773 with severity and tags", "critical or high, tag cve", f"{hit[0]['severity']} {hit[0]['tags'][:4]}" if hit else "not found",
           bool(hit) and "cve" in hit[0]["tags"])

    hosts = {a["value"]: a for a in assets(pid, type="subdomain")}
    hosts.update({a["value"]: a for a in assets(pid, type="root_domain")})
    found = sorted(n.split(".")[0] for n in hosts if n.endswith(".vulnlab.test"))
    for n in EXPECTED["bruteforce_finds"]:
        record("discovery", f"brute force finds {n}.vulnlab.test", "asset exists, in scope", "present" if n in found else "absent", n in found)
    for n, code in EXPECTED["http_status"].items():
        p = (hosts.get(n + ".vulnlab.test") or {}).get("profile") or {}
        actual = p.get("http_status") if p.get("http_up") else ("no HTTP" if p.get("http_checked_at") else "not probed")
        record("http", f"{n}.vulnlab.test status", code, actual, actual == code)
    for expr, want in EXPECTED["status_filters"].items():
        got = sorted(a["value"].split(".")[0] for a in assets(pid, http_status=expr) if a["value"].endswith(".vulnlab.test"))
        record("filter", f"http_status={expr}", sorted(want), got, got == sorted(want))
    mail = (hosts.get("mail.vulnlab.test") or {}).get("profile") or {}
    record("ports", "mail.vulnlab.test: port 6379 open, no web server", "[6379], no HTTP", f"{mail.get('ports')}, http_up={mail.get('http_up')}", mail.get("ports") == [6379] and not mail.get("http_up"))
    ok_p = (hosts.get("ok.vulnlab.test") or {}).get("profile") or {}
    record("ports", "ok.vulnlab.test: gateway ports", "[80, 8080]", ok_p.get("ports"), ok_p.get("ports") == [80, 8080])

    v1 = vulns(pid)
    by_host = {}
    for v in v1:
        by_host.setdefault(v["host"], []).append(v)
    for host, exp in EXPECTED["findings"].items():
        got = sorted({v["template_id"] for v in by_host.get(host, [])})
        if exp["expect"] == "none":
            record("vulnerabilities", f"{host}: no finding (negative control)", "none", got or "none", not got)
        else:
            okk = any(any(t.startswith(pref) for pref in exp["any_of_prefix"]) for t in got)
            record("vulnerabilities", f"{host}: {exp['what']}", "one of " + ", ".join(exp["any_of_prefix"]), got or "none", okk)
    record("normalization", "every finding carries template and engine versions", "all", f"{sum(1 for v in v1 if v['templates_version'] and v['engine_version'])} of {len(v1)}",
           v1 and all(v["templates_version"] and v["engine_version"] for v in v1))
    keys = [(v["host"], v["template_id"], v["matcher"], v["matched_at"]) for v in v1]
    record("deduplication", "no duplicate finding rows after scan 1", "unique", f"{len(keys)} rows, {len(set(keys))} unique", len(keys) == len(set(keys)))

    rep = must("GET", f"/api/v1/projects/{pid}/vulnerability-report")
    cov = rep["coverage"]
    record("report", "project report: coverage adds up", "checked + skipped + incomplete + not assessed = hosts", cov, cov["checked"] + cov["skipped"] + cov["incomplete"] + cov["not_assessed"] == cov["hosts"] and cov["checked"] > 0)
    rm = {h["host"]: h for h in rep["hosts"]}
    record("report", "mail host listed as not checked with a reason", "skipped: does not answer HTTP", f"{rm.get('mail.vulnlab.test', {}).get('status')}: {rm.get('mail.vulnlab.test', {}).get('detail')}",
           rm.get("mail.vulnlab.test", {}).get("status") == "skipped")
    st, md = call("GET", f"/api/v1/projects/{pid}/vulnerability-report?format=md", raw=True)
    record("report", "Markdown report downloads and names a finding", "200 with '# Vulnerability assessment report'", f"{st}, {len(md)} bytes", st == 200 and "# Vulnerability assessment report" in md and (not v1 or v1[0]["template_id"] in md))
    open(os.path.join(HERE, "sample-report.md"), "w").write(md)
    if v1:
        a = must("GET", f"/api/v1/assets/{v1[0]['asset_id']}")
        record("asset detail", f"{v1[0]['host']}: assessment status and findings in the asset view", "status checked, findings listed", f"{a.get('assessment', {}).get('status')}, {len(a.get('vulnerabilities', []))} finding(s)",
               a.get("assessment", {}).get("status") == "checked" and len(a.get("vulnerabilities", [])) > 0)

    time.sleep(8)
    reqs = sink_requests()
    mm = [r for r in reqs if "lab-mm" in r["path"] and "Vuln Lab" in r["body"]]
    tg = [r for r in reqs if "/telegram/" in r["path"] and "Vuln Lab" in r["body"]]
    record("notifications", "Mattermost webhook received the scan digest", 1, len(mm), len(mm) == 1)
    record("notifications", "Telegram received the scan digest", 1, len(tg), len(tg) == 1)
    body = mm[0]["body"] if mm else ""
    record("notifications", "new-subdomain alert carries the Nuclei report", "'Nuclei:' lines under new subdomains", "present" if "Nuclei: " in body else "absent", "Nuclei: " in body)

    # ================= scan 2: nothing changed -> no duplicates, nothing announced twice =================
    ev_before = len(must("GET", f"/api/v1/events?project_id={pid}&type=VULNERABILITY_FOUND&limit=200")["items"])
    sid2, sc2, d2, dur2, _ = scan(pid, "2 unchanged")
    v2 = vulns(pid)
    ev_after = len(must("GET", f"/api/v1/events?project_id={pid}&type=VULNERABILITY_FOUND&limit=200")["items"])
    record("deduplication", "repeat scan creates no new finding rows", len(v1), len(v2), len(v2) == len(v1))
    record("deduplication", "repeat scan announces no finding twice", ev_before, ev_after, ev_after == ev_before)
    up2 = execs(d2).get("nuclei:update templates", {})
    record("templates", "templates checked again before the second scan", "COMPLETED, 'up to date' or 'updated'", f"{up2.get('state')} {up2.get('detail')}", up2.get("state") == "COMPLETED")
    if v1:
        one = must("GET", f"/api/v1/vulnerabilities/{v1[0]['id']}")
        record("history", "finding history lists both scans", 2, len(one["sightings"]), len(one["sightings"]) == 2)

    # ================= scan 3: DNS changes (new, removed, moved) =================
    lab("zone", "changed")
    time.sleep(8)
    sid3, sc3, d3, dur3, _ = scan(pid, "3 changed zone")
    evs = must("GET", f"/api/v1/events?project_id={pid}&scan_id={sid3}&limit=200")["items"]
    types = {}
    for e in evs:
        types.setdefault(e["type"], []).append(e["summary"])
    record("dns changes", "new.vulnlab.test discovered", "ASSET_DISCOVERED", [s for s in types.get("ASSET_DISCOVERED", []) if "new.vulnlab" in s][:1] or "none", any("new.vulnlab.test" in s for s in types.get("ASSET_DISCOVERED", [])))
    record("dns changes", "staging.vulnlab.test discovered", "ASSET_DISCOVERED", [s for s in types.get("ASSET_DISCOVERED", []) if "staging.vulnlab" in s][:1] or "none", any("staging.vulnlab.test" in s for s in types.get("ASSET_DISCOVERED", [])))
    record("dns changes", "old.vulnlab.test no longer exists", "ASSET_INACTIVE", [s for s in types.get("ASSET_INACTIVE", []) if "old.vulnlab" in s][:1] or "none", any("old.vulnlab.test" in s for s in types.get("ASSET_INACTIVE", [])))
    record("dns changes", "moving.vulnlab.test changed address", "IP_ADDRESS_CHANGED", [s for s in types.get("IP_ADDRESS_CHANGED", []) if "moving.vulnlab" in s][:1] or "none", any("moving.vulnlab.test" in s for s in types.get("IP_ADDRESS_CHANGED", [])))
    time.sleep(8)
    mm3 = [r for r in sink_requests() if "lab-mm" in r["path"] and "Vuln Lab" in r["body"]]
    b3 = mm3[-1]["body"] if len(mm3) >= 2 else ""
    i = b3.find("New subdomain staging.vulnlab.test")
    seg = b3[i:i + 400] if i >= 0 else ""
    record("notifications", "alert for the new staging host includes its findings", "'Nuclei: N finding(s)' under staging.vulnlab.test", seg[:160].replace("\\n", " | ") or "not in the message", "finding(s)" in seg.split("New subdomain", 2)[1] if seg.count("New subdomain") >= 1 and i >= 0 else False)
    j = b3.find("New subdomain new.vulnlab.test")
    seg2 = b3[j:j + 200] if j >= 0 else ""
    record("notifications", "alert for the new clean host says so", "'Nuclei: no findings'", seg2[:120].replace("\\n", " | ") or "not in the message", "Nuclei: no findings" in seg2)

    # ================= scans 4-5: resolution and reopening =================
    target = EXPECTED["resolve_env"]
    before = [v for v in vulns(pid, status="open") if v["host"] == target["host"]]
    lab("down", target["env"])
    time.sleep(5)
    sid4, sc4, d4, dur4, _ = scan(pid, "4 environment stopped")
    after = [v for v in vulns(pid) if v["host"] == target["host"]]
    record("resolution", f"{target['host']}: findings resolved after the application is gone", f"{len(before)} resolved", f"{sum(1 for v in after if v['status'] == 'resolved')} resolved of {len(after)}",
           before and all(v["status"] == "resolved" for v in after))
    ev4 = [e for e in must("GET", f"/api/v1/events?project_id={pid}&scan_id={sid4}&limit=200")["items"] if e["type"] == "VULNERABILITY_RESOLVED"]
    record("resolution", "resolution is announced", "VULNERABILITY_RESOLVED event(s)", len(ev4), len(ev4) >= 1)
    lab("up", target["env"])
    time.sleep(10)
    sid5, sc5, d5, dur5, _ = scan(pid, "5 environment back")
    again = [v for v in vulns(pid, status="open") if v["host"] == target["host"]]
    record("reopening", f"{target['host']}: the same findings are open again (not new rows)", f"{len(before)} open", f"{len(again)} open, ids reused: {sorted(v['id'] for v in again) == sorted(v['id'] for v in before)}",
           len(again) == len(before) and sorted(v["id"] for v in again) == sorted(v["id"] for v in before))
    ev5 = [e for e in must("GET", f"/api/v1/events?project_id={pid}&scan_id={sid5}&limit=200")["items"] if e["type"] == "VULNERABILITY_FOUND"]
    record("reopening", "reopened findings are announced as back", "'back after being resolved'", [e["summary"][-40:] for e in ev5][:1] or "none", any("back after being resolved" in e["summary"] for e in ev5))

    # A template that matches through a different path on a later scan must stay one finding.
    allv = vulns(pid)
    ident = [(v["host"], v["template_id"], v["matcher"], "/".join(v["matched_at"].split("/")[:3])) for v in allv]
    record("normalization", "one finding per host endpoint and template after five scans", "no duplicates, none left resolved", f"{len(ident)} rows, {len(set(ident))} unique, {sum(1 for v in allv if v['status'] == 'resolved')} resolved",
           len(ident) == len(set(ident)) and not any(v["status"] == "resolved" for v in allv))

    # ---- triage ----
    if again:
        st, _ = call("PATCH", f"/api/v1/vulnerabilities/{again[0]['id']}", {"triage": "accepted_risk", "note": ""})
        record("management", "a decision without a reason is refused", 422, st, st == 422)
        must("PATCH", f"/api/v1/vulnerabilities/{again[0]['id']}", {"triage": "accepted_risk", "note": "lab: known and accepted"})
        rep2 = must("GET", f"/api/v1/projects/{pid}/vulnerability-report")
        record("management", "an accepted risk leaves the open count and is counted separately", "accepted_risk = 1", rep2["totals"], rep2["totals"]["accepted_risk"] == 1)

    # ================= wildcard zone + scheduled scan =================
    wp = must("POST", "/api/v1/projects", {"name": "Wild Lab", "targets": [{"value": "wildlab.test"}], "max_intrusiveness": 1, "scan_interval_seconds": 3600,
                                             "tools": {"subfinder": False, "dnsx-bruteforce": True, "dnsx": True}})
    wsc = None
    for _ in range(60):
        items = must("GET", f"/api/v1/scans?project_id={wp['id']}&limit=1")["items"]
        if items and items[0]["state"] not in ("QUEUED", "RUNNING"):
            wsc = items[0]
            break
        time.sleep(3)
    record("scheduling", "a scheduled project gets its first scan by itself", "a finished scan with trigger 'schedule'", f"{(wsc or {}).get('trigger')} {(wsc or {}).get('state')}", bool(wsc) and wsc["trigger"] == "schedule")
    wa = [a["value"] for a in assets(wp["id"], type="subdomain")]
    record("wildcard", "wildcard zone creates no phantom subdomains", "only names with their own address (ns1)", wa or "none", set(wa) <= {"ns1.wildlab.test"})

    # ================= one check with the default (global) policy, for timing and coverage =================
    if not skip_full:
        fp = must("POST", "/api/v1/projects", {"name": "Vuln Lab Full", "targets": [{"value": n + ".vulnlab.test", "include_subdomains": False} for n in EXPECTED["full_policy_targets"]],
                                                 "max_intrusiveness": 3, "scan_interval_seconds": None,
                                                 "tools": {"subfinder": False, "dnsx-bruteforce": False, "dnsx": True, "naabu": True, "httpx": True, "nuclei": True}})
        sidf, scf, df, durf, lastp = scan(fp["id"], "full default policy")
        cf = execs(df).get("nuclei:check for vulnerabilities", {})
        vf = vulns(fp["id"])
        record("default policy", f"full check of {len(EXPECTED['full_policy_targets'])} hosts with the global policy", "COMPLETED", f"{cf.get('state')} in {durf}s (whole scan); {cf.get('detail')}", cf.get("state") == "COMPLETED")
        record("default policy", "findings with the global policy", "at least the expected CVEs", sorted({v['template_id'] for v in vf}), any(v["template_id"].startswith("CVE-2021-41773") for v in vf))
        record("progress", "progress was reported while the check ran", "a percentage in the scan step", lastp or "none seen", "%" in lastp)

    # ---- write the matrix ----
    passed = sum(1 for r in rows if r[4])
    with open(os.path.join(HERE, "MATRIX.md"), "w") as f:
        f.write("# Test laboratory matrix\n\n")
        f.write(f"Generated by `tests/lab/run_matrix.py` on {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}. "
                f"Nuclei {ns['engine_version']}, templates {ns['templates_version']}. **{passed} of {len(rows)} checks passed.**\n\n")
        f.write(f"Scan durations: baseline {dur1}s, unchanged {dur2}s, changed zone {dur3}s, environment stopped {dur4}s, environment back {dur5}s.\n\n")
        f.write("Every \"actual\" value was read from Watchtower's API after real scans; nothing is simulated.\n\n")
        f.write("| Area | Check | Expected | Actual | Result |\n|---|---|---|---|---|\n")
        for area, check, exp, act, ok in rows:
            esc = lambda s: s.replace("|", "\\|").replace("\n", " ")[:300]
            f.write(f"| {area} | {esc(check)} | {esc(exp)} | {esc(act)} | {'PASS' if ok else '**FAIL**'} |\n")
    print(f"\n{passed} of {len(rows)} checks passed; matrix written to tests/lab/MATRIX.md")
    sys.exit(0 if passed == len(rows) else 1)


if __name__ == "__main__":
    main()
