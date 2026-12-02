import subprocess, json, urllib.request, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
p = subprocess.run(["git", "credential", "fill"], input="protocol=https\nhost=github.com\n\n", capture_output=True, text=True)
tok = [l[9:] for l in p.stdout.splitlines() if l.startswith("password=")][0]
H = {"User-Agent": "x", "Authorization": "Bearer " + tok}
req = urllib.request.Request("https://api.github.com/repos/proxea/proxea/actions/workflows/demo-smoke.yml/runs?per_page=1", headers=H)
r = json.load(urllib.request.urlopen(req, timeout=15))
run = r["workflow_runs"][0]
print(run["head_sha"][:7], run["status"], run["conclusion"], "id", run["id"])
req2 = urllib.request.Request("https://api.github.com/repos/proxea/proxea/actions/runs/" + str(run["id"]) + "/jobs", headers=H)
r2 = json.load(urllib.request.urlopen(req2, timeout=15))
for job in r2["jobs"]:
    for s in job["steps"]:
        print(" ", s["status"][:4], s.get("conclusion") or "....", "::", s["name"][:70])
