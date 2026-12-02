#!/usr/bin/env python3
"""
gitlab_cis_check.py - read-only, CIS-aligned GitLab hardening audit -> HTML report.

Setup:
    export GITLAB_URL=https://gitlab.example.com
    export GITLAB_TOKEN=glpat-xxxxxxxx       # admin PAT, scope read_api (or --token-file)
Run:
    python3 gitlab_cis_check.py -o report.html [--local] [--max-projects 200] [--insecure]

--local adds host checks (Omnibus install, Linux, run as root on the GitLab server).
Exit code: 0 = done, 1 = error, 2 = at least one High/Critical failure.
Needs only the Python 3.8+ standard library and checks.json next to this script.
"""
import argparse
import datetime as dt
import html
import json
import os
import platform
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

TOOL_VERSION = "1.0.0"
MIN_PW, MAX_SESSION_MIN, ADMIN_MAX, DORMANT_DAYS, MAX_PAT_DAYS = 12, 480, 5, 90, 366
MAX_EV = 40
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
ST_RANK = {"FAIL": 0, "N/A": 1, "PASS": 2}


class ApiError(Exception):
    def __init__(self, code, path):
        super().__init__(f"HTTP {code} on {path}")
        self.code = code


class GitLab:
    def __init__(self, url, token, insecure=False):
        self.base = url.rstrip("/") + "/api/v4"
        self.token = token
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _req(self, path):
        req = urllib.request.Request(self.base + path, headers={
            "PRIVATE-TOKEN": self.token, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.ctx) as r:
                return json.load(r), r.headers
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, path.split("?")[0]) from None
        except (urllib.error.URLError, OSError, ValueError):
            raise ApiError(0, path.split("?")[0]) from None

    def obj(self, path):
        return self._req(path)[0]

    def lst(self, path, limit=5000):
        out, page = [], "1"
        sep = "&" if "?" in path else "?"
        while page:
            data, hdr = self._req(f"{path}{sep}per_page=100&page={page}")
            if not isinstance(data, list):
                return data
            out += data
            if len(out) >= limit:
                return out[:limit]
            page = hdr.get("X-Next-Page") or ""
        return out

    def try_obj(self, path):
        try:
            return self.obj(path), 200
        except ApiError as e:
            return None, e.code

    def try_lst(self, path, limit=5000):
        try:
            return self.lst(path, limit), 200
        except ApiError as e:
            return None, e.code


CAT, FINDINGS = {}, []


def add(cid, ok, ev=()):
    """ok: True=PASS, False=FAIL, None=N/A (could not be assessed)."""
    status = "N/A" if ok is None else ("PASS" if ok else "FAIL")
    ev = [ev] if isinstance(ev, str) else [str(x) for x in ev]
    if len(ev) > MAX_EV:
        ev = ev[:MAX_EV] + [f"... and {len(ev) - MAX_EV} more"]
    FINDINGS.append({"id": cid, **CAT[cid], "status": status, "evidence": ev})


def na_all(cids, why):
    for c in cids:
        add(c, None, why)


def to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def log(msg):
    print(f"[*] {msg}", file=sys.stderr)


# ---------------------------------------------------------------- instance
def instance_checks(s):
    ids = [f"GL-INST-{i:02d}" for i in range(1, 16)]
    if s is None:
        return na_all(ids, "Could not read /application/settings (admin token with read_api scope required).")

    def chk(cid, keys, fn):
        miss = [k for k in keys if k not in s]
        if miss:
            return add(cid, None, "Setting not exposed by this GitLab version: " + ", ".join(miss))
        ok, ev = fn()
        add(cid, ok, ev)

    chk("GL-INST-01", ["signup_enabled"], lambda: (not s["signup_enabled"], f"signup_enabled = {s['signup_enabled']}"))
    chk("GL-INST-02", ["require_two_factor_authentication"], lambda: (
        bool(s["require_two_factor_authentication"]),
        f"require_two_factor_authentication = {s['require_two_factor_authentication']}; "
        f"two_factor_grace_period = {s.get('two_factor_grace_period')}h"))
    chk("GL-INST-03", ["minimum_password_length"], lambda: (
        (to_int(s["minimum_password_length"]) or 0) >= MIN_PW,
        f"minimum_password_length = {s['minimum_password_length']} (required >= {MIN_PW})"))
    chk("GL-INST-04", ["session_expire_delay"], lambda: (
        (to_int(s["session_expire_delay"]) or 10 ** 9) <= MAX_SESSION_MIN,
        f"session_expire_delay = {s['session_expire_delay']} minutes (required <= {MAX_SESSION_MIN})"))

    def branch():
        d = s.get("default_branch_protection_defaults")
        if isinstance(d, dict) and d:
            pushers = [x.get("access_level") for x in d.get("allowed_to_push", []) if isinstance(x, dict)]
            ok = not d.get("allow_force_push") and 30 not in pushers
            return ok, "default_branch_protection_defaults = " + json.dumps(d)
        v = to_int(s.get("default_branch_protection"))
        return (None if v is None else v >= 2), f"default_branch_protection = {s.get('default_branch_protection')} (2 or higher required)"
    chk("GL-INST-05", [], branch)
    chk("GL-INST-06", ["restricted_visibility_levels"], lambda: (
        "public" in s["restricted_visibility_levels"], f"restricted_visibility_levels = {s['restricted_visibility_levels']}"))
    chk("GL-INST-07", ["default_project_visibility"], lambda: (
        s["default_project_visibility"] != "public", f"default_project_visibility = {s['default_project_visibility']}"))
    chk("GL-INST-08", ["allow_local_requests_from_web_hooks_and_services"], lambda: (
        not s["allow_local_requests_from_web_hooks_and_services"],
        f"allow_local_requests_from_web_hooks_and_services = {s['allow_local_requests_from_web_hooks_and_services']}"))
    chk("GL-INST-09", ["admin_mode"], lambda: (bool(s["admin_mode"]), f"admin_mode = {s['admin_mode']}"))

    def ssh():
        r, d = to_int(s.get("rsa_key_restriction")), to_int(s.get("dsa_key_restriction"))
        bad = []
        if r is not None and (r == 0 or 0 < r < 2048):
            bad.append("RSA keys below 2048 bits (or unrestricted) are allowed")
        if d is not None and d != -1:
            bad.append("DSA keys are allowed")
        return (not bad), [f"rsa_key_restriction = {r} (0 = unrestricted, -1 = forbidden)",
                           f"dsa_key_restriction = {d}"] + bad
    chk("GL-INST-10", ["rsa_key_restriction", "dsa_key_restriction"], ssh)
    chk("GL-INST-11", ["auto_devops_enabled"], lambda: (
        not s["auto_devops_enabled"], f"auto_devops_enabled = {s['auto_devops_enabled']}"))
    chk("GL-INST-12", ["default_artifacts_expire_in"], lambda: (
        str(s["default_artifacts_expire_in"]).strip().lower() not in ("0", "never", ""),
        f"default_artifacts_expire_in = '{s['default_artifacts_expire_in']}' ('0' means never)"))
    chk("GL-INST-13", ["deactivate_dormant_users"], lambda: (
        bool(s["deactivate_dormant_users"]),
        f"deactivate_dormant_users = {s['deactivate_dormant_users']}; "
        f"period = {s.get('deactivate_dormant_users_period')} days"))

    def email():
        if "email_confirmation_setting" in s:
            return s["email_confirmation_setting"] == "hard", f"email_confirmation_setting = {s['email_confirmation_setting']}"
        if "send_user_confirmation_email" in s:
            return bool(s["send_user_confirmation_email"]), f"send_user_confirmation_email = {s['send_user_confirmation_email']}"
        return None, "E-mail confirmation setting not exposed by this version."
    chk("GL-INST-14", [], email)
    chk("GL-INST-15", ["password_authentication_enabled_for_git"], lambda: (
        not s["password_authentication_enabled_for_git"],
        f"password_authentication_enabled_for_git = {s['password_authentication_enabled_for_git']}"))


# ------------------------------------------------------------ users/tokens
def user_checks(gl, stats):
    users, code = gl.try_lst("/users?active=true&exclude_internal=true")
    if users is None:
        na_all(["GL-USR-01", "GL-USR-02", "GL-USR-03"], f"Could not list users (HTTP {code}); admin token required.")
    else:
        users = [u for u in users if not u.get("bot") and u.get("state", "active") == "active"]
        stats["users"] = len(users)
        today = dt.date.today()
        admins = [u["username"] for u in users if u.get("is_admin") or u.get("admin")]
        add("GL-USR-01", len(admins) <= ADMIN_MAX,
            [f"{len(admins)} active administrator(s) (threshold {ADMIN_MAX})"] + admins)
        if users and "two_factor_enabled" not in users[0]:
            add("GL-USR-02", None, "two_factor_enabled flag not returned by the API for this token.")
        else:
            no2fa = [f"{u['username']}{' [admin]' if (u.get('is_admin') or u.get('admin')) else ''}"
                     for u in users if not u.get("two_factor_enabled")]
            add("GL-USR-02", not no2fa, [f"{len(no2fa)} of {len(users)} active users have no 2FA"] + no2fa)
        dormant = []
        for u in users:
            la = (u.get("last_activity_on") or "")[:10]
            try:
                age = (today - dt.date.fromisoformat(la)).days
                if age > DORMANT_DAYS:
                    dormant.append(f"{u['username']} (last activity {la}, {age} days ago)")
            except ValueError:
                try:
                    created = dt.date.fromisoformat(u.get("created_at", "")[:10])
                    if (today - created).days > DORMANT_DAYS:
                        dormant.append(f"{u['username']} (no recorded activity, created {created})")
                except ValueError:
                    pass
        add("GL-USR-03", not dormant, [f"{len(dormant)} dormant of {len(users)} active users"] + dormant)

    toks, code = gl.try_lst("/personal_access_tokens?state=active")
    if toks is None:
        return add("GL-USR-04", None, f"Could not list personal access tokens (HTTP {code}); needs GitLab 15.5+ and an admin token.")
    bad, today = [], dt.date.today()
    for t in toks:
        exp = t.get("expires_at")
        try:
            days = (dt.date.fromisoformat(exp[:10]) - today).days if exp else None
        except ValueError:
            days = None
        if days is None or days > MAX_PAT_DAYS:
            bad.append(f"{t.get('name')} (user_id={t.get('user_id')}, expires={exp or 'never'}, scopes={','.join(t.get('scopes', []))})")
    add("GL-USR-04", not bad, [f"{len(bad)} of {len(toks)} active tokens lack an expiry or expire more than a year away"] + bad)


# ------------------------------------------------------------ groups/runners
def group_checks(gl, stats):
    groups, code = gl.try_lst("/groups?top_level_only=true&all_available=true", 500)
    if groups is None:
        return na_all(["GL-GRP-01", "GL-GRP-02"], f"Could not list groups (HTTP {code}).")
    stats["groups"] = len(groups)
    no2fa, public, checked = [], [], 0
    for g in groups[:100]:
        d, _ = gl.try_obj(f"/groups/{g['id']}")
        d = d or g
        if "require_two_factor_authentication" in d:
            checked += 1
            if not d["require_two_factor_authentication"]:
                no2fa.append(d.get("full_path", g["id"]))
        if d.get("visibility") == "public":
            public.append(d.get("full_path", g["id"]))
    if not groups:
        add("GL-GRP-01", None, "No top-level groups found.")
    elif not checked:
        add("GL-GRP-01", None, "Group 2FA flag not returned by the API.")
    else:
        add("GL-GRP-01", not no2fa, [f"{len(no2fa)} of {checked} top-level groups do not require 2FA"] + no2fa)
    add("GL-GRP-02", not public, [f"{len(public)} public top-level group(s) of {len(groups)}"] + public)


def runner_checks(gl):
    runners, code = gl.try_lst("/runners/all?type=instance_type", 100)
    if runners is None:
        return add("GL-RUN-01", None, f"Could not list instance runners (HTTP {code}); admin token required.")
    if not runners:
        return add("GL-RUN-01", None, "No instance runners registered.")
    bad = []
    for r in runners:
        d, _ = gl.try_obj(f"/runners/{r['id']}")
        if d and d.get("run_untagged") and d.get("access_level", "not_protected") == "not_protected":
            bad.append(f"runner #{r['id']} '{d.get('description')}' (run_untagged=true, access_level={d.get('access_level')})")
    add("GL-RUN-01", not bad, [f"{len(bad)} of {len(runners)} instance runners are open to untagged jobs on unprotected refs"] + bad)


# ---------------------------------------------------------------- projects
def project_checks(gl, a, stats):
    ids = [f"GL-PRJ-{i:02d}" for i in range(1, 12)]
    projects, code = gl.try_lst("/projects?archived=false&simple=false", a.max_projects)
    if projects is None:
        return na_all(ids, f"Could not list projects (HTTP {code}).")
    stats["projects"] = len(projects)
    acc = {i: {"n": 0, "bad": []} for i in ids}

    def rec(cid, ok, ev=""):
        if ok is None:
            return
        acc[cid]["n"] += 1
        if not ok:
            acc[cid]["bad"].append(ev)

    for idx, p in enumerate(projects, 1):
        pid, name = p["id"], p.get("path_with_namespace", str(p["id"]))
        if idx % 25 == 0:
            log(f"projects {idx}/{len(projects)}")
        rec("GL-PRJ-01", p.get("visibility") != "public", f"{name} (visibility=public)")
        rec("GL-PRJ-04", None if "only_allow_merge_if_pipeline_succeeds" not in p else bool(p["only_allow_merge_if_pipeline_succeeds"]), name)
        rec("GL-PRJ-05", None if "only_allow_merge_if_all_discussions_are_resolved" not in p else bool(p["only_allow_merge_if_all_discussions_are_resolved"]), name)
        pj = p.get("public_jobs", p.get("public_builds"))
        rec("GL-PRJ-06", None if pj is None else not pj, f"{name} (public_jobs=true)")

        db = p.get("default_branch")
        if db and not p.get("empty_repo"):
            pb, c = gl.try_obj(f"/projects/{pid}/protected_branches/{urllib.parse.quote(db, safe='')}")
            if c == 404:
                rec("GL-PRJ-02", False, f"{name}: default branch '{db}' is not protected")
            elif pb is not None:
                rec("GL-PRJ-02", True)
                levels = [x.get("access_level") for x in pb.get("push_access_levels", [])]
                why = []
                if pb.get("allow_force_push"):
                    why.append("force push allowed")
                if 30 in levels:
                    why.append("Developers can push")
                rec("GL-PRJ-03", not why, f"{name}: branch '{db}': " + ", ".join(why))

        hooks, c = gl.try_lst(f"/projects/{pid}/hooks", 100)
        if hooks is not None:
            for h in hooks:
                u = urllib.parse.urlsplit(h.get("url", ""))
                shown = f"{u.scheme}://{u.netloc}{u.path}"  # query string stripped, may hold secrets
                weak = u.scheme == "http" or h.get("enable_ssl_verification") is False
                rec("GL-PRJ-07", not weak, f"{name}: {shown} (ssl_verification={h.get('enable_ssl_verification')})")
            if not hooks:
                rec("GL-PRJ-07", True)

        keys, c = gl.try_lst(f"/projects/{pid}/deploy_keys", 100)
        if keys is not None:
            for k in keys:
                rec("GL-PRJ-08", not k.get("can_push"), f"{name}: deploy key '{k.get('title')}' has write access")
            if not keys:
                rec("GL-PRJ-08", True)

        ss, c = gl.try_obj(f"/projects/{pid}/security_settings")
        if ss is not None and "secret_push_protection_enabled" in ss:
            rec("GL-PRJ-09", bool(ss["secret_push_protection_enabled"]), name)

        rules, c = gl.try_lst(f"/projects/{pid}/approval_rules", 100)
        if rules is not None:
            real = [r for r in rules if r.get("rule_type", "regular") in ("regular", "any_approver")]
            top = max([to_int(r.get("approvals_required")) or 0 for r in real] or [0])
            rec("GL-PRJ-10", top >= 2, f"{name} (highest approvals_required = {top})")

        jt, c = gl.try_obj(f"/projects/{pid}/job_token_scope")
        if jt is not None and "inbound_enabled" in jt:
            rec("GL-PRJ-11", bool(jt["inbound_enabled"]), name)

    for cid in ids:
        r = acc[cid]
        if r["n"] == 0:
            add(cid, None, "Not assessable: no data returned (feature not licensed, not available in this version, or no projects in scope).")
        else:
            lead = f"{len(r['bad'])} non-compliant of {r['n']} assessed ({len(projects)} projects scanned"
            lead += f"; limit --max-projects {a.max_projects} reached)" if len(projects) >= a.max_projects else ")"
            add(cid, not r["bad"], [lead] + r["bad"])


# ------------------------------------------------------------- local host
def local_checks():
    ids = [f"GL-LOC-{i:02d}" for i in range(1, 7)]
    if platform.system() != "Linux":
        return na_all(ids, "Local checks support Omnibus installs on Linux only.")
    import pwd
    rb, secrets = "/etc/gitlab/gitlab.rb", "/etc/gitlab/gitlab-secrets.json"
    repos = "/var/opt/gitlab/git-data/repositories"

    def perm(path):
        st = os.stat(path)
        return stat.S_IMODE(st.st_mode), pwd.getpwuid(st.st_uid).pw_name

    for cid, path in (("GL-LOC-01", rb), ("GL-LOC-02", secrets)):
        try:
            mode, owner = perm(path)
            add(cid, owner == "root" and (mode & 0o077) == 0, f"{path}: mode {mode:04o}, owner {owner} (expected 0600 root)")
        except (OSError, KeyError) as e:
            add(cid, None, f"{path}: {e.__class__.__name__} (run as root on the GitLab server)")
    try:
        with open(rb, encoding="utf-8", errors="replace") as fh:
            lines = [ln for ln in fh.read().splitlines() if not ln.lstrip().startswith("#")]
    except OSError as e:
        na_all(ids[2:4] + ids[5:], f"Cannot read {rb}: {e.__class__.__name__}")
        return _repo_perm(repos, perm)
    cfg = "\n".join(lines)
    m = re.search(r"^\s*external_url\s+['\"]([^'\"]+)", cfg, re.M)
    add("GL-LOC-03", None if not m else m.group(1).lower().startswith("https://"),
        f"external_url = {m.group(1)}" if m else "external_url not set in gitlab.rb")
    m = re.search(r"^\s*nginx\['ssl_protocols'\]\s*=\s*['\"]([^'\"]+)", cfg, re.M)
    if m:
        add("GL-LOC-04", not re.search(r"TLSv1(\.1)?([^.0-9]|$)|SSLv", m.group(1)), f"nginx['ssl_protocols'] = {m.group(1)}")
    else:
        add("GL-LOC-04", True, "nginx['ssl_protocols'] not overridden (Omnibus default is TLSv1.2 TLSv1.3)")
    _repo_perm(repos, perm)
    m = re.search(r"^\s*gitlab_rails\['backup_keep_time'\]\s*=\s*(\d+)", cfg, re.M)
    add("GL-LOC-06", bool(m), f"backup_keep_time = {m.group(1)}s" if m else "backup_keep_time not set")


def _repo_perm(repos, perm):
    try:
        mode, owner = perm(repos)
        add("GL-LOC-05", (mode & 0o007) == 0, f"{repos}: mode {mode:04o}, owner {owner}")
    except (OSError, KeyError):
        add("GL-LOC-05", None, f"{repos} not found or not readable")


# ------------------------------------------------------------------ report
CSS = """
:root{--bg:#f4f6f9;--card:#fff;--ink:#1d2433;--mute:#5d6778;--line:#dde2ea;--crit:#7a1fa2;--high:#c62828;--med:#ef8a00;--low:#1f7ae0;--pass:#1b873f;--na:#7b8494}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 'Source Sans Pro','Source Sans 3',Segoe UI,Helvetica,Arial,sans-serif}
header{background:#14213d;color:#fff;padding:28px 40px}header h1{margin:0 0 4px;font-size:26px}header p{margin:0;color:#c5cce0}
main{max-width:1100px;margin:0 auto;padding:24px 20px 60px}
.meta-tbl{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:20px}
.meta-tbl td{padding:7px 14px;border-bottom:1px solid var(--line)}.meta-tbl td:first-child{width:200px;color:var(--mute);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;border-top:4px solid var(--na)}
.card b{display:block;font-size:28px;line-height:1.1}.card span{color:var(--mute);font-size:13px}
.c-critical{border-top-color:var(--crit)}.c-high{border-top-color:var(--high)}.c-medium{border-top-color:var(--med)}.c-low{border-top-color:var(--low)}.c-pass{border-top-color:var(--pass)}
.note{background:#fff8e6;border:1px solid #f0d58a;border-radius:8px;padding:10px 14px;margin-bottom:20px;font-size:14px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}.filters button{border:1px solid var(--line);background:var(--card);border-radius:20px;padding:5px 14px;font:inherit;cursor:pointer}
.filters button.on{background:#14213d;color:#fff;border-color:#14213d}
details.f{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--na);border-radius:8px;margin-bottom:10px}
details.f.fail.sev-critical{border-left-color:var(--crit)}details.f.fail.sev-high{border-left-color:var(--high)}details.f.fail.sev-medium{border-left-color:var(--med)}details.f.fail.sev-low{border-left-color:var(--low)}details.f.pass{border-left-color:var(--pass)}
summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:center;list-style:none}summary::-webkit-details-marker{display:none}
.id{font:600 12px monospace;color:var(--mute);white-space:nowrap}.t{flex:1;font-weight:600}
.b{border-radius:4px;padding:2px 9px;font-size:12px;font-weight:700;color:#fff;white-space:nowrap}
.b.s-critical{background:var(--crit)}.b.s-high{background:var(--high)}.b.s-medium{background:var(--med)}.b.s-low{background:var(--low)}.b.s-info{background:var(--na)}
.b.st-fail{background:#fff;color:var(--high);border:1px solid var(--high)}.b.st-pass{background:var(--pass)}.b.st-na{background:var(--na)}
.body{padding:2px 18px 14px;border-top:1px solid var(--line)}.body h4{margin:14px 0 4px;font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:var(--mute)}.body p{margin:0}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:12px}.grid div{background:var(--bg);border-radius:6px;padding:6px 10px}.grid em{display:block;font-style:normal;font-size:12px;color:var(--mute)}
pre{background:#10151f;color:#e6e9f0;border-radius:6px;padding:10px 12px;margin:0;overflow:auto;white-space:pre-wrap;word-break:break-word;font:13px/1.45 Consolas,monospace}
footer{color:var(--mute);font-size:13px;margin-top:24px}
@media print{header{padding:16px}.filters{display:none}details.f{break-inside:avoid}}
"""

JS = """
var st='ALL',sv='ALL';
function ap(){document.querySelectorAll('details.f').forEach(function(d){
 d.style.display=((st=='ALL'||d.dataset.status==st)&&(sv=='ALL'||d.dataset.sev==sv))?'':'none';});}
document.querySelectorAll('.filters button').forEach(function(b){b.onclick=function(){
 var g=b.dataset.g;document.querySelectorAll('.filters button[data-g="'+g+'"]').forEach(function(x){x.classList.remove('on')});
 b.classList.add('on');if(g=='st')st=b.dataset.v;else sv=b.dataset.v;ap();};});
window.onbeforeprint=function(){document.querySelectorAll('details').forEach(function(d){d.open=true})};
"""


def render(meta):
    e = html.escape
    fs = sorted(FINDINGS, key=lambda f: (ST_RANK[f["status"]], SEV_RANK[f["severity"]], f["id"]))
    fails = [f for f in fs if f["status"] == "FAIL"]
    n_pass = sum(f["status"] == "PASS" for f in fs)
    n_na = sum(f["status"] == "N/A" for f in fs)
    score = round(100 * n_pass / (n_pass + len(fails))) if (n_pass + len(fails)) else 0
    cards = "".join(
        f'<div class="card c-{s.lower()}"><b>{sum(f["severity"] == s for f in fails)}</b><span>{s} failures</span></div>'
        for s in ("Critical", "High", "Medium", "Low"))
    cards += (f'<div class="card c-pass"><b>{n_pass}</b><span>Passed</span></div>'
              f'<div class="card"><b>{n_na}</b><span>Not assessed</span></div>'
              f'<div class="card"><b>{score}%</b><span>Pass rate (assessed)</span></div>')
    rows = "".join(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>" for k, v in meta)
    out = []
    for f in fs:
        stc = {"FAIL": "fail", "PASS": "pass", "N/A": "na"}[f["status"]]
        sevc = f["severity"].lower()
        ev = "\n".join(f["evidence"]) or "No additional evidence recorded."
        out.append(
            f'<details class="f {stc} sev-{sevc}" data-status="{f["status"]}" data-sev="{f["severity"]}"{" open" if stc == "fail" else ""}>'
            f'<summary><span class="id">{e(f["id"])}</span><span class="t">{e(f["title"])}</span>'
            f'<span class="b s-{sevc}">{f["severity"]}</span><span class="b st-{stc}">{f["status"]}</span></summary>'
            f'<div class="body"><div class="grid"><div><em>Severity</em>{f["severity"]}</div>'
            f'<div><em>Status</em>{f["status"]}</div><div><em>Benchmark area</em>{e(f["section"])}</div></div>'
            f'<h4>Description</h4><p>{e(f["description"])}</p>'
            f'<h4>Remediation</h4><p>{e(f["remediation"])}</p>'
            f'<h4>Evidence</h4><pre>{e(ev)}</pre></div></details>')
    fb = lambda g, v, label, on=False: f'<button data-g="{g}" data-v="{v}"{" class=on" if on else ""}>{label}</button>'
    filters = ('<div class="filters">' + fb("st", "ALL", "All", True) + fb("st", "FAIL", "Failed") + fb("st", "PASS", "Passed")
               + fb("st", "N/A", "Not assessed") + "<span style='width:16px'></span>" + fb("sv", "ALL", "Any severity", True)
               + "".join(fb("sv", s, s) for s in ("Critical", "High", "Medium", "Low")) + "</div>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>GitLab CIS Benchmark Report</title><style>{CSS}</style></head><body>'
            f'<header><h1>GitLab CIS Benchmark Assessment</h1><p>{e(meta[0][1])} &middot; generated {e(meta[1][1])}</p></header><main>'
            f'<table class="meta-tbl">{rows}</table><div class="cards">{cards}</div>'
            f'<div class="note"><b>Scope.</b> Read-only checks via the GitLab REST API'
            f'{" plus local host checks" if meta_has_local(meta) else ""}, aligned to the CIS GitLab Benchmark / CIS Software Supply Chain Security Guide themes. '
            f'IDs (GL-xxx) are this tool\'s own; map them to the licensed benchmark PDF using the &quot;Benchmark area&quot; field. '
            f'&quot;Not assessed&quot; means the API refused the call or the feature is unlicensed/unavailable, so it is neither a pass nor a fail.</div>'
            f'{filters}{"".join(out)}<footer>gitlab_cis_check.py v{TOOL_VERSION}</footer></main><script>{JS}</script></body></html>')


def meta_has_local(meta):
    return any(k == "Local host checks" and v == "yes" for k, v in meta)


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="CIS-aligned GitLab audit -> HTML report (read-only)")
    ap.add_argument("-u", "--url", default=os.environ.get("GITLAB_URL"), help="GitLab base URL (or $GITLAB_URL)")
    ap.add_argument("--token-file", help="file holding the token (default: $GITLAB_TOKEN)")
    ap.add_argument("-o", "--output", default=f"gitlab-cis-report-{dt.datetime.now():%Y%m%d-%H%M%S}.html")
    ap.add_argument("--catalog", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "checks.json"))
    ap.add_argument("--max-projects", type=int, default=200)
    ap.add_argument("--local", action="store_true", help="also run host checks (Omnibus, Linux, root)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    a = ap.parse_args()

    token = os.environ.get("GITLAB_TOKEN")
    if a.token_file:
        with open(a.token_file, encoding="utf-8") as fh:
            token = fh.read().strip()
    if not a.url or not token:
        sys.exit("Set GITLAB_URL and GITLAB_TOKEN (or use --url / --token-file).")
    with open(a.catalog, encoding="utf-8") as fh:
        CAT.update(json.load(fh))

    gl = GitLab(a.url, token, a.insecure)
    try:
        ver = gl.obj("/version")
    except ApiError as e:
        sys.exit(f"Cannot reach/authenticate to {a.url}: {e}")
    stats = {}
    log(f"GitLab {ver.get('version')} ({ver.get('revision')})")

    log("instance settings")
    s, _ = gl.try_obj("/application/settings")
    instance_checks(s)
    log("users and tokens")
    user_checks(gl, stats)
    log("groups")
    group_checks(gl, stats)
    log("runners")
    runner_checks(gl)
    log("projects (this can take a while)")
    project_checks(gl, a, stats)
    if a.local:
        log("local host")
        local_checks()

    meta = [("Target", a.url), ("Generated", dt.datetime.now().strftime("%Y-%m-%d %H:%M %Z").strip()),
            ("GitLab version", f"{ver.get('version')} ({ver.get('revision')})"),
            ("Scanned", f"{stats.get('projects', 0)} projects, {stats.get('groups', 0)} top-level groups, {stats.get('users', 0)} active users"),
            ("Local host checks", "yes" if a.local else "no")]
    with open(a.output, "w", encoding="utf-8") as fh:
        fh.write(render(meta))
    nf = sum(f["status"] == "FAIL" for f in FINDINGS)
    print(f"Report: {a.output}  |  {len(FINDINGS)} checks, {nf} failed", file=sys.stderr)
    sys.exit(2 if any(f["status"] == "FAIL" and f["severity"] in ("High", "Critical") for f in FINDINGS) else 0)


if __name__ == "__main__":
    main()
