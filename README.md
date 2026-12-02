<div align="center">

# 🛡️ GitLab CIS Benchmark Checker

**Read-only, CIS-aligned hardening audit for GitLab, with a clean HTML report.**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-4%2B-4EAA25?logo=gnubash&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![GitLab](https://img.shields.io/badge/GitLab-Self--managed%20%7C%20SaaS-FC6D26?logo=gitlab&logoColor=white)
![Mode](https://img.shields.io/badge/Mode-Read--only-2ea44f)
![Checks](https://img.shields.io/badge/Checks-39-blue)

</div>

---

## 📖 Overview

This tool audits a GitLab instance against hardening controls aligned to the **CIS GitLab Benchmark** and **CIS Software Supply Chain Security Guide**. It talks to the GitLab REST API (and optionally inspects the local host) and writes a single self-contained **HTML report**.

The same checks are shipped in three languages, so you can use whatever your environment already has:

| 🧰 Script | Runtime | Extra dependencies |
|---|---|---|
| `gitlab_cis_check.py` | Python 3.8+ | none (standard library only) |
| `gitlab_cis_check.sh` | Bash 4+ | `curl`, `jq` |
| `gitlab_cis_check.ps1` | PowerShell 5.1 or 7+ | none |

All three read their check definitions from **`checks.json`**, so findings, wording and severities stay identical across languages.

## ✨ Features

- 🔒 **Read-only**: only `GET` requests, nothing is changed on your GitLab.
- 📋 **39 checks** across instance settings, users, tokens, groups, runners, projects and the host.
- 📄 **HTML report** with issue name, description, severity, remediation and evidence for every check.
- 🎯 **Filters** by status and severity, summary cards and a pass rate.
- 🖨️ **Print friendly**: all sections expand when you print or save as PDF.
- 🚦 **CI friendly**: exit code `2` when any High or Critical check fails.
- 🔑 **Token safety**: the token is read from an environment variable or file, never from the command line, and webhook URL query strings are stripped from evidence.
- 📚 **No dependencies** for Python and PowerShell.

## 📦 Repository layout

```
.
├── gitlab_cis_check.py     # Python version
├── gitlab_cis_check.sh     # Bash version
├── gitlab_cis_check.ps1    # PowerShell version
├── checks.json             # Shared check catalog (name, description, severity, remediation)
└── README.md
```

> ⚠️ Keep `checks.json` in the same folder as the scripts, or point to it with `--catalog` / `-c` / `-Catalog`.

## 🔑 Prerequisites

Create a **personal access token** with the `read_api` scope.

| Token type | What you get |
|---|---|
| 👑 **Admin** user token (recommended) | Full coverage: instance settings, all users, all tokens, runners, all projects |
| 👤 Non-admin token | Project/group checks only. Instance, user, token and runner checks are reported as **Not assessed** |

Some project checks (approval rules, secret push protection) depend on your GitLab licence tier and version. When the API says a feature is unavailable, the check is marked **Not assessed** instead of failing.

## 🚀 Usage

### 🐍 Python

```bash
export GITLAB_URL=https://gitlab.example.com
export GITLAB_TOKEN=glpat-xxxxxxxxxxxx

python3 gitlab_cis_check.py -o report.html
python3 gitlab_cis_check.py -o report.html --local --max-projects 500
```

### 🐚 Bash

```bash
export GITLAB_URL=https://gitlab.example.com
export GITLAB_TOKEN=glpat-xxxxxxxxxxxx

chmod +x gitlab_cis_check.sh
./gitlab_cis_check.sh -o report.html
./gitlab_cis_check.sh -o report.html -l -m 500
```

### 🪟 PowerShell

```powershell
$env:GITLAB_URL   = 'https://gitlab.example.com'
$env:GITLAB_TOKEN = 'glpat-xxxxxxxxxxxx'

./gitlab_cis_check.ps1 -Output report.html
./gitlab_cis_check.ps1 -Output report.html -Local -MaxProjects 500
```

### ⚙️ Options

| Purpose | Python | Bash | PowerShell |
|---|---|---|---|
| GitLab URL (default `$GITLAB_URL`) | `-u`, `--url` | `-u` | `-Url` |
| Read token from a file | `--token-file` | `-f` | `-TokenFile` |
| Output file | `-o`, `--output` | `-o` | `-Output` |
| Max projects to scan (default 200) | `--max-projects` | `-m` | `-MaxProjects` |
| Include local host checks | `--local` | `-l` | `-Local` |
| Skip TLS certificate verification | `--insecure` | `-k` | `-SkipCertificateCheck` |
| Custom catalog path | `--catalog` | `-c` | `-Catalog` |

> 💡 Only use the TLS skip option for lab instances with self-signed certificates.

### 🚦 Exit codes

| Code | Meaning |
|---|---|
| `0` | Finished, no High or Critical failures |
| `1` | Error (bad URL, authentication failure, missing dependency) |
| `2` | Finished, at least one High or Critical check failed |

## 🔍 What is checked

### 🏢 Instance settings (15)
Open sign-up, 2FA enforcement, password length, session lifetime, default branch protection, public visibility restrictions, default project visibility, SSRF via local webhooks, Admin Mode, SSH key strength, Auto DevOps, artifact expiry, dormant user deactivation, e-mail confirmation, password auth for Git over HTTP.

### 👥 Users and tokens (4)
Number of administrators, active users without 2FA, dormant accounts (90+ days), personal access tokens without expiry or with a lifetime over one year.

### 🗂️ Groups and runners (3)
Top-level groups without 2FA enforcement, public groups, instance runners that accept untagged jobs from unprotected refs.

### 📁 Projects (11)
Public projects, unprotected default branch, force push or Developer pushes, pipeline-must-succeed, resolved-discussions rule, public pipelines, insecure webhooks, write-enabled deploy keys, secret push protection, two-approver rule, CI job token allowlist.

### 🖥️ Local host (6, with `--local`)
Permissions on `gitlab.rb` and `gitlab-secrets.json`, HTTPS for `external_url`, legacy TLS versions, repository directory permissions, backup retention.

> 🐧 Local checks need an **Omnibus install on Linux**, run **as root** on the GitLab server. Elsewhere they are reported as Not assessed.

## 📊 The report

Every check appears as a card with:

| Section | Content |
|---|---|
| 🏷️ **Issue name** | Short title and check ID |
| 🚨 **Severity** | Critical, High, Medium, Low |
| ✅ **Status** | `PASS`, `FAIL` or `N/A` (not assessed) |
| 📝 **Description** | Why it matters |
| 🛠️ **Remediation** | UI path and API call to fix it |
| 🔎 **Evidence** | Observed values and the affected projects, users or tokens |

Failures are listed first and expanded by default.

## ➕ Adding or changing a check

1. Add or edit the entry in `checks.json` (id, section, title, severity, description, remediation).
2. Add the matching test in each script, using the same ID.
3. Run all three against the same instance and compare the results.

## ⚠️ Notes and limitations

- 🔖 The IDs (`GL-INST-01`, `GL-PRJ-02`, ...) belong to this tool. Use the **Benchmark area** field in the report to map findings to the numbered controls in the licensed CIS benchmark PDF.
- 🔐 2FA findings may list users who sign in through SSO with MFA enforced at the identity provider.
- 📈 Large instances: only the first `--max-projects` projects are scanned, and the report says when the limit was reached.
- 🧪 This is an audit aid, not a replacement for a full CIS assessment. Review findings in context before acting on them.
- ✅ Only run it against instances you are authorised to assess.

## 🤝 Contributing

Issues and pull requests are welcome. Please keep the three scripts in sync and update `checks.json` when you add a check.

## 📜 License

Add a license of your choice (for example MIT) as a `LICENSE` file.

## 🙏 Disclaimer

This project is not affiliated with or endorsed by GitLab Inc. or the Center for Internet Security. CIS Benchmarks are the property of CIS.
