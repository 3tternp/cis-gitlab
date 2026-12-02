<#
.SYNOPSIS
  Read-only, CIS-aligned GitLab hardening audit -> HTML report.
.DESCRIPTION
  Setup:  $env:GITLAB_URL = 'https://gitlab.example.com'
          $env:GITLAB_TOKEN = 'glpat-xxxx'     # admin PAT, scope read_api (or -TokenFile)
  Run:    ./gitlab_cis_check.ps1 -Output report.html [-Local] [-MaxProjects 200] [-SkipCertificateCheck]
  -Local adds host checks (Omnibus install on Linux, run as root on the GitLab server; needs PowerShell 7).
  Works on Windows PowerShell 5.1 and PowerShell 7+. Needs checks.json next to the script.
  Exit code: 0 = done, 1 = error, 2 = at least one High/Critical failure.
#>
[CmdletBinding()]
param(
  [string]$Url = $env:GITLAB_URL,
  [string]$TokenFile,
  [string]$Output = "gitlab-cis-report-$(Get-Date -Format yyyyMMdd-HHmmss).html",
  [string]$Catalog = (Join-Path $PSScriptRoot 'checks.json'),
  [int]$MaxProjects = 200,
  [switch]$Local,
  [switch]$SkipCertificateCheck
)
$ErrorActionPreference = 'Stop'
$ToolVersion = '1.0.0'
$MinPw = 12; $MaxSession = 480; $AdminMax = 5; $DormantDays = 90; $MaxPatDays = 366; $MaxEv = 40

$Token = $env:GITLAB_TOKEN
if ($TokenFile) { $Token = (Get-Content -Raw -LiteralPath $TokenFile).Trim() }
if (-not $Url -or -not $Token) { Write-Error 'Set GITLAB_URL and GITLAB_TOKEN (or use -Url / -TokenFile).'; exit 1 }
$Base = $Url.TrimEnd('/') + '/api/v4'
if (-not (Test-Path -LiteralPath $Catalog)) { Write-Error "Catalog not found: $Catalog"; exit 1 }
$Cat = Get-Content -Raw -LiteralPath $Catalog | ConvertFrom-Json
$Findings = New-Object System.Collections.Generic.List[object]
function Log($m) { [Console]::Error.WriteLine("[*] $m") }

# ------------------------------------------------------------------ API client
function Invoke-Gl([string]$Path) {
  $p = @{ Uri = "$Base$Path"; Headers = @{ 'PRIVATE-TOKEN' = $Token; Accept = 'application/json' }
          Method = 'GET'; TimeoutSec = 60; ErrorAction = 'Stop' }
  if ($PSVersionTable.PSEdition -eq 'Desktop') { $p.UseBasicParsing = $true }
  elseif ($SkipCertificateCheck) { $p.SkipCertificateCheck = $true }
  Invoke-WebRequest @p
}
function Get-Code($err) { try { [int]$err.Exception.Response.StatusCode } catch { 0 } }
# Both helpers return @{Ok;Code;Data}
function Get-GlObj([string]$Path) {
  try { $r = Invoke-Gl $Path; @{ Ok = $true; Code = [int]$r.StatusCode; Data = ($r.Content | ConvertFrom-Json) } }
  catch { @{ Ok = $false; Code = (Get-Code $_); Data = $null } }
}
function Get-GlList([string]$Path, [int]$Limit = 5000) {
  $all = New-Object System.Collections.Generic.List[object]
  $sep = if ($Path.Contains('?')) { '&' } else { '?' }
  $page = '1'
  try {
    while ($page) {
      $r = Invoke-Gl "$Path${sep}per_page=100&page=$page"
      foreach ($i in @($r.Content | ConvertFrom-Json)) { if ($null -ne $i) { $all.Add($i) } }
      if ($all.Count -ge $Limit) { break }
      $n = $r.Headers['X-Next-Page']; $page = if ($n) { [string]($n | Select-Object -First 1) } else { '' }
    }
    @{ Ok = $true; Code = 200; Data = @($all | Select-Object -First $Limit) }
  } catch { @{ Ok = $false; Code = (Get-Code $_); Data = $null } }
}

# --------------------------------------------------------------------- findings
# $Ok: $true = PASS, $false = FAIL, $null = N/A (could not be assessed)
function Add-F([string]$Id, $Ok, $Ev = @()) {
  $m = $Cat.$Id
  $e = @($Ev | ForEach-Object { "$_" } | Where-Object { $_ })
  if ($e.Count -gt $MaxEv) { $e = @($e[0..($MaxEv - 1)]) + "... and $($e.Count - $MaxEv) more" }
  $st = if ($null -eq $Ok) { 'N/A' } elseif ($Ok) { 'PASS' } else { 'FAIL' }
  $Findings.Add([pscustomobject]@{ id = $Id; section = $m.section; title = $m.title; severity = $m.severity
    description = $m.description; remediation = $m.remediation; status = $st; evidence = $e })
}
function Add-NA([string[]]$Ids, [string]$Why) { foreach ($i in $Ids) { Add-F $i $null $Why } }
function Ids([string]$Prefix, [int]$N) { 1..$N | ForEach-Object { '{0}-{1:00}' -f $Prefix, $_ } }
function Has($o, [string]$n) { $null -ne $o -and $null -ne $o.PSObject.Properties[$n] }
function Lc($v) { if ($v -is [bool]) { "$v".ToLower() } else { "$v" } }
function Fmt-Date($v) { try { ([datetime]$v).ToString('yyyy-MM-dd') } catch { "$v" } }
function To-Int($v) { try { [int]$v } catch { $null } }

# -------------------------------------------------------------------- instance
function Test-Instance {
  $r = Get-GlObj '/application/settings'
  if (-not $r.Ok) { Add-NA (Ids 'GL-INST' 15) "Could not read /application/settings (HTTP $($r.Code); admin token with read_api scope required)."; return }
  $s = $r.Data
  function Chk([string]$Id, [string[]]$Keys, [scriptblock]$Fn) {
    $miss = @($Keys | Where-Object { -not (Has $s $_) })
    if ($miss) { Add-F $Id $null "Setting not exposed by this GitLab version: $($miss -join ', ')"; return }
    $res = & $Fn; Add-F $Id $res.ok $res.ev
  }
  Chk 'GL-INST-01' 'signup_enabled' { @{ ok = -not $s.signup_enabled; ev = "signup_enabled = $(Lc $s.signup_enabled)" } }
  Chk 'GL-INST-02' 'require_two_factor_authentication' { @{ ok = [bool]$s.require_two_factor_authentication
    ev = "require_two_factor_authentication = $(Lc $s.require_two_factor_authentication); two_factor_grace_period = $($s.two_factor_grace_period)h" } }
  Chk 'GL-INST-03' 'minimum_password_length' { @{ ok = ([int]$s.minimum_password_length -ge $MinPw); ev = "minimum_password_length = $($s.minimum_password_length) (required >= $MinPw)" } }
  Chk 'GL-INST-04' 'session_expire_delay' { @{ ok = ([int]$s.session_expire_delay -le $MaxSession); ev = "session_expire_delay = $($s.session_expire_delay) minutes (required <= $MaxSession)" } }
  Chk 'GL-INST-05' @() {
    $d = $s.default_branch_protection_defaults
    if ($d -and $d.PSObject.Properties.Count) {
      $push = @($d.allowed_to_push | ForEach-Object { $_.access_level })
      @{ ok = (-not $d.allow_force_push) -and (30 -notin $push); ev = "default_branch_protection_defaults = $($d | ConvertTo-Json -Compress -Depth 5)" }
    } else {
      $v = To-Int $s.default_branch_protection
      @{ ok = $(if ($null -eq $v) { $null } else { $v -ge 2 }); ev = "default_branch_protection = $($s.default_branch_protection) (2 or higher required)" }
    } }
  Chk 'GL-INST-06' 'restricted_visibility_levels' { @{ ok = ('public' -in @($s.restricted_visibility_levels)); ev = "restricted_visibility_levels = [$(@($s.restricted_visibility_levels) -join ', ')]" } }
  Chk 'GL-INST-07' 'default_project_visibility' { @{ ok = ($s.default_project_visibility -ne 'public'); ev = "default_project_visibility = $($s.default_project_visibility)" } }
  Chk 'GL-INST-08' 'allow_local_requests_from_web_hooks_and_services' { @{ ok = -not $s.allow_local_requests_from_web_hooks_and_services
    ev = "allow_local_requests_from_web_hooks_and_services = $(Lc $s.allow_local_requests_from_web_hooks_and_services)" } }
  Chk 'GL-INST-09' 'admin_mode' { @{ ok = [bool]$s.admin_mode; ev = "admin_mode = $(Lc $s.admin_mode)" } }
  Chk 'GL-INST-10' @('rsa_key_restriction', 'dsa_key_restriction') {
    $rsa = To-Int $s.rsa_key_restriction; $dsa = To-Int $s.dsa_key_restriction
    $ev = @("rsa_key_restriction = $rsa (0 = unrestricted, -1 = forbidden)", "dsa_key_restriction = $dsa")
    $weakRsa = ($rsa -eq 0) -or ($rsa -gt 0 -and $rsa -lt 2048); $weakDsa = $dsa -ne -1
    if ($weakRsa) { $ev += 'RSA keys below 2048 bits (or unrestricted) are allowed' }
    if ($weakDsa) { $ev += 'DSA keys are allowed' }
    @{ ok = -not ($weakRsa -or $weakDsa); ev = $ev } }
  Chk 'GL-INST-11' 'auto_devops_enabled' { @{ ok = -not $s.auto_devops_enabled; ev = "auto_devops_enabled = $(Lc $s.auto_devops_enabled)" } }
  Chk 'GL-INST-12' 'default_artifacts_expire_in' { @{ ok = ("$($s.default_artifacts_expire_in)".Trim().ToLower() -notin @('0', 'never', ''))
    ev = "default_artifacts_expire_in = '$($s.default_artifacts_expire_in)' (0 means never)" } }
  Chk 'GL-INST-13' 'deactivate_dormant_users' { @{ ok = [bool]$s.deactivate_dormant_users
    ev = "deactivate_dormant_users = $(Lc $s.deactivate_dormant_users); period = $($s.deactivate_dormant_users_period) days" } }
  Chk 'GL-INST-14' @() {
    if (Has $s 'email_confirmation_setting') { @{ ok = ($s.email_confirmation_setting -eq 'hard'); ev = "email_confirmation_setting = $($s.email_confirmation_setting)" } }
    elseif (Has $s 'send_user_confirmation_email') { @{ ok = [bool]$s.send_user_confirmation_email; ev = "send_user_confirmation_email = $(Lc $s.send_user_confirmation_email)" } }
    else { @{ ok = $null; ev = 'E-mail confirmation setting not exposed by this version.' } } }
  Chk 'GL-INST-15' 'password_authentication_enabled_for_git' { @{ ok = -not $s.password_authentication_enabled_for_git
    ev = "password_authentication_enabled_for_git = $(Lc $s.password_authentication_enabled_for_git)" } }
}

# --------------------------------------------------------------- users, tokens
function Test-Users {
  $r = Get-GlList '/users?active=true&exclude_internal=true'
  if (-not $r.Ok) { Add-NA @('GL-USR-01', 'GL-USR-02', 'GL-USR-03') "Could not list users (HTTP $($r.Code)); admin token required." }
  else {
    $users = @($r.Data | Where-Object { -not $_.bot -and (-not (Has $_ 'state') -or $_.state -eq 'active') })
    $script:NUsers = $users.Count; $today = (Get-Date).Date
    $isAdm = { param($u) [bool]((Has $u 'is_admin') -and $u.is_admin) -or [bool]((Has $u 'admin') -and $u.admin) }
    $admins = @($users | Where-Object { & $isAdm $_ } | ForEach-Object { $_.username })
    Add-F 'GL-USR-01' ($admins.Count -le $AdminMax) (@("$($admins.Count) active administrator(s) (threshold $AdminMax)") + $admins)
    if ($users.Count -gt 0 -and -not (Has $users[0] 'two_factor_enabled')) { Add-F 'GL-USR-02' $null 'two_factor_enabled flag not returned by the API for this token.' }
    else {
      $no2fa = @($users | Where-Object { -not $_.two_factor_enabled } | ForEach-Object { $_.username + $(if (& $isAdm $_) { ' [admin]' } else { '' }) })
      Add-F 'GL-USR-02' ($no2fa.Count -eq 0) (@("$($no2fa.Count) of $($users.Count) active users have no 2FA") + $no2fa)
    }
    $dorm = foreach ($u in $users) {
      if ($u.last_activity_on) {
        $age = [int]($today - ([datetime]$u.last_activity_on).Date).TotalDays
        if ($age -gt $DormantDays) { "$($u.username) (last activity $(Fmt-Date $u.last_activity_on), $age days ago)" }
      } elseif ($u.created_at -and ([int]($today - ([datetime]$u.created_at).Date).TotalDays) -gt $DormantDays) {
        "$($u.username) (no recorded activity, created $(Fmt-Date $u.created_at))"
      }
    }
    $dorm = @($dorm)
    Add-F 'GL-USR-03' ($dorm.Count -eq 0) (@("$($dorm.Count) dormant of $($users.Count) active users") + $dorm)
  }
  $r = Get-GlList '/personal_access_tokens?state=active'
  if (-not $r.Ok) { Add-F 'GL-USR-04' $null "Could not list personal access tokens (HTTP $($r.Code)); needs GitLab 15.5+ and an admin token."; return }
  $bad = foreach ($t in $r.Data) {
    $days = if ($t.expires_at) { ([datetime]$t.expires_at).Date.Subtract((Get-Date).Date).TotalDays } else { $null }
    if ($null -eq $days -or $days -gt $MaxPatDays) {
      "$($t.name) (user_id=$($t.user_id), expires=$(if ($t.expires_at) { Fmt-Date $t.expires_at } else { 'never' }), scopes=$(@($t.scopes) -join ','))"
    }
  }
  $bad = @($bad)
  Add-F 'GL-USR-04' ($bad.Count -eq 0) (@("$($bad.Count) of $(@($r.Data).Count) active tokens lack an expiry or expire more than a year away") + $bad)
}

# ------------------------------------------------------------- groups, runners
function Test-Groups {
  $r = Get-GlList '/groups?top_level_only=true&all_available=true' 500
  if (-not $r.Ok) { Add-NA @('GL-GRP-01', 'GL-GRP-02') "Could not list groups (HTTP $($r.Code))."; return }
  $groups = @($r.Data); $script:NGroups = $groups.Count
  $no2fa = @(); $pub = @(); $checked = 0
  foreach ($g in ($groups | Select-Object -First 100)) {
    $d = Get-GlObj "/groups/$($g.id)"; $d = if ($d.Ok) { $d.Data } else { $g }
    if (Has $d 'require_two_factor_authentication') { $checked++; if (-not $d.require_two_factor_authentication) { $no2fa += $d.full_path } }
    if ($d.visibility -eq 'public') { $pub += $d.full_path }
  }
  if ($groups.Count -eq 0) { Add-F 'GL-GRP-01' $null 'No top-level groups found.' }
  elseif ($checked -eq 0) { Add-F 'GL-GRP-01' $null 'Group 2FA flag not returned by the API.' }
  else { Add-F 'GL-GRP-01' ($no2fa.Count -eq 0) (@("$($no2fa.Count) of $checked top-level groups do not require 2FA") + $no2fa) }
  Add-F 'GL-GRP-02' ($pub.Count -eq 0) (@("$($pub.Count) public top-level group(s) of $($groups.Count)") + $pub)
}
function Test-Runners {
  $r = Get-GlList '/runners/all?type=instance_type' 100
  if (-not $r.Ok) { Add-F 'GL-RUN-01' $null "Could not list instance runners (HTTP $($r.Code)); admin token required."; return }
  if (@($r.Data).Count -eq 0) { Add-F 'GL-RUN-01' $null 'No instance runners registered.'; return }
  $bad = foreach ($x in $r.Data) {
    $d = Get-GlObj "/runners/$($x.id)"
    if ($d.Ok -and $d.Data.run_untagged -and ($(if ($d.Data.access_level) { $d.Data.access_level } else { 'not_protected' }) -eq 'not_protected')) {
      "runner #$($x.id) '$($d.Data.description)' (run_untagged=true, access_level=$($d.Data.access_level))"
    }
  }
  $bad = @($bad)
  Add-F 'GL-RUN-01' ($bad.Count -eq 0) (@("$($bad.Count) of $(@($r.Data).Count) instance runners are open to untagged jobs on unprotected refs") + $bad)
}

# -------------------------------------------------------------------- projects
function Test-Projects {
  $ids = Ids 'GL-PRJ' 11
  $r = Get-GlList '/projects?archived=false&simple=false' $MaxProjects
  if (-not $r.Ok) { Add-NA $ids "Could not list projects (HTTP $($r.Code))."; return }
  $projects = @($r.Data); $script:NProjects = $projects.Count
  $acc = @{}; foreach ($i in $ids) { $acc[$i] = @{ n = 0; bad = New-Object System.Collections.Generic.List[string] } }
  function Rec([string]$Id, $Ok, [string]$Ev = '') {
    if ($null -eq $Ok) { return }
    $acc[$Id].n++; if (-not $Ok) { $acc[$Id].bad.Add($Ev) }
  }
  $idx = 0
  foreach ($p in $projects) {
    $idx++; if ($idx % 25 -eq 0) { Log "projects $idx/$($projects.Count)" }
    $pid_ = $p.id; $name = if ($p.path_with_namespace) { $p.path_with_namespace } else { "$pid_" }
    Rec 'GL-PRJ-01' ($p.visibility -ne 'public') "$name (visibility=public)"
    Rec 'GL-PRJ-04' $(if (Has $p 'only_allow_merge_if_pipeline_succeeds') { [bool]$p.only_allow_merge_if_pipeline_succeeds } else { $null }) $name
    Rec 'GL-PRJ-05' $(if (Has $p 'only_allow_merge_if_all_discussions_are_resolved') { [bool]$p.only_allow_merge_if_all_discussions_are_resolved } else { $null }) $name
    $pj = if (Has $p 'public_jobs') { [bool]$p.public_jobs } elseif (Has $p 'public_builds') { [bool]$p.public_builds } else { $null }
    Rec 'GL-PRJ-06' $(if ($null -eq $pj) { $null } else { -not $pj }) "$name (public_jobs=true)"

    $db = $p.default_branch
    if ($db -and -not $p.empty_repo) {
      $pb = Get-GlObj "/projects/$pid_/protected_branches/$([uri]::EscapeDataString($db))"
      if ($pb.Ok) {
        Rec 'GL-PRJ-02' $true
        $why = @()
        if ($pb.Data.allow_force_push) { $why += 'force push allowed' }
        if (30 -in @($pb.Data.push_access_levels | ForEach-Object { $_.access_level })) { $why += 'Developers can push' }
        Rec 'GL-PRJ-03' ($why.Count -eq 0) "$name`: branch '$db': $($why -join ', ')"
      } elseif ($pb.Code -eq 404) { Rec 'GL-PRJ-02' $false "$name`: default branch '$db' is not protected" }
    }
    $h = Get-GlList "/projects/$pid_/hooks" 100
    if ($h.Ok) {
      if (@($h.Data).Count -eq 0) { Rec 'GL-PRJ-07' $true }
      foreach ($x in $h.Data) {
        $u = try { [uri]$x.url } catch { $null }
        $shown = if ($u) { "$($u.Scheme)://$($u.Authority)$($u.AbsolutePath)" } else { '(unparsable URL)' }   # query string stripped, may hold secrets
        $weak = ($u -and $u.Scheme -eq 'http') -or ($x.enable_ssl_verification -eq $false)
        Rec 'GL-PRJ-07' (-not $weak) "$name`: $shown (ssl_verification=$(Lc $x.enable_ssl_verification))"
      }
    }
    $k = Get-GlList "/projects/$pid_/deploy_keys" 100
    if ($k.Ok) {
      if (@($k.Data).Count -eq 0) { Rec 'GL-PRJ-08' $true }
      foreach ($x in $k.Data) { Rec 'GL-PRJ-08' (-not $x.can_push) "$name`: deploy key '$($x.title)' has write access" }
    }
    $ss = Get-GlObj "/projects/$pid_/security_settings"
    if ($ss.Ok -and (Has $ss.Data 'secret_push_protection_enabled')) { Rec 'GL-PRJ-09' ([bool]$ss.Data.secret_push_protection_enabled) $name }
    $ar = Get-GlList "/projects/$pid_/approval_rules" 100
    if ($ar.Ok) {
      $req = @($ar.Data | Where-Object { -not $_.rule_type -or $_.rule_type -in 'regular', 'any_approver' } | ForEach-Object { [int]$_.approvals_required })
      $top = if ($req.Count) { ($req | Measure-Object -Maximum).Maximum } else { 0 }
      Rec 'GL-PRJ-10' ($top -ge 2) "$name (highest approvals_required = $top)"
    }
    $jt = Get-GlObj "/projects/$pid_/job_token_scope"
    if ($jt.Ok -and (Has $jt.Data 'inbound_enabled')) { Rec 'GL-PRJ-11' ([bool]$jt.Data.inbound_enabled) $name }
  }
  foreach ($id in $ids) {
    $a = $acc[$id]
    if ($a.n -eq 0) { Add-F $id $null 'Not assessable: no data returned (feature not licensed, not available in this version, or no projects in scope).'; continue }
    $lead = "$($a.bad.Count) non-compliant of $($a.n) assessed ($($projects.Count) projects scanned" + $(if ($projects.Count -ge $MaxProjects) { "; limit -MaxProjects $MaxProjects reached)" } else { ')' })
    Add-F $id ($a.bad.Count -eq 0) (@($lead) + @($a.bad))
  }
}

# ------------------------------------------------------------------ local host
function Test-LocalHost {
  $rb = '/etc/gitlab/gitlab.rb'; $sec = '/etc/gitlab/gitlab-secrets.json'; $repos = '/var/opt/gitlab/git-data/repositories'
  $onLinux = ($PSVersionTable.PSEdition -eq 'Core') -and $IsLinux
  if (-not $onLinux) { Add-NA (Ids 'GL-LOC' 6) 'Local checks support Omnibus installs on Linux (PowerShell 7) only.'; return }
  function Get-Perm($path) { $o = (& stat -c '%a %U' $path 2>$null); if ($LASTEXITCODE -ne 0 -or -not $o) { return $null }; $a = "$o".Split(' '); @{ Mode = $a[0]; Owner = $a[1] } }
  foreach ($x in @(@('GL-LOC-01', $rb), @('GL-LOC-02', $sec))) {
    $pm = Get-Perm $x[1]
    if ($pm) { Add-F $x[0] (($pm.Owner -eq 'root') -and (([Convert]::ToInt32($pm.Mode, 8) -band 63) -eq 0)) "$($x[1]): mode $($pm.Mode), owner $($pm.Owner) (expected 600 root)" }
    else { Add-F $x[0] $null "$($x[1]) not found or not accessible (run as root on the GitLab server)" }
  }
  $cfg = try { (Get-Content -LiteralPath $rb -ErrorAction Stop) | Where-Object { $_ -notmatch '^\s*#' } | Out-String } catch { '' }
  if (-not $cfg) { Add-NA @('GL-LOC-03', 'GL-LOC-04', 'GL-LOC-06') "Cannot read $rb" }
  else {
    if ($cfg -match "(?m)^\s*external_url\s+['""]([^'""]+)") { Add-F 'GL-LOC-03' ($Matches[1].ToLower().StartsWith('https://')) "external_url = $($Matches[1])" }
    else { Add-F 'GL-LOC-03' $null 'external_url not set in gitlab.rb' }
    if ($cfg -match "(?m)^\s*nginx\['ssl_protocols'\]\s*=\s*['""]([^'""]+)") { Add-F 'GL-LOC-04' ($Matches[1] -notmatch 'TLSv1(\.1)?([^.0-9]|$)|SSLv') "nginx['ssl_protocols'] = $($Matches[1])" }
    else { Add-F 'GL-LOC-04' $true "nginx['ssl_protocols'] not overridden (Omnibus default is TLSv1.2 TLSv1.3)" }
    if ($cfg -match "(?m)^\s*gitlab_rails\['backup_keep_time'\]\s*=\s*(\d+)") { Add-F 'GL-LOC-06' $true "backup_keep_time = $($Matches[1])s" }
    else { Add-F 'GL-LOC-06' $false 'backup_keep_time not set' }
  }
  $pm = Get-Perm $repos
  if ($pm) { Add-F 'GL-LOC-05' (([Convert]::ToInt32($pm.Mode, 8) -band 7) -eq 0) "$($repos): mode $($pm.Mode), owner $($pm.Owner)" }
  else { Add-F 'GL-LOC-05' $null "$repos not found or not readable" }
}

# ---------------------------------------------------------------------- report
$Css = @'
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
'@
$Js = @'
var st='ALL',sv='ALL';
function ap(){document.querySelectorAll('details.f').forEach(function(d){
 d.style.display=((st=='ALL'||d.dataset.status==st)&&(sv=='ALL'||d.dataset.sev==sv))?'':'none';});}
document.querySelectorAll('.filters button').forEach(function(b){b.onclick=function(){
 var g=b.dataset.g;document.querySelectorAll('.filters button[data-g="'+g+'"]').forEach(function(x){x.classList.remove('on')});
 b.classList.add('on');if(g=='st')st=b.dataset.v;else sv=b.dataset.v;ap();};});
window.onbeforeprint=function(){document.querySelectorAll('details').forEach(function(d){d.open=true})};
'@

function Build-Report($Meta) {
  $e = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
  $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }; $stRank = @{ FAIL = 0; 'N/A' = 1; PASS = 2 }
  $fs = @($Findings | Sort-Object { $stRank[$_.status] }, { $sevRank[$_.severity] }, id)
  $fails = @($fs | Where-Object status -eq 'FAIL')
  $np = @($fs | Where-Object status -eq 'PASS').Count; $nn = @($fs | Where-Object status -eq 'N/A').Count
  $score = if (($np + $fails.Count) -gt 0) { [math]::Round(100 * $np / ($np + $fails.Count)) } else { 0 }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("<!doctype html><html lang=`"en`"><head><meta charset=`"utf-8`"><meta name=`"viewport`" content=`"width=device-width,initial-scale=1`"><title>GitLab CIS Benchmark Report</title><style>$Css</style></head><body>")
  [void]$sb.Append("<header><h1>GitLab CIS Benchmark Assessment</h1><p>$(& $e $Url) &middot; generated $(& $e $Meta[1][1])</p></header><main><table class=`"meta-tbl`">")
  foreach ($m in $Meta) { [void]$sb.Append("<tr><td>$(& $e $m[0])</td><td>$(& $e $m[1])</td></tr>") }
  [void]$sb.Append('</table><div class="cards">')
  foreach ($s in 'Critical', 'High', 'Medium', 'Low') {
    [void]$sb.Append("<div class=`"card c-$($s.ToLower())`"><b>$(@($fails | Where-Object severity -eq $s).Count)</b><span>$s failures</span></div>")
  }
  [void]$sb.Append("<div class=`"card c-pass`"><b>$np</b><span>Passed</span></div><div class=`"card`"><b>$nn</b><span>Not assessed</span></div><div class=`"card`"><b>$score%</b><span>Pass rate (assessed)</span></div></div>")
  $loc = if ($Local) { ' plus local host checks' } else { '' }
  [void]$sb.Append("<div class=`"note`"><b>Scope.</b> Read-only checks via the GitLab REST API$loc, aligned to the CIS GitLab Benchmark / CIS Software Supply Chain Security Guide themes. IDs (GL-xxx) are this tool&#x27;s own; map them to the licensed benchmark PDF using the &quot;Benchmark area&quot; field. &quot;Not assessed&quot; means the API refused the call or the feature is unlicensed/unavailable, so it is neither a pass nor a fail.</div>")
  $btn = { param($g, $v, $l, $on) "<button data-g=`"$g`" data-v=`"$v`"$(if ($on) { ' class=on' })>$l</button>" }
  [void]$sb.Append('<div class="filters">' + (& $btn 'st' 'ALL' 'All' $true) + (& $btn 'st' 'FAIL' 'Failed' $false) + (& $btn 'st' 'PASS' 'Passed' $false) + (& $btn 'st' 'N/A' 'Not assessed' $false) +
    '<span style="width:16px"></span>' + (& $btn 'sv' 'ALL' 'Any severity' $true) + (('Critical', 'High', 'Medium', 'Low' | ForEach-Object { & $btn 'sv' $_ $_ $false }) -join '') + '</div>')
  foreach ($f in $fs) {
    $c = @{ FAIL = 'fail'; PASS = 'pass'; 'N/A' = 'na' }[$f.status]; $sv = $f.severity.ToLower()
    $ev = if ($f.evidence.Count) { $f.evidence -join "`n" } else { 'No additional evidence recorded.' }
    $open = if ($f.status -eq 'FAIL') { ' open' } else { '' }
    [void]$sb.Append("<details class=`"f $c sev-$sv`" data-status=`"$($f.status)`" data-sev=`"$($f.severity)`"$open><summary><span class=`"id`">$(& $e $f.id)</span><span class=`"t`">$(& $e $f.title)</span><span class=`"b s-$sv`">$($f.severity)</span><span class=`"b st-$c`">$($f.status)</span></summary>")
    [void]$sb.Append("<div class=`"body`"><div class=`"grid`"><div><em>Severity</em>$($f.severity)</div><div><em>Status</em>$($f.status)</div><div><em>Benchmark area</em>$(& $e $f.section)</div></div>")
    [void]$sb.Append("<h4>Description</h4><p>$(& $e $f.description)</p><h4>Remediation</h4><p>$(& $e $f.remediation)</p><h4>Evidence</h4><pre>$(& $e $ev)</pre></div></details>")
  }
  [void]$sb.Append("<footer>gitlab_cis_check.ps1 v$ToolVersion</footer></main><script>$Js</script></body></html>")
  $sb.ToString()
}

# ------------------------------------------------------------------------ main
$script:NUsers = 0; $script:NGroups = 0; $script:NProjects = 0
$v = Get-GlObj '/version'
if (-not $v.Ok) { [Console]::Error.WriteLine("Cannot reach/authenticate to $Url (HTTP $($v.Code))."); exit 1 }
$Ver = "$($v.Data.version) ($($v.Data.revision))"; Log "GitLab $Ver"
Log 'instance settings'; Test-Instance
Log 'users and tokens'; Test-Users
Log 'groups'; Test-Groups
Log 'runners'; Test-Runners
Log 'projects (this can take a while)'; Test-Projects
if ($Local) { Log 'local host'; Test-LocalHost }

$gen = Get-Date -Format 'yyyy-MM-dd HH:mm'
$meta = @(, @('Target', $Url)) + @(, @('Generated', $gen)) + @(, @('GitLab version', $Ver)) +
  @(, @('Scanned', "$script:NProjects projects, $script:NGroups top-level groups, $script:NUsers active users")) +
  @(, @('Local host checks', $(if ($Local) { 'yes' } else { 'no' })))
$outPath = if ([System.IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path (Get-Location).Path $Output }
[System.IO.File]::WriteAllText($outPath, (Build-Report $meta), (New-Object System.Text.UTF8Encoding($false)))
$nf = @($Findings | Where-Object status -eq 'FAIL').Count
[Console]::Error.WriteLine("Report: $Output  |  $($Findings.Count) checks, $nf failed")
if (@($Findings | Where-Object { $_.status -eq 'FAIL' -and $_.severity -in 'High', 'Critical' }).Count) { exit 2 }
exit 0
