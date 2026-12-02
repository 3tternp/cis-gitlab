#!/usr/bin/env bash
# gitlab_cis_check.sh - read-only, CIS-aligned GitLab hardening audit -> HTML report.
#
# Setup:   export GITLAB_URL=https://gitlab.example.com
#          export GITLAB_TOKEN=glpat-xxxxxxxx      # admin PAT, scope read_api (or -f token-file)
# Run:     ./gitlab_cis_check.sh -o report.html [-l] [-m 200] [-k]
#   -u URL   GitLab base URL (default $GITLAB_URL)      -f FILE  read token from FILE
#   -o FILE  output HTML                                 -m N     max projects to scan (200)
#   -l       also run local host checks (Omnibus, run as root on the GitLab server)
#   -k       skip TLS certificate verification
#   -c FILE  check catalog (default: checks.json next to this script)
# Needs: bash 4+, curl, jq.  Exit: 0 ok, 1 error, 2 High/Critical failure found.
set -uo pipefail

TOOL_VERSION=1.0.0
URL="${GITLAB_URL:-}"; TOKEN="${GITLAB_TOKEN:-}"; LOCAL=0; INSECURE=0; MAXP=200
OUT="gitlab-cis-report-$(date +%Y%m%d-%H%M%S).html"
CATALOG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/checks.json"
MIN_PW=12; MAX_SESSION=480; ADMIN_MAX=5; DORMANT_DAYS=90; MAX_PAT_DAYS=366; MAX_EV=40

while getopts "u:f:o:m:c:lkh" o; do
  case $o in
    u) URL=$OPTARG ;; f) TOKEN=$(<"$OPTARG") ;; o) OUT=$OPTARG ;; m) MAXP=$OPTARG ;;
    c) CATALOG=$OPTARG ;; l) LOCAL=1 ;; k) INSECURE=1 ;;
    *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
  esac
done
URL=${URL%/}
[[ -n $URL && -n $TOKEN ]] || { echo "Set GITLAB_URL and GITLAB_TOKEN (or use -u / -f)." >&2; exit 1; }
for b in curl jq; do command -v "$b" >/dev/null || { echo "Missing dependency: $b" >&2; exit 1; }; done
[[ -r $CATALOG ]] || { echo "Catalog not found: $CATALOG" >&2; exit 1; }

TMP=$(mktemp -d); chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
FINDINGS="$TMP/findings.jsonl"; : > "$FINDINGS"
# token goes to curl through a private config file, never on the command line
umask 077; printf 'header = "PRIVATE-TOKEN: %s"\nheader = "Accept: application/json"\n' "$TOKEN" > "$TMP/curl.cfg"
CURL=(curl -sS --connect-timeout 15 --max-time 60 -K "$TMP/curl.cfg"); ((INSECURE)) && CURL+=(-k)
log() { echo "[*] $*" >&2; }

CODE=0
api_obj() {   # path outfile -> sets CODE; returns 0 on 2xx
  CODE=$("${CURL[@]}" -o "$2" -w '%{http_code}' "$URL/api/v4$1" 2>/dev/null) || { CODE=0; return 1; }
  [[ $CODE == 2* ]]
}
api_list() {  # path outfile [max] - follows X-Next-Page, concatenates arrays
  local path=$1 out=$2 max=${3:-5000} page=1 sep='?'
  [[ $path == *\?* ]] && sep='&'
  echo '[]' > "$out"
  while [[ -n $page ]]; do
    CODE=$("${CURL[@]}" -D "$TMP/h" -o "$TMP/pb" -w '%{http_code}' "$URL/api/v4${path}${sep}per_page=100&page=$page" 2>/dev/null) || { CODE=0; return 1; }
    [[ $CODE == 2* ]] || return 1
    jq -c -s '.[0] + .[1]' "$out" "$TMP/pb" > "$TMP/acc" 2>/dev/null || return 1
    mv "$TMP/acc" "$out"
    (( $(jq length "$out") >= max )) && break
    page=$(awk 'tolower($1)=="x-next-page:"{gsub(/\r/,"",$2);print $2}' "$TMP/h")
  done
  jq -c ".[0:$max]" "$out" > "$TMP/acc" && mv "$TMP/acc" "$out"
}

# add ID OK(true|false|null) EVIDENCE(newline separated) -> one JSON line, metadata from catalog
add() {
  jq -nc --slurpfile cat "$CATALOG" --arg id "$1" --arg ok "$2" --arg ev "$3" --argjson max "$MAX_EV" '
    ($cat[0][$id]) as $m
    | ($ev | split("\n") | map(select(length>0))) as $e
    | {id:$id} + $m
      + {status: (if $ok=="true" then "PASS" elif $ok=="false" then "FAIL" else "N/A" end),
         evidence: (if ($e|length) > $max then $e[0:$max] + ["... and \(($e|length)-$max) more"] else $e end)}' >> "$FINDINGS"
}
na_all() { local why=$1; shift; local c; for c in "$@"; do add "$c" null "$why"; done; }
ids() { local p=$1 n=$2 i; for ((i=1;i<=n;i++)); do printf '%s-%02d ' "$p" "$i"; done; }

# ------------------------------------------------------------ instance settings
SETTINGS="$TMP/settings.json"
# chk ID "key1,key2" 'jq expr returning {ok:bool|null, ev:string}'  (expr runs against the settings object)
chk() {
  local cid=$1 keys=$2 expr=$3 miss res
  miss=$(jq -r --arg k "$keys" '. as $s | ($k|split(",")|map(select(length>0))) | map(select(. as $x | $s | has($x) | not)) | join(", ")' "$SETTINGS")
  [[ -n $miss ]] && { add "$cid" null "Setting not exposed by this GitLab version: $miss"; return; }
  res=$(jq -c "$expr" "$SETTINGS" 2>/dev/null) || res='{"ok":null,"ev":"check expression failed"}'
  add "$cid" "$(jq -r '.ok' <<<"$res")" "$(jq -r '.ev' <<<"$res")"
}
instance_checks() {
  if ! api_obj /application/settings "$SETTINGS"; then
    na_all "Could not read /application/settings (HTTP $CODE; admin token with read_api scope required)." $(ids GL-INST 15); return
  fi
  chk GL-INST-01 signup_enabled '{ok:(.signup_enabled|not), ev:"signup_enabled = \(.signup_enabled)"}'
  chk GL-INST-02 require_two_factor_authentication '{ok:.require_two_factor_authentication, ev:"require_two_factor_authentication = \(.require_two_factor_authentication); two_factor_grace_period = \(.two_factor_grace_period)h"}'
  chk GL-INST-03 minimum_password_length "{ok:(.minimum_password_length >= $MIN_PW), ev:\"minimum_password_length = \(.minimum_password_length) (required >= $MIN_PW)\"}"
  chk GL-INST-04 session_expire_delay "{ok:(.session_expire_delay <= $MAX_SESSION), ev:\"session_expire_delay = \(.session_expire_delay) minutes (required <= $MAX_SESSION)\"}"
  chk GL-INST-05 "" '(.default_branch_protection_defaults) as $d
    | if ($d|type)=="object" and ($d|length)>0
      then {ok: ((($d.allow_force_push // false)|not) and ((($d.allowed_to_push // [])|map(.access_level)|index(30))==null)), ev:"default_branch_protection_defaults = \($d|tojson)"}
      else {ok: (if .default_branch_protection==null then null else (.default_branch_protection>=2) end), ev:"default_branch_protection = \(.default_branch_protection) (2 or higher required)"} end'
  chk GL-INST-06 restricted_visibility_levels '{ok:(.restricted_visibility_levels|index("public")!=null), ev:"restricted_visibility_levels = \(.restricted_visibility_levels|tojson)"}'
  chk GL-INST-07 default_project_visibility '{ok:(.default_project_visibility!="public"), ev:"default_project_visibility = \(.default_project_visibility)"}'
  chk GL-INST-08 allow_local_requests_from_web_hooks_and_services '{ok:(.allow_local_requests_from_web_hooks_and_services|not), ev:"allow_local_requests_from_web_hooks_and_services = \(.allow_local_requests_from_web_hooks_and_services)"}'
  chk GL-INST-09 admin_mode '{ok:.admin_mode, ev:"admin_mode = \(.admin_mode)"}'
  chk GL-INST-10 rsa_key_restriction,dsa_key_restriction '(.rsa_key_restriction) as $r | (.dsa_key_restriction) as $d
    | {ok: ((($r==0) or ($r>0 and $r<2048) or ($d!=-1))|not),
       ev: ("rsa_key_restriction = \($r) (0 = unrestricted, -1 = forbidden)\ndsa_key_restriction = \($d)"
            + (if ($r==0) or ($r>0 and $r<2048) then "\nRSA keys below 2048 bits (or unrestricted) are allowed" else "" end)
            + (if $d!=-1 then "\nDSA keys are allowed" else "" end))}'
  chk GL-INST-11 auto_devops_enabled '{ok:(.auto_devops_enabled|not), ev:"auto_devops_enabled = \(.auto_devops_enabled)"}'
  chk GL-INST-12 default_artifacts_expire_in '{ok:((.default_artifacts_expire_in|tostring|ascii_downcase|IN("0","never",""))|not), ev:"default_artifacts_expire_in = \u0027\(.default_artifacts_expire_in)\u0027 (0 means never)"}'
  chk GL-INST-13 deactivate_dormant_users '{ok:.deactivate_dormant_users, ev:"deactivate_dormant_users = \(.deactivate_dormant_users); period = \(.deactivate_dormant_users_period) days"}'
  chk GL-INST-14 "" 'if has("email_confirmation_setting") then {ok:(.email_confirmation_setting=="hard"), ev:"email_confirmation_setting = \(.email_confirmation_setting)"}
    elif has("send_user_confirmation_email") then {ok:.send_user_confirmation_email, ev:"send_user_confirmation_email = \(.send_user_confirmation_email)"}
    else {ok:null, ev:"E-mail confirmation setting not exposed by this version."} end'
  chk GL-INST-15 password_authentication_enabled_for_git '{ok:(.password_authentication_enabled_for_git|not), ev:"password_authentication_enabled_for_git = \(.password_authentication_enabled_for_git)"}'
}

# ------------------------------------------------------------ users and tokens
user_checks() {
  local f="$TMP/users.json" today; today=$(date +%F)
  if ! api_list "/users?active=true&exclude_internal=true" "$f"; then
    na_all "Could not list users (HTTP $CODE); admin token required." GL-USR-01 GL-USR-02 GL-USR-03
  else
    jq -c '[.[] | select((.bot // false | not) and ((.state // "active") == "active"))]' "$f" > "$TMP/u2" && mv "$TMP/u2" "$f"
    N_USERS=$(jq length "$f")
    local admins; admins=$(jq -r '[.[]|select(.is_admin // .admin // false)|.username]|.[]' "$f")
    local na; na=$(printf '%s' "$admins" | grep -c . || true)
    add GL-USR-01 "$( ((na <= ADMIN_MAX)) && echo true || echo false)" "$na active administrator(s) (threshold $ADMIN_MAX)"$'\n'"$admins"
    if [[ $(jq '(.[0] // {}) | has("two_factor_enabled")' "$f") == false && $N_USERS -gt 0 ]]; then
      add GL-USR-02 null "two_factor_enabled flag not returned by the API for this token."
    else
      local no2fa n2; no2fa=$(jq -r '.[]|select((.two_factor_enabled // false)|not)|.username + (if (.is_admin // .admin // false) then " [admin]" else "" end)' "$f")
      n2=$(printf '%s' "$no2fa" | grep -c . || true)
      add GL-USR-02 "$([[ $n2 -eq 0 ]] && echo true || echo false)" "$n2 of $N_USERS active users have no 2FA"$'\n'"$no2fa"
    fi
    local dorm nd
    dorm=$(jq -r --arg today "$today" --argjson lim "$DORMANT_DAYS" '
      def days($d): (($today|strptime("%Y-%m-%d")|mktime) - ($d[0:10]|strptime("%Y-%m-%d")|mktime)) / 86400 | floor;
      .[] | if (.last_activity_on // "") != "" then (days(.last_activity_on)) as $a | select($a > $lim) | "\(.username) (last activity \(.last_activity_on), \($a) days ago)"
            elif (.created_at // "") != "" then (days(.created_at)) as $a | select($a > $lim) | "\(.username) (no recorded activity, created \(.created_at[0:10]))"
            else empty end' "$f")
    nd=$(printf '%s' "$dorm" | grep -c . || true)
    add GL-USR-03 "$([[ $nd -eq 0 ]] && echo true || echo false)" "$nd dormant of $N_USERS active users"$'\n'"$dorm"
  fi
  f="$TMP/pats.json"
  if ! api_list "/personal_access_tokens?state=active" "$f"; then
    add GL-USR-04 null "Could not list personal access tokens (HTTP $CODE); needs GitLab 15.5+ and an admin token."; return
  fi
  local bad nb total; total=$(jq length "$f")
  bad=$(jq -r --arg today "$today" --argjson lim "$MAX_PAT_DAYS" '
    def ts($d): $d[0:10]|strptime("%Y-%m-%d")|mktime;
    .[] | select(.expires_at == null or ((ts(.expires_at) - ($today|strptime("%Y-%m-%d")|mktime)) / 86400 > $lim))
        | "\(.name) (user_id=\(.user_id), expires=\(.expires_at // "never"), scopes=\((.scopes // [])|join(",")))"' "$f")
  nb=$(printf '%s' "$bad" | grep -c . || true)
  add GL-USR-04 "$([[ $nb -eq 0 ]] && echo true || echo false)" "$nb of $total active tokens lack an expiry or expire more than a year away"$'\n'"$bad"
}

# ------------------------------------------------------------ groups, runners
group_checks() {
  local f="$TMP/groups.json"
  if ! api_list "/groups?top_level_only=true&all_available=true" "$f" 500; then
    na_all "Could not list groups (HTTP $CODE)." GL-GRP-01 GL-GRP-02; return
  fi
  N_GROUPS=$(jq length "$f")
  : > "$TMP/g_no2fa"; : > "$TMP/g_pub"; local checked=0 g d
  while read -r g <&3; do
    d="$TMP/gd.json"; api_obj "/groups/$g" "$d" || cp /dev/null "$d"
    [[ -s $d ]] || jq -c --argjson i "$g" '.[]|select(.id==$i)' "$f" > "$d"
    if [[ $(jq 'has("require_two_factor_authentication")' "$d") == true ]]; then
      checked=$((checked+1))
      jq -r 'select(.require_two_factor_authentication|not)|.full_path' "$d" >> "$TMP/g_no2fa"
    fi
    jq -r 'select(.visibility=="public")|.full_path' "$d" >> "$TMP/g_pub"
  done 3< <(jq -r '.[0:100][].id' "$f")
  local n1 n2; n1=$(grep -c . "$TMP/g_no2fa" || true); n2=$(grep -c . "$TMP/g_pub" || true)
  if ((N_GROUPS == 0)); then add GL-GRP-01 null "No top-level groups found."
  elif ((checked == 0)); then add GL-GRP-01 null "Group 2FA flag not returned by the API."
  else add GL-GRP-01 "$([[ $n1 -eq 0 ]] && echo true || echo false)" "$n1 of $checked top-level groups do not require 2FA"$'\n'"$(cat "$TMP/g_no2fa")"; fi
  add GL-GRP-02 "$([[ $n2 -eq 0 ]] && echo true || echo false)" "$n2 public top-level group(s) of $N_GROUPS"$'\n'"$(cat "$TMP/g_pub")"
}
runner_checks() {
  local f="$TMP/runners.json" r d
  if ! api_list "/runners/all?type=instance_type" "$f" 100; then
    add GL-RUN-01 null "Could not list instance runners (HTTP $CODE); admin token required."; return
  fi
  local total; total=$(jq length "$f")
  ((total == 0)) && { add GL-RUN-01 null "No instance runners registered."; return; }
  : > "$TMP/r_bad"
  while read -r r <&3; do
    d="$TMP/rd.json"
    api_obj "/runners/$r" "$d" && jq -r 'select((.run_untagged // false) and ((.access_level // "not_protected")=="not_protected"))
      | "runner #\(.id) \u0027\(.description)\u0027 (run_untagged=true, access_level=\(.access_level))"' "$d" >> "$TMP/r_bad"
  done 3< <(jq -r '.[].id' "$f")
  local nb; nb=$(grep -c . "$TMP/r_bad" || true)
  add GL-RUN-01 "$([[ $nb -eq 0 ]] && echo true || echo false)" "$nb of $total instance runners are open to untagged jobs on unprotected refs"$'\n'"$(cat "$TMP/r_bad")"
}

# ------------------------------------------------------------------- projects
rec() {  # ID ok(true|false|null) [evidence]
  [[ $2 == null ]] && return
  echo 1 >> "$TMP/n_$1"
  [[ $2 == false ]] && printf '%s\n' "${3:-}" >> "$TMP/bad_$1"
  return 0
}
project_checks() {
  local f="$TMP/projects.json" cid
  local all; all=$(ids GL-PRJ 11)
  if ! api_list "/projects?archived=false&simple=false" "$f" "$MAXP"; then
    na_all "Could not list projects (HTTP $CODE)." $all; return
  fi
  N_PROJECTS=$(jq length "$f")
  for cid in $all; do : > "$TMP/n_$cid"; : > "$TMP/bad_$cid"; done
  local p pid name db enc d i=0 c
  while read -r p <&3; do
    i=$((i+1)); ((i % 25 == 0)) && log "projects $i/$N_PROJECTS"
    pid=$(jq -r .id <<<"$p"); name=$(jq -r '.path_with_namespace // (.id|tostring)' <<<"$p")
    rec GL-PRJ-01 "$(jq -r '.visibility != "public"' <<<"$p")" "$name (visibility=public)"
    rec GL-PRJ-04 "$(jq -r 'if has("only_allow_merge_if_pipeline_succeeds") then (.only_allow_merge_if_pipeline_succeeds // false) else null end' <<<"$p")" "$name"
    rec GL-PRJ-05 "$(jq -r 'if has("only_allow_merge_if_all_discussions_are_resolved") then (.only_allow_merge_if_all_discussions_are_resolved // false) else null end' <<<"$p")" "$name"
    rec GL-PRJ-06 "$(jq -r '(if has("public_jobs") then .public_jobs elif has("public_builds") then .public_builds else null end) as $v | if $v==null then null else ($v|not) end' <<<"$p")" "$name (public_jobs=true)"

    db=$(jq -r '(if .empty_repo then null else .default_branch end) // empty' <<<"$p")
    if [[ -n $db ]]; then
      enc=$(jq -rn --arg v "$db" '$v|@uri'); d="$TMP/pb.json"
      if api_obj "/projects/$pid/protected_branches/$enc" "$d"; then
        rec GL-PRJ-02 true
        local why; why=$(jq -r '[(if .allow_force_push then "force push allowed" else empty end),
          (if ((.push_access_levels // [])|map(.access_level)|index(30)) != null then "Developers can push" else empty end)]|join(", ")' "$d")
        rec GL-PRJ-03 "$([[ -z $why ]] && echo true || echo false)" "$name: branch '$db': $why"
      elif [[ $CODE == 404 ]]; then
        rec GL-PRJ-02 false "$name: default branch '$db' is not protected"
      fi
    fi

    if api_list "/projects/$pid/hooks" "$TMP/hooks.json" 100; then
      if [[ $(jq length "$TMP/hooks.json") -eq 0 ]]; then rec GL-PRJ-07 true
      else
        while read -r h <&4; do
          rec GL-PRJ-07 "$(jq -r '(.url|startswith("http://")) or (.enable_ssl_verification==false) | not' <<<"$h")" \
            "$name: $(jq -r '.url|sub("\\?.*$";"")' <<<"$h") (ssl_verification=$(jq -r .enable_ssl_verification <<<"$h"))"
        done 4< <(jq -c '.[]' "$TMP/hooks.json")
      fi
    fi
    if api_list "/projects/$pid/deploy_keys" "$TMP/keys.json" 100; then
      if [[ $(jq length "$TMP/keys.json") -eq 0 ]]; then rec GL-PRJ-08 true
      else
        while read -r h <&4; do
          rec GL-PRJ-08 "$(jq -r '(.can_push // false)|not' <<<"$h")" "$name: deploy key '$(jq -r .title <<<"$h")' has write access"
        done 4< <(jq -c '.[]' "$TMP/keys.json")
      fi
    fi
    if api_obj "/projects/$pid/security_settings" "$d" && [[ $(jq 'has("secret_push_protection_enabled")' "$d") == true ]]; then
      rec GL-PRJ-09 "$(jq -r '.secret_push_protection_enabled' "$d")" "$name"
    fi
    if api_list "/projects/$pid/approval_rules" "$TMP/rules.json" 100; then
      local top; top=$(jq '[.[]|select((.rule_type // "regular")|IN("regular","any_approver"))|(.approvals_required // 0)]|max // 0' "$TMP/rules.json")
      rec GL-PRJ-10 "$([[ $top -ge 2 ]] && echo true || echo false)" "$name (highest approvals_required = $top)"
    fi
    if api_obj "/projects/$pid/job_token_scope" "$d" && [[ $(jq 'has("inbound_enabled")' "$d") == true ]]; then
      rec GL-PRJ-11 "$(jq -r '.inbound_enabled' "$d")" "$name"
    fi
  done 3< <(jq -c '.[]' "$f")

  local n nb lead
  for cid in $all; do
    n=$(grep -c . "$TMP/n_$cid" || true); nb=$(grep -c . "$TMP/bad_$cid" || true)
    if ((n == 0)); then add "$cid" null "Not assessable: no data returned (feature not licensed, not available in this version, or no projects in scope)."; continue; fi
    lead="$nb non-compliant of $n assessed ($N_PROJECTS projects scanned"
    ((N_PROJECTS >= MAXP)) && lead+="; limit -m $MAXP reached)" || lead+=")"
    add "$cid" "$([[ $nb -eq 0 ]] && echo true || echo false)" "$lead"$'\n'"$(cat "$TMP/bad_$cid")"
  done
}

# ------------------------------------------------------------------ local host
local_checks() {
  local rb=/etc/gitlab/gitlab.rb sec=/etc/gitlab/gitlab-secrets.json repos=/var/opt/gitlab/git-data/repositories
  if [[ $(uname -s) != Linux ]]; then na_all "Local checks support Omnibus installs on Linux only." $(ids GL-LOC 6); return; fi
  local cid path m o
  for cid in "GL-LOC-01 $rb" "GL-LOC-02 $sec"; do
    set -- $cid; path=$2
    if m=$(stat -c '%a %U' "$path" 2>/dev/null); then
      o=${m#* }; m=${m% *}
      add "$1" "$([[ $o == root && $(( 8#$m & 8#077 )) -eq 0 ]] && echo true || echo false)" "$path: mode $m, owner $o (expected 600 root)"
    else add "$1" null "$path not found or not accessible (run as root on the GitLab server)"; fi
  done
  local cfg; cfg=$(grep -vE '^\s*#' "$rb" 2>/dev/null) || cfg=""
  if [[ -z $cfg ]]; then
    na_all "Cannot read $rb" GL-LOC-03 GL-LOC-04 GL-LOC-06
  else
    local u; u=$(sed -nE "s/^\s*external_url\s+['\"]([^'\"]+).*/\1/p" <<<"$cfg" | head -1)
    if [[ -z $u ]]; then add GL-LOC-03 null "external_url not set in gitlab.rb"
    else add GL-LOC-03 "$([[ ${u,,} == https://* ]] && echo true || echo false)" "external_url = $u"; fi
    local pr; pr=$(sed -nE "s/^\s*nginx\['ssl_protocols'\]\s*=\s*['\"]([^'\"]+).*/\1/p" <<<"$cfg" | head -1)
    if [[ -z $pr ]]; then add GL-LOC-04 true "nginx['ssl_protocols'] not overridden (Omnibus default is TLSv1.2 TLSv1.3)"
    else add GL-LOC-04 "$(grep -qE 'TLSv1(\.1)?([^.0-9]|$)|SSLv' <<<"$pr" && echo false || echo true)" "nginx['ssl_protocols'] = $pr"; fi
    local bk; bk=$(sed -nE "s/^\s*gitlab_rails\['backup_keep_time'\]\s*=\s*([0-9]+).*/\1/p" <<<"$cfg" | head -1)
    add GL-LOC-06 "$([[ -n $bk ]] && echo true || echo false)" "$([[ -n $bk ]] && echo "backup_keep_time = ${bk}s" || echo "backup_keep_time not set")"
  fi
  if m=$(stat -c '%a %U' "$repos" 2>/dev/null); then
    o=${m#* }; m=${m% *}
    add GL-LOC-05 "$([[ $(( 8#$m & 8#007 )) -eq 0 ]] && echo true || echo false)" "$repos: mode $m, owner $o"
  else add GL-LOC-05 null "$repos not found or not readable"; fi
}

# ---------------------------------------------------------------------- report
CSS=$(cat <<'EOF'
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
EOF
)
JS=$(cat <<'EOF'
var st='ALL',sv='ALL';
function ap(){document.querySelectorAll('details.f').forEach(function(d){
 d.style.display=((st=='ALL'||d.dataset.status==st)&&(sv=='ALL'||d.dataset.sev==sv))?'':'none';});}
document.querySelectorAll('.filters button').forEach(function(b){b.onclick=function(){
 var g=b.dataset.g;document.querySelectorAll('.filters button[data-g="'+g+'"]').forEach(function(x){x.classList.remove('on')});
 b.classList.add('on');if(g=='st')st=b.dataset.v;else sv=b.dataset.v;ap();};});
window.onbeforeprint=function(){document.querySelectorAll('details').forEach(function(d){d.open=true})};
EOF
)
JQ_REPORT=$(cat <<'EOF'
def sr: {"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}[.];
def tr: {"FAIL":0,"N/A":1,"PASS":2}[.];
def cls: {"FAIL":"fail","PASS":"pass","N/A":"na"}[.];
. as $all
| ($all | map(select(.status=="FAIL"))) as $fails
| ($all | map(select(.status=="PASS")) | length) as $np
| ($all | map(select(.status=="N/A")) | length) as $nn
| (if ($np + ($fails|length)) > 0 then (100 * $np / ($np + ($fails|length)) | round) else 0 end) as $score
| def card($s): "<div class=\"card c-\($s|ascii_downcase)\"><b>\($fails|map(select(.severity==$s))|length)</b><span>\($s) failures</span></div>";
  def btn($g;$v;$l;$on): "<button data-g=\"\($g)\" data-v=\"\($v)\"\(if $on then " class=on" else "" end)>\($l)</button>";
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>GitLab CIS Benchmark Report</title><style>\($css)</style></head><body>"
  + @html "<header><h1>GitLab CIS Benchmark Assessment</h1><p>\($url) · generated \($gen)</p></header>"
  + "<main><table class=\"meta-tbl\">"
  + ([["Target",$url],["Generated",$gen],["GitLab version",$ver],["Scanned",$scan],["Local host checks",$local]] | map(@html "<tr><td>\(.[0])</td><td>\(.[1])</td></tr>") | join(""))
  + "</table><div class=\"cards\">" + (["Critical","High","Medium","Low"] | map(card(.)) | join(""))
  + "<div class=\"card c-pass\"><b>\($np)</b><span>Passed</span></div><div class=\"card\"><b>\($nn)</b><span>Not assessed</span></div><div class=\"card\"><b>\($score)%</b><span>Pass rate (assessed)</span></div></div>"
  + "<div class=\"note\"><b>Scope.</b> Read-only checks via the GitLab REST API\(if $local=="yes" then " plus local host checks" else "" end), aligned to the CIS GitLab Benchmark / CIS Software Supply Chain Security Guide themes. IDs (GL-xxx) are this tool&#x27;s own; map them to the licensed benchmark PDF using the &quot;Benchmark area&quot; field. &quot;Not assessed&quot; means the API refused the call or the feature is unlicensed/unavailable, so it is neither a pass nor a fail.</div>"
  + "<div class=\"filters\">" + btn("st";"ALL";"All";true) + btn("st";"FAIL";"Failed";false) + btn("st";"PASS";"Passed";false) + btn("st";"N/A";"Not assessed";false)
  + "<span style=\"width:16px\"></span>" + btn("sv";"ALL";"Any severity";true) + (["Critical","High","Medium","Low"] | map(btn("sv";.;.;false)) | join("")) + "</div>"
  + ($all | sort_by([(.status|tr), (.severity|sr), .id]) | map(
      (.status|cls) as $c | (.severity|ascii_downcase) as $sv
      | "<details class=\"f \($c) sev-\($sv)\" data-status=\"\(.status)\" data-sev=\"\(.severity)\"\(if .status=="FAIL" then " open" else "" end)>"
      + @html "<summary><span class=\"id\">\(.id)</span><span class=\"t\">\(.title)</span>"
      + "<span class=\"b s-\($sv)\">\(.severity)</span><span class=\"b st-\($c)\">\(.status)</span></summary>"
      + @html "<div class=\"body\"><div class=\"grid\"><div><em>Severity</em>\(.severity)</div><div><em>Status</em>\(.status)</div><div><em>Benchmark area</em>\(.section)</div></div><h4>Description</h4><p>\(.description)</p><h4>Remediation</h4><p>\(.remediation)</p><h4>Evidence</h4><pre>\(if (.evidence|length)>0 then (.evidence|join("\n")) else "No additional evidence recorded." end)</pre></div></details>"
    ) | join("\n"))
  + "<footer>gitlab_cis_check.sh v\($tv)</footer></main><script>\($js)</script></body></html>"
EOF
)

# ------------------------------------------------------------------------ main
N_USERS=0; N_GROUPS=0; N_PROJECTS=0
if ! api_obj /version "$TMP/ver.json"; then
  echo "Cannot reach/authenticate to $URL (HTTP $CODE)." >&2; exit 1
fi
VER=$(jq -r '"\(.version) (\(.revision))"' "$TMP/ver.json"); log "GitLab $VER"
log "instance settings"; instance_checks
log "users and tokens";  user_checks
log "groups";            group_checks
log "runners";           runner_checks
log "projects (this can take a while)"; project_checks
((LOCAL)) && { log "local host"; local_checks; }

jq -s -r --arg css "$CSS" --arg js "$JS" --arg url "$URL" --arg gen "$(date '+%Y-%m-%d %H:%M %Z')" --arg ver "$VER" \
  --arg scan "$N_PROJECTS projects, $N_GROUPS top-level groups, $N_USERS active users" \
  --arg local "$( ((LOCAL)) && echo yes || echo no)" --arg tv "$TOOL_VERSION" "$JQ_REPORT" "$FINDINGS" > "$OUT" \
  || { echo "Report generation failed." >&2; exit 1; }
umask 022; chmod 644 "$OUT" 2>/dev/null || true
TOTAL=$(wc -l < "$FINDINGS"); NF=$(jq -s '[.[]|select(.status=="FAIL")]|length' "$FINDINGS")
echo "Report: $OUT  |  $TOTAL checks, $NF failed" >&2
jq -s -e 'any(.[]; .status=="FAIL" and (.severity=="High" or .severity=="Critical"))' "$FINDINGS" >/dev/null && exit 2
exit 0
