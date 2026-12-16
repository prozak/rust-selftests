#!/usr/bin/env bash
# agent-run.sh: one unattended agent window (systemd user unit
# rust-selftests-agent.service, docs/agent-runs.md). When the checkout is a
# clean `main`, no nightly, gate or prover runs and no attended Claude
# session is open in the project, it takes agent/.lock, fast-forwards `main`
# to origin/main and then runs one fresh `claude -p` per item of the
# `auto-ok` queue (scripts/agent_queue.py), one after another, each told to
# follow docs/agent-run-prompt.md and capped by what is left of the window's
# time and budget. After each item the checkout is put back on a clean
# `main` (leftovers committed as WIP on an auto/* branch, never pushed).
# The window stops on an empty queue, too little time or money left, the
# nightly or a gate starting, an item in trouble or an item that did
# nothing. After an item that opened a pull request, a `/code-review` of it
# (at the level the issue's agent-seed marker asks for, else
# $AGENT_REVIEW_LEVEL) posts inline comments and, when there are any, one
# fix round follows (docs/agent-fix-prompt.md); either step in trouble ends
# the window too. When item 1 of a window did nothing, the queue's
# fingerprint (agent_queue.py --fingerprint) goes to agent/nothing-fingerprint
# and later windows skip without starting claude while it is unchanged.
# Every step is timed by the runner (`minutes=` in its meta file).
# scripts/agent_report.py then records the window in agent/runs.tsv and
# posts on #31. A window that does not start is recorded with
# agent_report.py --skipped. Keeps the newest $AGENT_KEEP stamped windows;
# hand-named entries under agent/ are never deleted.
# Environment (defaults): AGENT_BUDGET_USD=40 AGENT_WINDOW_MIN=230
#   AGENT_MIN_LEFT_MIN=45 AGENT_MIN_LEFT_USD=8 AGENT_MAX_ITEMS=0 (no limit)
#   AGENT_KEEP=30 AGENT_MODEL=fable; AGENT_REVIEW=1 (0: no review or fix)
#   AGENT_REVIEW_LEVEL=medium (low|medium|high) AGENT_REVIEW_USD=6
#   AGENT_REVIEW_MIN=30 AGENT_FIX_USD=10 AGENT_FIX_MIN=60;
#   AGENT_PROC_ROOT=/proc (for the tests: where the attended-session check
#   looks for claude processes).
# Usage: scripts/agent-run.sh [--dry-run]   (--dry-run: the checks and the
#        queue lookup only; prints every check, the fingerprint
#        comparison, the candidates and the commands for item 1 and its
#        review and fix steps; fetches, locks, creates and reports nothing)
set -u
# claude lives in ~/.local/bin, which the systemd user environment lacks.
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin${PATH:+:$PATH}"
# An API key in the environment would silently replace the subscription login.
unset ANTHROPIC_API_KEY

dry_run=0
case "${1:-}" in
  "") ;;
  --dry-run) dry_run=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)" || exit 1
if [ -z "$REPO" ] || [ "$REPO" = / ] || [ ! -f "$REPO/scripts/agent_report.py" ]; then
  echo "agent: cannot find the repository from $0" >&2
  exit 1
fi
cd "$REPO" || exit 1
AGENT="$REPO/agent"
STAMP_RE='^[0-9]{8}T[0-9]{6}Z$'
# shellcheck source=paths.sh
. "$REPO/scripts/paths.sh"
# The gate takes these two as well.
LOCKS=("$REPO/nightly/.lock" "$SELFTESTS_OUTPUT/.ci-nightly.lock")
NIGHTLY_UNIT=rust-selftests-nightly.service
# The brackets keep the patterns from matching a command line that quotes them.
PROVER_RE='equiv/[g]uard\.py|equiv/[c]heck\.py'
HEAVY_RE="scripts/[g]ate\\.py|$PROVER_RE"
PROC_ROOT=${AGENT_PROC_ROOT:-/proc}

BUDGET=${AGENT_BUDGET_USD:-40}
WINDOW_MIN=${AGENT_WINDOW_MIN:-230}
MIN_LEFT_MIN=${AGENT_MIN_LEFT_MIN:-45}
MIN_LEFT_USD=${AGENT_MIN_LEFT_USD:-8}
MAX_ITEMS=${AGENT_MAX_ITEMS:-0}
KEEP=${AGENT_KEEP:-30}
MODEL=${AGENT_MODEL:-fable}
REVIEW=${AGENT_REVIEW:-1}
REVIEW_LEVEL=${AGENT_REVIEW_LEVEL:-medium}
REVIEW_USD=${AGENT_REVIEW_USD:-6}
REVIEW_MIN=${AGENT_REVIEW_MIN:-30}
FIX_USD=${AGENT_FIX_USD:-10}
FIX_MIN=${AGENT_FIX_MIN:-60}
# A step after an item's pull request needs at least this much left.
STEP_LEFT_MIN=5
STEP_LEFT_USD=1
for v in BUDGET:AGENT_BUDGET_USD MIN_LEFT_USD:AGENT_MIN_LEFT_USD \
         REVIEW_USD:AGENT_REVIEW_USD FIX_USD:AGENT_FIX_USD; do
  var=${v%%:*}
  [[ ${!var} =~ ^[0-9]+([.][0-9]+)?$ ]] \
    || { echo "agent: ${v#*:} is not an amount: ${!var}" >&2; exit 2; }
done
for v in WINDOW_MIN:AGENT_WINDOW_MIN MIN_LEFT_MIN:AGENT_MIN_LEFT_MIN MAX_ITEMS:AGENT_MAX_ITEMS \
         KEEP:AGENT_KEEP REVIEW_MIN:AGENT_REVIEW_MIN FIX_MIN:AGENT_FIX_MIN; do
  var=${v%%:*}
  [[ ${!var} =~ ^[0-9]+$ ]] \
    || { echo "agent: ${v#*:} is not a whole number: ${!var}" >&2; exit 2; }
done
case $REVIEW in 0|1) ;; *) echo "agent: AGENT_REVIEW is not 0 or 1: $REVIEW" >&2; exit 2 ;; esac
case $REVIEW_LEVEL in
  low|medium|high) ;;
  *) echo "agent: AGENT_REVIEW_LEVEL is not low, medium or high: $REVIEW_LEVEL" >&2; exit 2 ;;
esac

say() { printf 'agent: %s\n' "$*"; }

# Run a command with each line of its standard output prefixed for the journal.
prefixed() {
  local out rc
  out=$("$@")
  rc=$?
  [ -z "$out" ] || printf '%s\n' "$out" | sed 's/^/agent: /'
  return "$rc"
}

# A real run records the skip and ends; a dry run says so and goes on.
skip() {
  if [ "$dry_run" = 1 ]; then
    say "would skip: $1"
    return 0
  fi
  say "skipped: $1"
  prefixed python3 scripts/agent_report.py --skipped "$1" || exit 1
  exit 0
}

ok() {
  [ "$dry_run" = 0 ] || say "ok: $1"
}

# A < B, for decimal amounts.
less() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 < b + 0) }'; }

# Is LOCK free? Test-and-release: take it non-blocking and let go at once.
# A lock file (or its directory) that does not exist is held by no one, and
# none is created here.
lock_free() {
  local lock=$1 rc
  [ -e "$lock" ] || return 0
  flock -n -E 75 "$lock" true
  rc=$?
  [ "$rc" = 0 ] && return 0
  [ "$rc" = 75 ] && return 1
  echo "agent: cannot test lock $lock (flock exit $rc)" >&2
  exit 1
}

nightly_active() { systemctl --user is-active --quiet "$NIGHTLY_UNIT"; }

# Does a process whose command line matches PATTERN (`pgrep -f`) belong to
# the repository at ROOT (default $REPO, a physical path)? Yes when its
# working directory is ROOT or below it, or when an argument matching
# PATTERN, taken relative to that directory, names a path below ROOT (a
# script started by its path from elsewhere, and guard.py's check.py
# children). Another project's scripts/gate.py does not count, nor does a
# process gone before it is looked at. nightly-run.sh has the same function.
ours_running() {
  local pattern=$1 root=${2:-$REPO} pid cwd arg args
  for pid in $(pgrep -f "$pattern"); do
    cwd=$(readlink "/proc/$pid/cwd" 2> /dev/null) || continue
    if [ "$cwd" = "$root" ] || [[ $cwd == "$root"/* ]]; then
      return 0
    fi
    { mapfile -d '' -t args < "/proc/$pid/cmdline"; } 2> /dev/null || continue
    for arg in "${args[@]}"; do
      [[ $arg =~ $pattern ]] || continue
      [[ $arg == /* ]] || arg=$cwd/$arg
      arg=$(readlink -m -- "$arg") || continue
      [[ $arg == "$root"/* ]] && return 0
    done
  done
  return 1
}

# Prints "PID CWD" of a claude process whose working directory is the
# directory above the repository or anything below it, and returns 0; 1 when
# there is none. A claude process is one whose comm is `claude` or whose exe
# is a release under .../claude/versions/. The runner's own ancestors (read
# from the real /proc) do not count, so a start by hand from an attended
# session passes; the processes looked at come from $PROC_ROOT.
attended_session() {
  local top pid=$$ stat fields ancestors=" " p comm exe cwd
  top=$(cd "$REPO/.." && pwd -P) || return 1
  while [[ $pid =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ]; do
    ancestors+="$pid "
    { stat=$(< "/proc/$pid/stat"); } 2> /dev/null || break
    read -r -a fields <<< "${stat##*) }"
    pid=${fields[1]:-}
  done
  for p in "$PROC_ROOT"/[0-9]*; do
    pid=${p##*/}
    [[ $pid =~ ^[0-9]+$ ]] || continue
    [[ $ancestors == *" $pid "* ]] && continue
    { comm=$(< "$p/comm"); } 2> /dev/null || continue
    exe=$(readlink "$p/exe" 2> /dev/null)
    [ "$comm" = claude ] || [[ $exe == */claude/versions/* ]] || continue
    cwd=$(readlink "$p/cwd" 2> /dev/null) || continue
    if [ "$cwd" = "$top" ] || [[ $cwd == "$top"/* ]]; then
      echo "$pid $cwd"
      return 0
    fi
  done
  return 1
}

auto_branches() { git for-each-ref --format='%(refname:short)' 'refs/heads/auto/*'; }

# Put the checkout back on a clean main after item N; print what had to be
# done (nothing when nothing was needed) and return 1 when it is not a clean
# main afterwards. Leftover changes are committed as WIP on the branch the
# item ended on, or on auto/wip-<stamp>-<n> when that was main or a detached
# HEAD; nothing is pushed and nothing is killed.
back_to_main() {
  local n=$1 notes=() branch status now
  branch=$(git symbolic-ref --short -q HEAD) || branch=""
  [ "$branch" = main ] || notes+=("the run ended on ${branch:-a detached HEAD}")
  if ! status=$(git status --porcelain); then
    notes+=("git status failed")
  elif [ -n "$status" ]; then
    if [ "$branch" = main ] || [ -z "$branch" ]; then
      if git checkout -q -b "auto/wip-$stamp-$n" >&2; then
        branch="auto/wip-$stamp-$n"
      fi
    fi
    if [ -n "$branch" ] && [ "$branch" != main ] && git add -A >&2 \
       && git commit -q -m "WIP: interrupted unattended run $stamp/$n" >&2; then
      notes+=("uncommitted changes committed to $branch as WIP (not pushed)")
    else
      notes+=("could not commit the uncommitted changes")
    fi
  fi
  now=$(git symbolic-ref --short -q HEAD) || now=""
  if [ "$now" != main ]; then
    if git checkout -q main >&2; then
      notes+=("checked out main")
    else
      notes+=("could not check out main")
    fi
  fi
  if ours_running "$HEAVY_RE"; then
    notes+=("a gate or prover is still running (left alone)")
  fi
  now=$(git symbolic-ref --short -q HEAD) || now=""
  status=$(git status --porcelain 2> /dev/null) || status="?"
  local rc=0
  if [ "$now" != main ] || [ -n "$status" ]; then
    notes+=("the checkout is NOT back on a clean main")
    rc=1
  fi
  local IFS=';'
  local text="${notes[*]}"
  printf '%s\n' "${text//;/; }"
  return "$rc"
}

# ---------------------------------------------------------------- preflight

if lock_free "$AGENT/.lock"; then
  ok "no other agent window (agent/.lock free)"
else
  skip "another agent window is running (agent/.lock held)"
fi
branch=$(git symbolic-ref --short -q HEAD) || branch="(detached HEAD)"
if [ "$branch" = main ]; then ok "on main"; else skip "branch is $branch, not main"; fi
dirty=$(git status --porcelain --untracked-files=no) || { echo "agent: git status failed" >&2; exit 1; }
if [ -z "$dirty" ]; then
  ok "no tracked file modified"
  # Everything the WIP sweep after an item commits must have come from the window.
  untracked=$(git status --porcelain --untracked-files=normal) \
    || { echo "agent: git status failed" >&2; exit 1; }
  if [ -z "$untracked" ]; then
    ok "no untracked file"
  else
    first=$(printf '%s\n' "$untracked" | head -n 3 | cut -c4- | paste -sd ' ')
    skip "untracked files in the checkout: $first"
  fi
else
  skip "tracked files are modified"
fi
for lock in "${LOCKS[@]}"; do
  if lock_free "$lock"; then ok "lock free: $lock"; else skip "lock held: $lock"; fi
done
if ours_running "$PROVER_RE"; then
  skip "the prover is running (equiv/guard.py or equiv/check.py)"
else
  ok "the prover is not running"
fi
if nightly_active; then
  skip "the nightly is running ($NIGHTLY_UNIT active)"
else
  ok "the nightly is not running"
fi
# agent/observer-ok (git-ignored, never deleted here): the user's opt-in to
# windows beside a session that only watches; the other checks still apply.
OBSERVER_OK="$AGENT/observer-ok"
if attended=$(attended_session); then
  if [ ! -e "$OBSERVER_OK" ]; then
    skip "an attended Claude session is open in the project (pid ${attended%% *}, cwd ${attended#* }) (touch agent/observer-ok to allow windows beside an observing session)"
  elif [ "$dry_run" = 1 ]; then
    say "ok: attended Claude session (pid ${attended%% *}) allowed by agent/observer-ok"
  else
    say "an attended Claude session is open (pid ${attended%% *}, cwd ${attended#* }); agent/observer-ok is present, going on"
  fi
else
  ok "no attended Claude session in the project"
fi

# An item's branch is cut from local main: unpushed commits would end up in
# its pull request. A dry run compares with origin/main as it is locally.
check_pushed() {
  local head remote
  head=$(git rev-parse -q --verify HEAD) || head=""
  remote=$(git rev-parse -q --verify refs/remotes/origin/main) || remote=""
  if [ -n "$head" ] && [ "$head" = "$remote" ]; then
    ok "main is origin/main"
  else
    skip "main has commits that are not on origin/main (push first)"
  fi
}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
window="agent/$stamp"

# `<fingerprint> <stamp>` of the last window whose item 1 did nothing, or an
# empty line. Sets `fingerprint` (empty when agent_queue.py fails) and skips
# when it is the stored one.
NOTHING="$AGENT/nothing-fingerprint"
check_fingerprint() {
  local last="" last_stamp=""
  if ! fingerprint=$(python3 scripts/agent_queue.py --fingerprint) \
     || ! [[ $fingerprint =~ ^[0-9a-f]{64}$ ]]; then
    fingerprint=""
    say "fingerprint unknown (agent_queue.py --fingerprint failed)"
    return 0
  fi
  [ ! -f "$NOTHING" ] || read -r last last_stamp < "$NOTHING"
  if [ -n "$last" ] && [ "$fingerprint" = "$last" ]; then
    skip "nothing changed since window ${last_stamp:-?} found nothing to do"
  elif [ "$dry_run" = 1 ]; then
    say "fingerprint differs from the last empty window"
  fi
}

# The `claude -p` command for PROMPT with a MINUTES timeout and a USD budget;
# sets `cmd`.
claude_cmd() {
  local prompt=$1 minutes=$2 usd=$3 session=$4
  cmd=(timeout --signal=INT --kill-after=120 "${minutes}m"
    claude -p "$prompt"
    --model "$MODEL" --permission-mode auto --permission-prompts none
    --max-budget-usd "$usd" --session-id "$session"
    --output-format stream-json --verbose)
}
item_prompt() {
  echo "Read docs/agent-run-prompt.md and follow it. Candidate issues: $2. The paths changed by open auto pull requests are listed in $window/$1.open-pr-files, one per line as \`path\` or \`path[row]\` followed by the pull request's number; if that file is empty there are none."
}
# The review prompt at LEVEL for pull request PULL.
review_prompt() { echo "/code-review $1 $2 --comment"; }
fix_prompt() { echo "Read docs/agent-fix-prompt.md and follow it. Pull request: $1."; }

# The smaller of two amounts (two decimals) / of two whole numbers.
min_usd() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", (a + 0 < b + 0) ? a : b }'; }
min_int() { if [ "$1" -lt "$2" ]; then echo "$1"; else echo "$2"; fi; }

# Print `cmd` as a dry run would run it, its output going to BASE.*.
show_cmd() {
  printf 'agent: %s:' "$1"
  printf ' %q' "${cmd[@]}"
  printf ' < /dev/null > %q 2> %q\n' "$2.jsonl" "$2.stderr"
}

if [ "$dry_run" = 1 ]; then
  check_pushed
  check_fingerprint
  if candidates=$(python3 scripts/agent_queue.py --verbose --exclude ""); then
    read -r -a words <<< "$candidates"
    candidates="${words[*]}"
    say "candidates: ${candidates:-(none)}"
    [ -n "$candidates" ] || skip "queue empty"
  else
    skip "queue lookup failed"
    candidates="(unknown)"
  fi
  left_usd=$(awk -v b="$BUDGET" 'BEGIN { printf "%.2f", b }')
  claude_cmd "$(item_prompt 1 "$candidates")" "$WINDOW_MIN" "$left_usd" "<uuidgen>"
  show_cmd "would run" "$window/1"
  if [ "$REVIEW" = 1 ]; then
    claude_cmd "$(review_prompt "$REVIEW_LEVEL" "<pr>")" "$(min_int "$WINDOW_MIN" "$REVIEW_MIN")" \
      "$(min_usd "$left_usd" "$REVIEW_USD")" "<uuidgen>"
    show_cmd "would run after a pull request" "$window/1.review"
    claude_cmd "$(fix_prompt "<pr>")" "$(min_int "$WINDOW_MIN" "$FIX_MIN")" \
      "$(min_usd "$left_usd" "$FIX_USD")" "<uuidgen>"
    show_cmd "would run when the review left comments" "$window/1.fix"
  else
    say "review step off"
  fi
  exit 0
fi

mkdir -p "$AGENT" || exit 1
exec 9> "$AGENT/.lock" || exit 1
flock -n 9 || skip "another agent window is running (agent/.lock held)"

if ! GIT_TERMINAL_PROMPT=0 timeout 300 git fetch --quiet --prune origin < /dev/null; then
  skip "git fetch failed"
fi
git merge --quiet --ff-only origin/main || skip "main cannot be fast-forwarded to origin/main"
check_pushed
check_fingerprint

# --------------------------------------------------------------- the window

n=0
tried=""
spent=0
stop=""
add_tried() {
  [[ $1 =~ ^[0-9]+$ ]] || return 0
  [[ " $tried " == *" $1 "* ]] && return 0
  tried="${tried:+$tried }$1"
}
left() {
  left_min=$(( WINDOW_MIN - SECONDS / 60 ))
  left_usd=$(awk -v b="$BUDGET" -v s="$spent" 'BEGIN { printf "%.2f", b - s }')
}
new_session() { uuidgen 2> /dev/null || cat /proc/sys/kernel/random/uuid; }

# Run `cmd` with its output in BASE.jsonl and BASE.stderr; sets rc and
# step_min, the run's wall-clock minutes (the result's duration_ms leaves out
# the time between turns).
run_cmd() {
  local base=$1 t0=$SECONDS
  # 9>&-: nothing the run leaves running keeps agent/.lock held.
  "${cmd[@]}" < /dev/null > "$base.jsonl" 2> "$base.stderr" 9>&-
  rc=$?
  step_min=$(awk -v s="$((SECONDS - t0))" 'BEGIN { printf "%.1f", s / 60 }')
}

# Read the reporter's --item LINE into cost, trouble, outcome, issue and pr
# (callers may make them local) and add the cost to the window's spend.
parse_line() {
  local kv words
  cost=0 trouble=1 outcome=none issue=- pr=-
  read -r -a words <<< "$1"
  for kv in "${words[@]}"; do
    case $kv in
      cost=*) cost=${kv#cost=} ;;
      trouble=*) trouble=${kv#trouble=} ;;
      outcome=*) outcome=${kv#outcome=} ;;
      issue=*) issue=${kv#issue=} ;;
      pr=*) pr=${kv#pr=} ;;
    esac
  done
  [[ $cost =~ ^[0-9]+([.][0-9]+)?$ ]] || { cost=0; trouble=1; }
  spent=$(awk -v s="$spent" -v c="$cost" 'BEGIN { printf "%.4f", s + c }')
}

# STEP (review or fix) of item N's pull request PULL (a review at LEVEL).
# Returns 0 when it ran cleanly, 2 when it was skipped for lack of time or
# money, 1 (with `stop` set) when the window must end. A review sets `findings`: the number of
# inline review comments on the pull request afterwards, or `?`.
run_step() {
  local step=$1 n=$2 pull=$3 level=${4:-$REVIEW_LEVEL} max_min max_usd prompt minutes usd
  local base session
  local cleanup clean line cost trouble outcome issue pr
  left
  if [ "$left_min" -lt "$STEP_LEFT_MIN" ] || less "$left_usd" "$STEP_LEFT_USD"; then
    say "item $n: $step step skipped: too little left ($left_min min, \$$left_usd)"
    return 2
  fi
  if [ "$step" = review ]; then
    max_min=$REVIEW_MIN max_usd=$REVIEW_USD prompt=$(review_prompt "$level" "$pull")
  else
    max_min=$FIX_MIN max_usd=$FIX_USD prompt=$(fix_prompt "$pull")
  fi
  minutes=$(min_int "$left_min" "$max_min")
  usd=$(min_usd "$left_usd" "$max_usd")
  base="$window/$n.$step"
  session=$(new_session)
  claude_cmd "$prompt" "$minutes" "$usd" "$session"
  say "item $n: $step of pull request #$pull; $minutes min, \$$usd; session $session"
  run_cmd "$base"
  cleanup=$(back_to_main "$n-$step")
  clean=$?
  cleanup=${cleanup//$'\n'/ }
  if [ "$step" = review ]; then
    findings=$(python3 scripts/agent_queue.py --pr-comments "$pull") || findings="?"
    [[ $findings =~ ^[0-9]+$ ]] || findings="?"
  fi
  say "item $n: $step exit $rc after $step_min min${cleanup:+; cleanup: $cleanup}"
  {
    echo "exit=$rc"
    echo "pr=$pull"
    [ "$step" != review ] || echo "findings=$findings"
    echo "minutes=$step_min"
    [ -z "$cleanup" ] || echo "cleanup=$cleanup"
  } > "$base.meta" || exit 1
  if ! line=$(python3 scripts/agent_report.py --item "$base.jsonl" --step "$step"); then
    stop="item $n ($step) could not be read (agent_report.py --item failed)"
    return 1
  fi
  say "item $n: $step: $line"
  parse_line "$line"
  if [ "$clean" != 0 ]; then
    stop="the checkout is not back on a clean main after item $n ($step)"
    return 1
  fi
  if [ "$trouble" != 0 ]; then
    stop="trouble in item $n ($step)"
    return 1
  fi
  return 0
}

while :; do
  n=$((n + 1))
  left
  if [ "$MAX_ITEMS" -gt 0 ] && [ "$n" -gt "$MAX_ITEMS" ]; then
    stop="item limit"
    break
  fi
  if { [ "$n" -gt 1 ] && { [ "$left_min" -lt "$MIN_LEFT_MIN" ] || less "$left_usd" "$MIN_LEFT_USD"; }; } \
     || [ "$left_min" -lt 1 ] || ! less 0 "$left_usd"; then
    stop="too little left: $left_min min, \$$left_usd"
    break
  fi
  if [ "$n" -gt 1 ]; then
    busy=0
    nightly_active && busy=1
    for lock in "${LOCKS[@]}"; do lock_free "$lock" || busy=1; done
    if [ "$busy" = 1 ]; then
      stop="nightly or gate running"
      break
    fi
  fi
  if ! candidates=$(python3 scripts/agent_queue.py --verbose --exclude "$tried"); then
    stop="queue lookup failed"
    break
  fi
  read -r -a words <<< "$candidates"
  candidates="${words[*]}"
  if [ -z "$candidates" ]; then
    stop="queue empty"
    break
  fi
  mkdir -p "$window" || exit 1
  if ! python3 scripts/agent_queue.py --open-pr-files > "$window/$n.open-pr-files"; then
    say "item $n: open pull request files unknown (agent_queue.py failed)"
    : > "$window/$n.open-pr-files"
  fi
  before=$(auto_branches)
  session=$(new_session)
  claude_cmd "$(item_prompt "$n" "$candidates")" "$left_min" "$left_usd" "$session"
  say "item $n: candidates $candidates; $left_min min, \$$left_usd left; session $session"
  run_cmd "$window/$n"
  cleanup=$(back_to_main "$n")
  clean=$?
  cleanup=${cleanup//$'\n'/ }
  say "item $n: claude exit $rc after $step_min min${cleanup:+; cleanup: $cleanup}"
  {
    echo "exit=$rc"
    echo "candidates=$candidates"
    echo "minutes=$step_min"
    [ -z "$cleanup" ] || echo "cleanup=$cleanup"
  } > "$window/$n.meta" || exit 1
  if ! line=$(python3 scripts/agent_report.py --item "$window/$n.jsonl"); then
    stop="item $n could not be read (agent_report.py --item failed)"
    break
  fi
  say "item $n: $line"
  parse_line "$line"
  if [ "$n" = 1 ]; then
    case $outcome in
      nothing|none)
        # Item 1 found nothing to do: later windows skip while nothing changes.
        if [ "$trouble" = 0 ] && [ "$clean" = 0 ] && [ -n "$fingerprint" ]; then
          printf '%s %s\n' "$fingerprint" "$stamp" > "$NOTHING" || exit 1
        fi ;;
      *) [ ! -s "$NOTHING" ] || printf '\n' > "$NOTHING" || exit 1 ;;
    esac
  fi
  # A pull request does not end its issue for the window: the queue passes
  # it over while the pull request is open, unless it is a checklist issue.
  if [ "$outcome" != pr ]; then
    add_tried "$issue"
    while IFS= read -r b; do
      [ -n "$b" ] || continue
      printf '%s\n' "$before" | command grep -qxF -- "$b" && continue
      [[ $b =~ ^auto/([0-9]+)- ]] && add_tried "${BASH_REMATCH[1]}"
    done < <(auto_branches)
  fi
  if [ "$clean" != 0 ]; then
    stop="the checkout is not back on a clean main after item $n"
    break
  fi
  if [ "$trouble" != 0 ]; then
    stop="trouble in item $n"
    break
  fi
  case $outcome in
    nothing|none) stop="item $n did nothing"; break ;;
  esac
  [ "$outcome" = pr ] && [ "$REVIEW" = 1 ] || continue
  if ! [[ $pr =~ ^[0-9]+$ ]]; then
    say "item $n: review step skipped: no pull request number in the item's line"
    continue
  fi
  # The issue's agent-seed marker may ask for its own review level; the item's
  # line rarely names the issue, so it is usually found from the pull
  # request's branch auto/<issue>-...
  level=$REVIEW_LEVEL
  if [[ $issue =~ ^[0-9]+$ ]]; then
    ask=(--review-level "$issue") from="issue #$issue"
  else
    ask=(--review-level-pull "$pr") from="pull request #$pr"
  fi
  if asked=$(python3 scripts/agent_queue.py "${ask[@]}"); then
    case $asked in
      low|medium|high) level=$asked; say "item $n: review level $level ($from)" ;;
    esac
  fi
  findings="?"
  run_step review "$n" "$pr" "$level"
  status=$?
  [ "$status" = 1 ] && break
  if [ "$status" = 0 ] && [[ $findings =~ ^[0-9]+$ ]] && [ "$findings" -gt 0 ]; then
    run_step fix "$n" "$pr"
    [ $? = 1 ] && break
  fi
done

# No item started: nothing to report but the skip.
[ -d "$window" ] || skip "$stop"
say "window $window stopped: $stop"
prefixed python3 scripts/agent_report.py "$window" --stop "$stop" || exit 1

# Retention: all but the newest $KEEP stamp-named window directories go.
stamps=()
for path in "$AGENT"/*; do
  name=${path##*/}
  [ -d "$path" ] && [[ $name =~ $STAMP_RE ]] && stamps+=("$name")
done
[ "${#stamps[@]}" -gt 0 ] || exit 0
mapfile -t stamps < <(printf '%s\n' "${stamps[@]}" | sort -u)
old=$(( ${#stamps[@]} - KEEP ))
for (( i = 0; i < old; i++ )); do
  s=${stamps[i]}
  [[ $s =~ $STAMP_RE ]] || continue
  rm -rf -- "${AGENT:?}/$s" || exit 1
done
exit 0
