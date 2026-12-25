#!/usr/bin/env bash
# nightly-run.sh: the scheduled nightly's entry point (systemd user unit
# rust-selftests-nightly.service, docs/ci-nightly.md "Scheduled run").
# Runs `make ci-nightly` into nightly/<UTC stamp>/ when the checkout is a
# clean `main` and nothing else holds the gate, runs the prover or runs an
# unattended agent window (agent/.lock, scripts/agent-run.sh), re-proves
# alone the objects whose proof verdict moved between two non-proof verdicts
# (scripts/nightly_recheck.py), refreshes the task-class checklist issues
# (scripts/agent_seed.py), then hands the summary to
# scripts/nightly_report.py, which files or updates the `nightly` issue only
# when the results differ from the committed baselines or the recheck or
# agent_seed.py exited non-zero (their exit statuses are in
# nightly/<stamp>/post-steps.tsv), and the `nightly-unstable` issue for
# those moves.
# A night that does not run is recorded with nightly_report.py --skipped.
# Before the run, deletes the local auto/* branches already merged into
# origin/main (after a `git fetch --prune origin`; never fails the night).
# Keeps the newest 14 stamped runs; hand-named directories under nightly/
# are never deleted.
# Usage: scripts/nightly-run.sh [--dry-run]   (--dry-run: the checks only;
#        prints what would run, runs no make, reports nothing, fetches and
#        deletes nothing)
set -u
export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin${PATH:+:$PATH}"

dry_run=0
case "${1:-}" in
  "") ;;
  --dry-run) dry_run=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)" || exit 1
if [ -z "$REPO" ] || [ "$REPO" = / ] || [ ! -f "$REPO/scripts/ci_nightly.py" ]; then
  echo "nightly: cannot find the repository from $0" >&2
  exit 1
fi
cd "$REPO" || exit 1
NIGHTLY="$REPO/nightly"
KEEP=14
STAMP_RE='^[0-9]{8}T[0-9]{6}Z$'
# SELFTESTS_OUTPUT as equiv/paths.py and so ci_nightly.py's C_DIR see it.
# shellcheck source=paths.sh
. "$REPO/scripts/paths.sh"
LOCKS=("$NIGHTLY/.lock" "$SELFTESTS_OUTPUT/.ci-nightly.lock" "$REPO/agent/.lock")

report() {
  if [ "$dry_run" = 1 ]; then
    printf 'would run: python3 scripts/nightly_report.py'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  python3 scripts/nightly_report.py "$@"
}

# Record step NAME's exit status RC in the run directory for the report.
step() {
  local name=$1 rc=$2 what=$1
  [ "$name" = agent_seed ] && what=agent_seed.py
  printf '%s\t%s\n' "$name" "$rc" >> "$out/post-steps.tsv"
  [ "$rc" = 0 ] || echo "nightly: $what failed, exit $rc; see $out.log"
}

skip() {
  echo "nightly: skipped: $1"
  report --skipped "$1" || exit 1
  exit 0
}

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
  echo "nightly: cannot test lock $lock (flock exit $rc)" >&2
  exit 1
}

# Does a process whose command line matches PATTERN (`pgrep -f`) belong to
# the repository at ROOT (default $REPO, a physical path)? Yes when its
# working directory is ROOT or below it, or when an argument matching
# PATTERN, taken relative to that directory, names a path below ROOT (a
# script started by its path from elsewhere, and guard.py's check.py
# children). Another project's equiv/guard.py does not count, nor does a
# process gone before it is looked at. agent-run.sh has the same function.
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

# Delete the local auto/* branches that are ancestors of origin/main: their
# pull request was merged and GitHub already deleted the remote branch. Only
# `git branch -d`, only auto/*; nothing here fails or skips the night.
# --dry-run: no fetch, judged against origin/main as it is locally.
prune_merged_branches() {
  local b
  if [ "$dry_run" = 0 ] \
     && ! GIT_TERMINAL_PROMPT=0 timeout 300 git fetch --quiet --prune origin < /dev/null; then
    echo "nightly: branch cleanup skipped: fetch failed"
    return 0
  fi
  if ! git rev-parse --verify -q refs/remotes/origin/main > /dev/null; then
    echo "nightly: branch cleanup skipped: no origin/main"
    return 0
  fi
  while IFS= read -r b; do
    [ -n "$b" ] && [ "$b" != "$branch" ] || continue
    git merge-base --is-ancestor "refs/heads/$b" refs/remotes/origin/main 2> /dev/null || continue
    if [ "$dry_run" = 1 ]; then
      echo "would delete merged branch $b"
    elif git branch -d "$b" > /dev/null; then
      echo "nightly: deleted merged branch $b"
    fi
  done < <(git for-each-ref --format='%(refname:short)' 'refs/heads/auto/*')
  return 0
}

branch=$(git symbolic-ref --short -q HEAD) || branch="(detached HEAD)"
[ "$branch" = main ] || skip "branch is $branch, not main"
dirty=$(git status --porcelain --untracked-files=no) || { echo "nightly: git status failed" >&2; exit 1; }
[ -z "$dirty" ] || skip "tracked files are modified on main"
for lock in "${LOCKS[@]}"; do
  lock_free "$lock" || skip "lock held: $lock"
done
# The bracket keeps the pattern from matching a command line that quotes it.
if ours_running 'equiv/[g]uard\.py|equiv/[c]heck\.py'; then
  skip "the prover is running (equiv/guard.py or equiv/check.py)"
fi
prune_merged_branches

stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="nightly/$stamp"
if [ "$dry_run" = 1 ]; then
  echo "would run: make ci-nightly NIGHTLY_OUT=$out > $out.log 2>&1"
  echo "would run: .venv/bin/python scripts/nightly_recheck.py $out >> $out.log 2>&1"
  echo "would run: python3 scripts/agent_seed.py"
  report "$out"
else
  mkdir -p "$NIGHTLY" || exit 1
  make ci-nightly NIGHTLY_OUT="$out" > "$out.log" 2>&1
  echo "nightly: $out finished, make exit $?"
  if [ -f "$out/summary.json" ]; then
    # A failed recheck leaves its objects "not rechecked" in the report;
    # both failures are findings there (post-steps.tsv) and stop nothing.
    "$REPO/.venv/bin/python" scripts/nightly_recheck.py "$out" >> "$out.log" 2>&1
    step recheck $?
    # Refill the task-class checklists.
    python3 scripts/agent_seed.py >> "$out.log" 2>&1
    step agent_seed $?
    report "$out" || exit 1
  else
    report --skipped "no summary: see $out.log" || exit 1
  fi
fi

# Retention: the stamps of run directories and their logs, oldest first; all
# but the newest $KEEP go. Only names that match the stamp exactly qualify.
stamps=()
for path in "$NIGHTLY"/*; do
  name=${path##*/}
  if [ -d "$path" ] && [[ $name =~ $STAMP_RE ]]; then
    stamps+=("$name")
  elif [ -f "$path" ] && [[ ${name%.log} =~ $STAMP_RE ]] && [ "$name" = "${name%.log}.log" ]; then
    stamps+=("${name%.log}")
  fi
done
[ "${#stamps[@]}" -gt 0 ] || exit 0
mapfile -t stamps < <(printf '%s\n' "${stamps[@]}" | sort -u)
old=$(( ${#stamps[@]} - KEEP ))
for (( i = 0; i < old; i++ )); do
  s=${stamps[i]}
  [[ $s =~ $STAMP_RE ]] || continue
  if [ "$dry_run" = 1 ]; then
    echo "would delete: nightly/$s nightly/$s.log"
    continue
  fi
  [ -d "$NIGHTLY/$s" ] && { rm -rf -- "${NIGHTLY:?}/$s" || exit 1; }
  [ -f "$NIGHTLY/$s.log" ] && { rm -f -- "${NIGHTLY:?}/$s.log" || exit 1; }
done
exit 0
