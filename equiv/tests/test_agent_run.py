"""scripts/agent-run.sh: skips, the window's loop, cleanup, retention, in a
throwaway checkout with fakes for claude, the queue and the reporter."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
STAMP = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
UUID = "00000000-0000-4000-8000-000000000001"
DEFAULT_LINE = "cost=1.0000 minutes=1.0 trouble=0 outcome=pr issue=-"
PR_LINE = "cost=2.0000 minutes=1.0 trouble=0 outcome=pr issue=- pr=120"
REVIEW_LINE = "cost=1.0000 minutes=1.0 trouble=0 outcome=review issue=- pr=120"
FIX_LINE = "cost=1.0000 minutes=1.0 trouble=0 outcome=fixed issue=- pr=120"

# FAKE_ITEMS, FAKE_REVIEWS, FAKE_FIXES: JSON lists, one dict per call of
# that kind (chosen by the prompt's first words): `line` (the stream's first
# line, which the fake reporter answers --item with), `branch` (create it),
# `commit` (commit a file there), `back` (check out main again), `dirty`
# (leave an untracked file), `touch` (files to create under $HOME), `exit`.
FAKE_CLAUDE = """#!/usr/bin/env python3
import json, os, subprocess, sys
home = os.environ["HOME"]
calls = os.path.join(home, "claude-calls")
prompt = sys.argv[sys.argv.index("-p") + 1]
kind = ("review" if prompt.startswith("/code-review ")
        else "fix" if prompt.startswith("Read docs/agent-fix-prompt.md") else "item")
n = sum(1 for line in open(calls) if json.loads(line)["kind"] == kind) \
    if os.path.exists(calls) else 0
with open(calls, "a") as f:
    f.write(json.dumps({"kind": kind, "argv": sys.argv[1:], "cwd": os.getcwd(),
                        "api_key": os.environ.get("ANTHROPIC_API_KEY"),
                        "stdin": sys.stdin.read()}) + "\\n")
items = json.loads(os.environ.get({"item": "FAKE_ITEMS", "review": "FAKE_REVIEWS",
                                   "fix": "FAKE_FIXES"}[kind], "[]"))
item = items[n] if n < len(items) else {}
def git(*args):
    subprocess.run(["git", *args], check=True, capture_output=True)
if item.get("branch"):
    git("checkout", "-q", "-b", item["branch"])
    if item.get("commit"):
        with open(item["branch"].replace("/", "-") + ".txt", "w") as f:
            f.write("work")
        git("add", ".")
        git("commit", "-q", "-m", "work")
    if item.get("back"):
        git("checkout", "-q", "main")
if item.get("dirty"):
    with open("dirty.txt", "w") as f:
        f.write("dirty")
for name in item.get("touch", []):
    open(os.path.join(home, name), "w").close()
default = {"item": "%s", "review": "%s", "fix": "%s"}[kind]
print(item.get("line", default))
print("claude noise", file=sys.stderr)
sys.exit(item.get("exit", 0))
""" % (DEFAULT_LINE, REVIEW_LINE, FIX_LINE)

FAKE_QUEUE = """import json, os, sys
home = os.environ["HOME"]
calls = os.path.join(home, "calls")
before = 0
if os.path.exists(calls):
    before = sum(1 for line in open(calls) if json.loads(line)[:1] == ["queue"]
                 and "--exclude" in json.loads(line))
with open(calls, "a") as f:
    f.write(json.dumps(["queue", *sys.argv[1:]]) + "\\n")
if "--fingerprint" in sys.argv:
    answer = os.environ.get("FAKE_FINGERPRINT", "a" * 64)
    if answer == "fail":
        sys.exit(1)
    print(answer)
    sys.exit(0)
if "--review-level" in sys.argv:
    levels = json.loads(os.environ.get("FAKE_REVIEW_LEVELS", "{}"))
    print(levels.get(sys.argv[sys.argv.index("--review-level") + 1], ""))
    sys.exit(0)
if "--review-level-pull" in sys.argv:
    levels = json.loads(os.environ.get("FAKE_PULL_LEVELS", "{}"))
    print(levels.get(sys.argv[sys.argv.index("--review-level-pull") + 1], ""))
    sys.exit(0)
if "--pr-comments" in sys.argv:
    answer = os.environ.get("FAKE_PR_COMMENTS", "0")
    if answer == "fail":
        sys.exit(1)
    print(answer)
    sys.exit(0)
if "--open-pr-files" in sys.argv:
    print(os.environ.get("FAKE_PR_FILES", "scripts/translint.py\\t#7"))
    sys.exit(0)
answers = json.loads(os.environ.get("FAKE_QUEUE", '["12 34"]'))
answer = answers[before] if before < len(answers) else ""
if answer is None:
    sys.exit(1)
print(answer)
"""

FAKE_REPORT = """import json, os, sys
home = os.environ["HOME"]
with open(os.path.join(home, "calls"), "a") as f:
    f.write(json.dumps(["report", *sys.argv[1:]]) + "\\n")
if sys.argv[1] == "--item":
    stream = sys.argv[2]
    line = open(stream).readline().strip()
    meta = open(stream[:-len(".jsonl")] + ".meta").read()
    # As the real reporter: a cleanup makes the item trouble.
    if ("\\n" + meta).count("\\ncleanup="):
        line = line.replace("trouble=0", "trouble=1")
    print(line)
    sys.exit(0)
print("reported")
sys.exit(int(os.environ.get("FAKE_REPORT_EXIT", "0")))
"""

FAKES = {
    "claude": FAKE_CLAUDE,
    "systemctl": '#!/bin/sh\n[ "$*" = "--user is-active --quiet rust-selftests-nightly.service" ]'
                 ' && [ -e "$HOME/nightly-active" ]\n',
    "uuidgen": f"#!/bin/sh\necho {UUID}\n",
    # Records the duration of each `timeout --signal=INT ...` (a claude run).
    "timeout": '#!/bin/sh\nif [ "$1" = --signal=INT ]; then echo "$3" >> "$HOME/timeouts";'
               ' shift 3; else shift; fi\nexec "$@"\n',
}


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout


def commit_on_origin(tmp_path, origin, name):
    """Push a commit to ORIGIN's main from a second clone; return its hash."""
    clone = tmp_path / f"clone-{name}"
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
    (clone / f"{name}.txt").write_text(name)
    git(clone, "-c", "user.name=o", "-c", "user.email=o@o", "add", ".")
    git(clone, "-c", "user.name=o", "-c", "user.email=o@o", "commit", "-q", "-m", name)
    git(clone, "push", "-q", "origin", "main")
    return git(clone, "rev-parse", "HEAD").strip()


@pytest.fixture
def checkout(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    for name in ["agent-run.sh", "paths.sh"]:
        shutil.copy(ROOT / "scripts" / name, repo / "scripts" / name)
    (repo / "scripts/agent_queue.py").write_text(FAKE_QUEUE)
    (repo / "scripts/agent_report.py").write_text(FAKE_REPORT)
    (repo / ".gitignore").write_text("agent/\nnightly/\n")
    (repo / "README").write_text("readme\n")
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    git(repo.parent, "init", "-q", "-b", "main", str(repo))
    git(repo, "config", "user.name", "t")
    git(repo, "config", "user.email", "t@t")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "init")
    git(repo, "remote", "add", "origin", str(origin))
    git(repo, "push", "-q", "-u", "origin", "main")
    home = tmp_path / "home"
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    for name, body in FAKES.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    output = tmp_path / "selftests"
    output.mkdir()
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    env = {k: v for k, v in os.environ.items()
           if k not in {"BUILD_DIR", "SELFTESTS_OUTPUT", "ANTHROPIC_API_KEY"}
           and not k.startswith("AGENT_")}
    env.update(HOME=str(home), SELFTESTS_OUTPUT=str(output), AGENT_PROC_ROOT=str(proc_root),
               GIT_CONFIG_NOSYSTEM="1")

    def run(*args, **extra):
        for key in ["FAKE_ITEMS", "FAKE_REVIEWS", "FAKE_FIXES", "FAKE_QUEUE",
                    "FAKE_REVIEW_LEVELS", "FAKE_PULL_LEVELS"]:
            if key in extra:
                extra[key] = json.dumps(extra[key])
        proc = subprocess.run(["bash", str(repo / "scripts/agent-run.sh"), *args],
                              env=dict(env, **extra), capture_output=True, text=True)
        for line in proc.stdout.splitlines():
            assert line.startswith("agent: "), line
        calls = home / "calls"
        calls = [json.loads(c) for c in calls.read_text().splitlines()] if calls.exists() else []
        claude = home / "claude-calls"
        claude = [json.loads(c) for c in claude.read_text().splitlines()] \
            if claude.exists() else []
        return proc, calls, claude
    run.repo, run.home, run.output, run.proc, run.origin = repo, home, output, proc_root, origin
    run.tmp = tmp_path
    return run


def meta(path):
    """A meta file's text with its wall-clock `minutes=` value, checked to be
    a number with one decimal, shown as M."""
    text = Path(path).read_text()
    assert re.search(r"^minutes=\d+\.\d$", text, re.M), text
    return re.sub(r"^minutes=\d+\.\d$", "minutes=M", text, flags=re.M)


def windows(repo):
    agent = repo / "agent"
    if not agent.exists():
        return []
    return sorted(p.name for p in agent.iterdir() if p.is_dir() and STAMP.match(p.name))


def branch_of(repo):
    return git(repo, "symbolic-ref", "--short", "HEAD").strip()


def clean_main(repo):
    assert branch_of(repo) == "main"
    assert git(repo, "status", "--porcelain") == ""


def fake_process(proc_root, pid, cwd, comm="claude", exe=None):
    d = proc_root / str(pid)
    d.mkdir()
    (d / "comm").write_text(comm + "\n")
    (d / "cwd").symlink_to(Path(cwd).resolve())
    if exe:
        (d / "exe").symlink_to(exe)


def skipped(proc, calls, claude, reason):
    assert proc.returncode == 0, proc.stderr
    assert f"agent: skipped: {reason}" in proc.stdout.splitlines()
    assert calls[-1] == ["report", "--skipped", reason]
    assert [c for c in calls if c[0] == "report"] == [calls[-1]]
    assert claude == []


def test_untracked_files_skip(checkout):
    for name in ["a.txt", "b.txt", "c.txt", "d.txt"]:
        (checkout.repo / name).write_text("scratch")
    skipped(*checkout(), "untracked files in the checkout: a.txt b.txt c.txt")
    proc, calls, claude = checkout("--dry-run")
    assert "agent: would skip: untracked files in the checkout: a.txt b.txt c.txt" \
        in proc.stdout.splitlines()


# ---------------------------------------------------------------- preflight

def test_not_main_skips(checkout):
    git(checkout.repo, "checkout", "-q", "-b", "work")
    skipped(*checkout(), "branch is work, not main")


def test_modified_tracked_file_skips(checkout):
    (checkout.repo / "README").write_text("changed")
    skipped(*checkout(), "tracked files are modified")


@pytest.mark.parametrize("which", ["nightly", "output"])
def test_held_lock_skips(checkout, which):
    if which == "nightly":
        (checkout.repo / "nightly").mkdir()
        lock = checkout.repo / "nightly/.lock"
    else:
        lock = checkout.output / ".ci-nightly.lock"
    with lock.open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        skipped(*checkout(), f"lock held: {lock}")


def test_held_agent_lock_skips(checkout):
    (checkout.repo / "agent").mkdir()
    with (checkout.repo / "agent/.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc, calls, claude = checkout()
    skipped(proc, calls, claude, "another agent window is running (agent/.lock held)")
    assert windows(checkout.repo) == []


@pytest.fixture
def stand_in():
    """start(CWD, *ARGS): a sleeping `python3 -c ... ARGS` in directory CWD
    (its command line names a script that need not exist); start(CWD, SCRIPT,
    script=True): `python3 SCRIPT`. Each one is killed at the end of the test."""
    started = []

    def start(cwd, *args, script=False):
        sleep = [] if script else ["-c", "import time; time.sleep(120)"]
        argv = [sys.executable, *sleep, *args]
        started.append(subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        return started[-1]
    yield start
    for p in started:
        p.kill()
        p.wait()


def foreign_project(tmp_path, script):
    """A directory outside the checkout with its own SCRIPT that sleeps."""
    other = tmp_path / "other-project"
    (other / script).parent.mkdir(parents=True, exist_ok=True)
    (other / script).write_text("import time\ntime.sleep(120)\n")
    return other


@pytest.mark.parametrize("how", ["cwd", "absolute", "relative"])
def test_prover_running_skips(checkout, stand_in, tmp_path, how):
    # Ours: started in the checkout, or by a path into it from elsewhere
    # (guard.py runs check.py by its absolute path from guard's directory).
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if how == "cwd":
        stand_in(checkout.repo, "equiv/guard.py", "--jobs", "8")
    elif how == "absolute":
        stand_in(elsewhere, str(checkout.repo / "equiv/check.py"), "x")
    else:
        stand_in(elsewhere, "../repo/equiv/guard.py")
    skipped(*checkout(), "the prover is running (equiv/guard.py or equiv/check.py)")


def test_another_projects_prover_does_not_skip(checkout, stand_in, tmp_path):
    other = foreign_project(tmp_path, "equiv/guard.py")
    stand_in(other, "equiv/guard.py", script=True)
    stand_in(other, "equiv/check.py")
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "agent: ok: the prover is not running" in proc.stdout.splitlines()


def test_nightly_service_active_skips(checkout):
    (checkout.home / "nightly-active").touch()
    skipped(*checkout(), "the nightly is running (rust-selftests-nightly.service active)")


@pytest.mark.parametrize("where, comm, exe", [
    ("top", "claude", None),
    ("repo", "claude", None),
    ("other", "node", "/home/u/.local/share/claude/versions/2.1.346"),
])
def test_attended_session_skips(checkout, where, comm, exe):
    cwd = {"top": checkout.tmp, "repo": checkout.repo, "other": checkout.tmp / "other"}[where]
    cwd.mkdir(exist_ok=True)
    fake_process(checkout.proc, 999999999, cwd, comm, exe)
    skipped(*checkout(), "an attended Claude session is open in the project "
            f"(pid 999999999, cwd {cwd.resolve()}) (touch agent/observer-ok to allow "
            "windows beside an observing session)")


def test_observer_marker_lets_the_window_run(checkout):
    fake_process(checkout.proc, 999999999, checkout.repo)
    (checkout.repo / "agent").mkdir()
    (checkout.repo / "agent/observer-ok").touch()
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1")
    assert proc.returncode == 0, proc.stderr
    assert ("agent: an attended Claude session is open (pid 999999999, cwd "
            f"{checkout.repo.resolve()}); agent/observer-ok is present, going on"
            in proc.stdout.splitlines())
    assert len(claude) == 1 and calls[-1][-2:] == ["--stop", "item limit"]
    assert (checkout.repo / "agent/observer-ok").exists()


@pytest.mark.parametrize("marker", [True, False])
def test_observer_marker_in_dry_run(checkout, marker):
    fake_process(checkout.proc, 999999999, checkout.repo)
    if marker:
        (checkout.repo / "agent").mkdir()
        (checkout.repo / "agent/observer-ok").touch()
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.splitlines()
    allowed = "agent: ok: attended Claude session (pid 999999999) allowed by agent/observer-ok"
    if marker:
        assert allowed in out and "would skip" not in proc.stdout
    else:
        assert allowed not in out
        assert any(line.startswith("agent: would skip: an attended Claude session")
                   and line.endswith("(touch agent/observer-ok to allow windows beside "
                                     "an observing session)") for line in out)
    assert claude == [] and not any(c[0] == "report" for c in calls)


def test_attended_session_check_passes_ancestors_and_others(checkout, tmp_path):
    # The runner's parent is this test process: a start by hand from inside
    # an attended session. A claude elsewhere and a non-claude here do not count.
    fake_process(checkout.proc, os.getpid(), checkout.repo)
    fake_process(checkout.proc, 999999998, "/")
    fake_process(checkout.proc, 999999997, checkout.repo, comm="bash")
    skipped(*checkout(FAKE_QUEUE=[""]), "queue empty")


def test_dry_run_shows_every_skip_and_writes_nothing(checkout):
    git(checkout.repo, "checkout", "-q", "-b", "work")
    (checkout.home / "nightly-active").touch()
    fake_process(checkout.proc, 999999999, checkout.repo)
    proc, calls, claude = checkout("--dry-run", FAKE_QUEUE=[""])
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.splitlines()
    assert "agent: would skip: branch is work, not main" in out
    assert "agent: would skip: the nightly is running " \
        "(rust-selftests-nightly.service active)" in out
    assert any(line.startswith("agent: would skip: an attended Claude session") for line in out)
    assert "agent: would skip: queue empty" in out
    assert "agent: ok: no tracked file modified" in out
    assert calls == [["queue", "--fingerprint"], ["queue", "--verbose", "--exclude", ""]]
    assert claude == []
    assert not (checkout.repo / "agent").exists()


# ------------------------------------------------------------- the window

def test_dry_run_prints_the_command_and_fetches_nothing(checkout, tmp_path):
    before = git(checkout.repo, "rev-parse", "origin/main")
    commit_on_origin(tmp_path, checkout.origin, "new")
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.splitlines()
    assert "agent: ok: no attended Claude session in the project" in out
    assert "agent: candidates: 12 34" in out
    cmd = [line for line in out if line.startswith("agent: would run: ")]
    assert len(cmd) == 1
    assert "timeout --signal=INT --kill-after=120 230m claude -p" in cmd[0]
    assert "--model fable --permission-mode auto --permission-prompts none " \
        "--max-budget-usd 40.00 --session-id \\<uuidgen\\> " \
        "--output-format stream-json --verbose < /dev/null > agent/" in cmd[0]
    assert "Candidate\\ issues:\\ 12\\ 34." in cmd[0]
    assert not any("would skip" in line for line in out)
    assert "agent: fingerprint differs from the last empty window" in out
    assert calls == [["queue", "--fingerprint"], ["queue", "--verbose", "--exclude", ""]]
    assert claude == []
    assert not (checkout.repo / "agent").exists()
    assert git(checkout.repo, "rev-parse", "origin/main") == before


def test_queue_empty_at_first_item_reports_a_skip_only(checkout):
    proc, calls, claude = checkout(FAKE_QUEUE=[""])
    skipped(proc, calls, claude, "queue empty")
    assert calls[:2] == [["queue", "--fingerprint"], ["queue", "--verbose", "--exclude", ""]]
    assert windows(checkout.repo) == []


def test_failed_queue_at_first_item_is_a_skip(checkout):
    proc, calls, claude = checkout(FAKE_QUEUE=[None])
    skipped(proc, calls, claude, "queue lookup failed")
    assert windows(checkout.repo) == []


def test_fetch_failure_skips(checkout, tmp_path):
    git(checkout.repo, "remote", "set-url", "origin", str(tmp_path / "absent.git"))
    skipped(*checkout(), "git fetch failed")


def test_main_is_fast_forwarded(checkout, tmp_path):
    head = commit_on_origin(tmp_path, checkout.origin, "merged")
    proc, calls, claude = checkout(FAKE_QUEUE=[""])
    assert proc.returncode == 0, proc.stderr
    assert git(checkout.repo, "rev-parse", "main").strip() == head


def test_diverged_main_skips(checkout, tmp_path):
    commit_on_origin(tmp_path, checkout.origin, "theirs")
    (checkout.repo / "ours.txt").write_text("ours")
    git(checkout.repo, "add", ".")
    git(checkout.repo, "commit", "-q", "-m", "ours")
    skipped(*checkout(), "main cannot be fast-forwarded to origin/main")


def test_unpushed_main_skips(checkout):
    (checkout.repo / "ours.txt").write_text("ours")
    git(checkout.repo, "add", ".")
    git(checkout.repo, "commit", "-q", "-m", "ours")
    reason = "main has commits that are not on origin/main (push first)"
    skipped(*checkout(), reason)
    assert windows(checkout.repo) == []
    proc, calls, claude = checkout("--dry-run")
    assert f"agent: would skip: {reason}" in proc.stdout.splitlines()
    git(checkout.repo, "push", "-q", "origin", "main")
    proc, calls, claude = checkout("--dry-run")
    assert "agent: ok: main is origin/main" in proc.stdout.splitlines()
    assert reason not in proc.stdout


def test_two_items_until_the_queue_is_empty(checkout):
    items = [
        # Item 1 opens a pull request from auto/12-foo and goes back to main.
        {"line": "cost=5.5000 minutes=30.0 trouble=0 outcome=pr issue=-",
         "branch": "auto/12-foo", "commit": True, "back": True},
        {"line": "cost=2.2500 minutes=10.0 trouble=0 outcome=parked issue=34"},
    ]
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34", ""], FAKE_ITEMS=items,
                                   ANTHROPIC_API_KEY="sk-should-not-pass",
                                   FAKE_PR_FILES="scripts/translint.py\t#7")
    assert proc.returncode == 0, proc.stderr
    [stamp] = windows(checkout.repo)
    window = f"agent/{stamp}"
    # Item 1's pull request leaves issue 12 to the queue (which passes it
    # over while the pull request is open, unless it is a checklist issue).
    assert calls == [
        ["queue", "--fingerprint"],
        ["queue", "--verbose", "--exclude", ""],
        ["queue", "--open-pr-files"],
        ["report", "--item", f"{window}/1.jsonl"],
        ["queue", "--verbose", "--exclude", ""],
        ["queue", "--open-pr-files"],
        ["report", "--item", f"{window}/2.jsonl"],
        ["queue", "--verbose", "--exclude", "34"],
        ["report", window, "--stop", "queue empty"],
    ]
    assert len(claude) == 2
    for n, (call, candidates, budget) in enumerate(
            zip(claude, ["12 34", "34"], ["40.00", "34.50"]), start=1):
        assert call["argv"] == [
            "-p", "Read docs/agent-run-prompt.md and follow it. Candidate issues: "
            f"{candidates}. The paths changed by open auto pull requests are listed in "
            f"{window}/{n}.open-pr-files, one per line as `path` or `path[row]` followed "
            "by the pull request's number; if that file is empty there are none.",
            "--model", "fable", "--permission-mode", "auto", "--permission-prompts", "none",
            "--max-budget-usd", budget, "--session-id", UUID,
            "--output-format", "stream-json", "--verbose"]
        assert call["cwd"] == str(checkout.repo.resolve())
        assert call["api_key"] is None and call["stdin"] == ""
    w = checkout.repo / window
    assert meta(w / "1.meta") == "exit=0\ncandidates=12 34\nminutes=M\n"
    assert meta(w / "2.meta") == "exit=0\ncandidates=34\nminutes=M\n"
    assert (w / "1.open-pr-files").read_text() == "scripts/translint.py\t#7\n"
    assert (w / "1.jsonl").read_text().startswith("cost=5.5000")
    assert (w / "1.stderr").read_text() == "claude noise\n"
    assert f"agent: window {window} stopped: queue empty" in proc.stdout.splitlines()
    assert "agent: reported" in proc.stdout.splitlines()
    clean_main(checkout.repo)


def test_trouble_stops_the_window(checkout):
    items = [{"line": "cost=1.0000 minutes=1.0 trouble=1 outcome=pr issue=-"}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert calls[-1][-2:] == ["--stop", "trouble in item 1"]


@pytest.mark.parametrize("outcome", ["nothing", "none"])
def test_an_item_that_did_nothing_stops_the_window(checkout, outcome):
    items = [{"line": f"cost=1.0000 minutes=1.0 trouble=0 outcome={outcome} issue=-"}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert calls[-1][-2:] == ["--stop", "item 1 did nothing"]


def test_parked_item_does_not_stop_the_window(checkout):
    items = [{"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=parked issue=12"}]
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34"], FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 2
    assert calls[-1][-2:] == ["--stop", "queue empty"]


def test_item_limit(checkout):
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1")
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert [c for c in calls if c[0] == "queue" and "--exclude" in c] == \
        [["queue", "--verbose", "--exclude", ""]]
    assert calls[-1][-2:] == ["--stop", "item limit"]


def test_too_little_time_left(checkout):
    proc, calls, claude = checkout(AGENT_WINDOW_MIN="44")
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert claude[0]["argv"][claude[0]["argv"].index("--max-budget-usd") + 1] == "40.00"
    assert calls[-1][-2:] == ["--stop", "too little left: 44 min, $39.00"]


def test_too_little_money_left(checkout):
    items = [{"line": "cost=2.5000 minutes=1.0 trouble=0 outcome=pr issue=-"}]
    proc, calls, claude = checkout(AGENT_BUDGET_USD="10", FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert claude[0]["argv"][claude[0]["argv"].index("--max-budget-usd") + 1] == "10.00"
    assert calls[-1][-2:] == ["--stop", "too little left: 230 min, $7.50"]


def test_nightly_starting_stops_the_window(checkout):
    items = [{"touch": ["nightly-active"]}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert calls[-1][-2:] == ["--stop", "nightly or gate running"]


def test_failed_item_exit_goes_into_the_meta(checkout):
    items = [{"exit": 3, "line": "cost=1.0000 minutes=1.0 trouble=1 outcome=none issue=-"}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    [stamp] = windows(checkout.repo)
    assert meta(checkout.repo / "agent" / stamp / "1.meta") == \
        "exit=3\ncandidates=12 34\nminutes=M\n"
    assert any(line.startswith("agent: item 1: claude exit 3 after ")
               for line in proc.stdout.splitlines())


# ----------------------------------------------------------------- cleanup

def meta_of(repo):
    [stamp] = windows(repo)
    return stamp, meta(repo / "agent" / stamp / "1.meta")


def test_dirty_auto_branch_is_committed_as_wip(checkout):
    items = [{"branch": "auto/12-foo", "dirty": True}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    clean_main(checkout.repo)
    stamp, meta = meta_of(checkout.repo)
    assert meta == ("exit=0\ncandidates=12 34\nminutes=M\ncleanup=the run ended on auto/12-foo; "
                    "uncommitted changes committed to auto/12-foo as WIP (not pushed); "
                    "checked out main\n")
    assert git(checkout.repo, "log", "-1", "--format=%s", "auto/12-foo").strip() == \
        f"WIP: interrupted unattended run {stamp}/1"
    assert "dirty.txt" in git(checkout.repo, "show", "--name-only", "auto/12-foo")
    assert "auto/12-foo" not in git(checkout.origin, "branch", "--list")
    assert calls[-1][-2:] == ["--stop", "trouble in item 1"]


def test_dirty_main_goes_to_a_wip_branch(checkout):
    proc, calls, claude = checkout(FAKE_ITEMS=[{"dirty": True}])
    assert proc.returncode == 0, proc.stderr
    clean_main(checkout.repo)
    stamp, meta = meta_of(checkout.repo)
    wip = f"auto/wip-{stamp}-1"
    assert meta.endswith(f"cleanup=uncommitted changes committed to {wip} as WIP "
                         "(not pushed); checked out main\n")
    assert "dirty.txt" in git(checkout.repo, "show", "--name-only", wip)
    assert git(checkout.repo, "log", "-1", "--format=%s", "main").strip() == "init"


def test_clean_branch_left_checked_out(checkout):
    items = [{"branch": "auto/12-foo", "commit": True}]
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34"], FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    clean_main(checkout.repo)
    _, meta = meta_of(checkout.repo)
    assert meta.endswith("cleanup=the run ended on auto/12-foo; checked out main\n")
    assert len(claude) == 1 and calls[-1][-2:] == ["--stop", "trouble in item 1"]


def test_running_gate_is_noted_not_killed(checkout, stand_in):
    # A gate is no reason to skip before the window (its locks are), so the
    # stand-in may be running from the start.
    gate = stand_in(checkout.repo, "scripts/gate.py", "--workers", "8")
    proc, calls, claude = checkout()
    assert proc.returncode == 0, proc.stderr
    _, meta = meta_of(checkout.repo)
    assert meta.endswith("cleanup=a gate or prover is still running (left alone)\n")
    assert gate.poll() is None


def test_another_projects_gate_is_not_noted(checkout, stand_in, tmp_path):
    other = foreign_project(tmp_path, "scripts/gate.py")
    stand_in(other, "scripts/gate.py", script=True)
    proc, calls, claude = checkout()
    assert proc.returncode == 0, proc.stderr
    _, meta = meta_of(checkout.repo)
    assert "cleanup=" not in meta


# --------------------------------------------------------- report, retention

def test_failing_report_fails_the_unit(checkout):
    proc, calls, claude = checkout(FAKE_ITEMS=[{}], AGENT_MAX_ITEMS="1", FAKE_REPORT_EXIT="3")
    assert proc.returncode == 1


def test_retention_keeps_the_newest_windows(checkout):
    agent = checkout.repo / "agent"
    old = [f"2020{m:02}01T050000Z" for m in range(1, 13)] + \
        [f"202101{d:02}T050000Z" for d in range(1, 21)]
    for stamp in old:
        (agent / stamp).mkdir(parents=True)
    hand = ["20261214-trial", "20200101T050000Z-old"]
    for name in hand:
        (agent / name).mkdir()
    (agent / "runs.tsv").write_text("rows\n")
    (agent / "issues.json").write_text("{}\n")
    (agent / "observer-ok").touch()
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1")
    assert proc.returncode == 0, proc.stderr
    stamps = windows(checkout.repo)
    assert len(stamps) == 30
    # 32 old + the new one: the three oldest went.
    assert stamps[:-1] == old[3:]
    assert all((agent / name).is_dir() for name in hand)
    assert (agent / "runs.tsv").read_text() == "rows\n"
    assert (agent / "issues.json").exists() and (agent / ".lock").exists()
    assert (agent / "observer-ok").exists()



# ------------------------------------------------- review and fix round

def timeouts(checkout):
    path = checkout.home / "timeouts"
    return path.read_text().split() if path.exists() else []


def budget_of(call):
    return call["argv"][call["argv"].index("--max-budget-usd") + 1]


def step_argv(prompt, budget):
    return ["-p", prompt, "--model", "fable", "--permission-mode", "auto",
            "--permission-prompts", "none", "--max-budget-usd", budget, "--session-id", UUID,
            "--output-format", "stream-json", "--verbose"]


FIX_PROMPT = "Read docs/agent-fix-prompt.md and follow it. Pull request: 120."
PR_ITEM = {"line": PR_LINE, "branch": "auto/12-foo", "commit": True, "back": True}


def test_review_and_fix_after_a_pull_request(checkout):
    items = [PR_ITEM, {"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=parked issue=34"}]
    proc, calls, claude = checkout(
        FAKE_QUEUE=["12 34", "34", ""], FAKE_ITEMS=items, FAKE_PR_COMMENTS="3",
        FAKE_REVIEWS=[{"line": "cost=1.2400 minutes=0.1 trouble=0 outcome=review pr=120"}],
        FAKE_FIXES=[{"line": "cost=3.0000 minutes=0.2 trouble=0 outcome=fixed pr=120"}])
    assert proc.returncode == 0, proc.stderr
    [stamp] = windows(checkout.repo)
    window = f"agent/{stamp}"
    assert [c["kind"] for c in claude] == ["item", "review", "fix", "item"]
    assert claude[1]["argv"] == step_argv("/code-review medium 120 --comment", "6.00")
    assert claude[2]["argv"] == step_argv(FIX_PROMPT, "10.00")
    # The steps' costs come off the next item's budget: 40 - 2 - 1.24 - 3.
    assert budget_of(claude[3]) == "33.76"
    assert timeouts(checkout) == ["230m", "30m", "60m", "230m"]
    assert calls[3:8] == [
        ["report", "--item", f"{window}/1.jsonl"],
        ["queue", "--review-level-pull", "120"],
        ["queue", "--pr-comments", "120"],
        ["report", "--item", f"{window}/1.review.jsonl", "--step", "review"],
        ["report", "--item", f"{window}/1.fix.jsonl", "--step", "fix"]]
    assert calls[-1] == ["report", window, "--stop", "queue empty"]
    w = checkout.repo / window
    assert meta(w / "1.meta") == "exit=0\ncandidates=12 34\nminutes=M\n"
    assert meta(w / "1.review.meta") == "exit=0\npr=120\nfindings=3\nminutes=M\n"
    assert meta(w / "1.fix.meta") == "exit=0\npr=120\nminutes=M\n"
    assert meta(w / "2.meta") == "exit=0\ncandidates=34\nminutes=M\n"
    assert (w / "1.review.stderr").read_text() == "claude noise\n"
    assert (w / "1.fix.jsonl").read_text().startswith("cost=3.0000")
    assert not (w / "2.review.jsonl").exists()
    clean_main(checkout.repo)


@pytest.mark.parametrize("comments, shown", [("0", "0"), ("fail", "?")])
def test_no_fix_without_findings(checkout, comments, shown):
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", FAKE_ITEMS=[PR_ITEM],
                                   FAKE_PR_COMMENTS=comments)
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item", "review"]
    [stamp] = windows(checkout.repo)
    assert meta(checkout.repo / "agent" / stamp / "1.review.meta") == \
        f"exit=0\npr=120\nfindings={shown}\nminutes=M\n"
    assert calls[-1][-2:] == ["--stop", "item limit"]


def test_review_off(checkout):
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", AGENT_REVIEW="0", FAKE_ITEMS=[PR_ITEM],
                                   FAKE_PR_COMMENTS="3")
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item"]
    assert not any("--pr-comments" in c for c in calls)


def test_step_budgets_and_timeouts_are_capped_by_what_is_left(checkout):
    proc, calls, claude = checkout(AGENT_BUDGET_USD="10", AGENT_WINDOW_MIN="20",
                                   FAKE_ITEMS=[dict(PR_ITEM, line=PR_LINE.replace("2.0000",
                                                                                  "5.0000"))],
                                   FAKE_PR_COMMENTS="2")
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item", "review", "fix"]
    assert [budget_of(c) for c in claude] == ["10.00", "5.00", "4.00"]
    assert timeouts(checkout) == ["20m", "20m", "20m"]
    assert calls[-1][-2:] == ["--stop", "too little left: 20 min, $3.00"]


@pytest.mark.parametrize("review", [{"line": REVIEW_LINE.replace("trouble=0", "trouble=1")},
                                    {"dirty": True}])
def test_trouble_in_the_review_ends_the_window(checkout, review):
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34"], FAKE_ITEMS=[PR_ITEM],
                                   FAKE_REVIEWS=[review], FAKE_PR_COMMENTS="2")
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item", "review"]
    assert calls[-1][-2:] == ["--stop", "trouble in item 1 (review)"]
    clean_main(checkout.repo)
    if review.get("dirty"):
        [stamp] = windows(checkout.repo)
        wip = f"auto/wip-{stamp}-1-review"
        assert meta(checkout.repo / "agent" / stamp / "1.review.meta").endswith(
            f"cleanup=uncommitted changes committed to {wip} as WIP (not pushed); "
            "checked out main\n")
        assert "dirty.txt" in git(checkout.repo, "show", "--name-only", wip)


def test_trouble_in_the_fix_ends_the_window(checkout):
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34"], FAKE_ITEMS=[PR_ITEM],
                                   FAKE_FIXES=[{"line": FIX_LINE.replace("trouble=0",
                                                                         "trouble=1")}],
                                   FAKE_PR_COMMENTS="2")
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item", "review", "fix"]
    assert calls[-1][-2:] == ["--stop", "trouble in item 1 (fix)"]


@pytest.mark.parametrize("env, kinds, said, stop", [
    ({"AGENT_BUDGET_USD": "2.5"}, ["item"],
     "agent: item 1: review step skipped: too little left (230 min, $0.50)",
     "too little left: 230 min, $0.50"),
    ({"AGENT_WINDOW_MIN": "4"}, ["item"],
     "agent: item 1: review step skipped: too little left (4 min, $38.00)",
     "too little left: 4 min, $38.00"),
    ({"AGENT_BUDGET_USD": "4", "FAKE_REVIEWS": [{"line": REVIEW_LINE.replace("1.0000",
                                                                             "1.5000")}]},
     ["item", "review"], "agent: item 1: fix step skipped: too little left (230 min, $0.50)",
     "too little left: 230 min, $0.50"),
])
def test_steps_are_skipped_when_little_is_left(checkout, env, kinds, said, stop):
    proc, calls, claude = checkout(FAKE_ITEMS=[PR_ITEM], FAKE_PR_COMMENTS="2", **env)
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == kinds
    assert said in proc.stdout.splitlines()
    # The window went on to item 2, which found too little left.
    assert calls[-1][-2:] == ["--stop", stop]


@pytest.mark.parametrize("outcome", ["parked issue=12", "commented issue=12", "nothing"])
def test_no_review_without_a_pull_request(checkout, outcome):
    line = f"cost=1.0000 minutes=1.0 trouble=0 outcome={outcome} pr=120"
    proc, calls, claude = checkout(FAKE_QUEUE=["12", ""], FAKE_ITEMS=[{"line": line}],
                                   FAKE_PR_COMMENTS="2")
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item"]
    assert not any("--pr-comments" in c for c in calls)


def test_pull_request_without_number_is_not_reviewed(checkout):
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1")
    assert [c["kind"] for c in claude] == ["item"]
    assert "agent: item 1: review step skipped: no pull request number in the item's line" \
        in proc.stdout.splitlines()


def test_dry_run_shows_the_step_commands(checkout):
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.splitlines()
    [review] = [x for x in out if x.startswith("agent: would run after a pull request: ")]
    assert ("timeout --signal=INT --kill-after=120 30m claude -p "
            "/code-review\\ medium\\ \\<pr\\>\\ --comment --model fable --permission-mode auto "
            "--permission-prompts none --max-budget-usd 6.00 --session-id \\<uuidgen\\> "
            "--output-format stream-json --verbose < /dev/null > agent/") in review
    assert review.endswith("/1.review.stderr")
    [fix] = [x for x in out if x.startswith("agent: would run when the review left comments: ")]
    assert "60m claude -p Read\\ docs/agent-fix-prompt.md\\ and\\ follow\\ it.\\ " \
        "Pull\\ request:\\ \\<pr\\>." in fix and "--max-budget-usd 10.00" in fix
    assert fix.endswith("/1.fix.stderr")
    assert claude == [] and not (checkout.repo / "agent").exists()
    proc, calls, claude = checkout("--dry-run", AGENT_REVIEW="0")
    assert "agent: review step off" in proc.stdout.splitlines()
    assert not any("after a pull request" in x for x in proc.stdout.splitlines())


@pytest.mark.parametrize("var, value", [("AGENT_REVIEW_LEVEL", "max"), ("AGENT_REVIEW", "2"),
                                        ("AGENT_FIX_USD", "ten"), ("AGENT_REVIEW_MIN", "1.5")])
def test_bad_step_settings_exit_2(checkout, var, value):
    proc, calls, claude = checkout("--dry-run", **{var: value})
    assert proc.returncode == 2 and var in proc.stderr and calls == []


# ------------------------------------------------- empty windows cost nothing

FP = "a" * 64
OLD = "20261216T050000Z"


def nothing_file(checkout):
    return checkout.repo / "agent" / "nothing-fingerprint"


def store(checkout, text):
    nothing_file(checkout).parent.mkdir(exist_ok=True)
    nothing_file(checkout).write_text(text)


def test_unchanged_fingerprint_skips_without_claude(checkout):
    store(checkout, f"{FP} {OLD}\n")
    reason = f"nothing changed since window {OLD} found nothing to do"
    proc, calls, claude = checkout()
    skipped(proc, calls, claude, reason)
    assert calls[0] == ["queue", "--fingerprint"]
    assert not any("--exclude" in c for c in calls)
    assert windows(checkout.repo) == []
    assert nothing_file(checkout).read_text() == f"{FP} {OLD}\n"
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert f"agent: would skip: {reason}" in proc.stdout.splitlines()
    assert "agent: candidates: 12 34" in proc.stdout.splitlines()


@pytest.mark.parametrize("fingerprint", ["b" * 64, "fail", "not-a-hash"])
def test_changed_or_unknown_fingerprint_runs(checkout, fingerprint):
    store(checkout, f"{FP} {OLD}\n")
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", FAKE_FINGERPRINT=fingerprint)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1 and calls[-1][-2:] == ["--stop", "item limit"]
    unknown = "agent: fingerprint unknown (agent_queue.py --fingerprint failed)"
    assert (unknown in proc.stdout.splitlines()) == (fingerprint != "b" * 64)


def test_item_1_that_did_nothing_stores_the_fingerprint(checkout):
    items = [{"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=nothing issue=-"}]
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    [stamp] = windows(checkout.repo)
    assert nothing_file(checkout).read_text() == f"{FP} {stamp}\n"
    # The next window sees the same fingerprint and does not start claude
    # (the call logs hold both windows).
    first_calls, first_claude = len(calls), len(claude)
    proc, calls, claude = checkout(FAKE_ITEMS=items)
    skipped(proc, calls[first_calls:], claude[first_claude:],
            f"nothing changed since window {stamp} found nothing to do")
    assert windows(checkout.repo) == [stamp]


@pytest.mark.parametrize("line, kept", [
    # Nothing in trouble: stores nothing, deletes nothing.
    ("cost=1.0000 minutes=1.0 trouble=1 outcome=nothing issue=-", True),
    # Any other outcome: the stale state goes.
    ("cost=1.0000 minutes=1.0 trouble=0 outcome=parked issue=12", False),
    (PR_LINE, False),
])
def test_item_1_with_another_end_leaves_no_new_fingerprint(checkout, line, kept):
    store(checkout, f"{'b' * 64} {OLD}\n")
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", AGENT_REVIEW="0",
                                   FAKE_ITEMS=[{"line": line}])
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 1
    assert nothing_file(checkout).read_text() == (f"{'b' * 64} {OLD}\n" if kept else "\n")


def test_later_item_that_did_nothing_stores_nothing(checkout):
    items = [{"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=parked issue=12"},
             {"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=nothing issue=-"}]
    proc, calls, claude = checkout(FAKE_QUEUE=["12 34", "34"], FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert len(claude) == 2 and calls[-1][-2:] == ["--stop", "item 2 did nothing"]
    assert not nothing_file(checkout).exists()


def test_dry_run_without_a_stored_fingerprint_goes_on(checkout):
    store(checkout, "\n")
    proc, calls, claude = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.splitlines()
    assert "agent: fingerprint differs from the last empty window" in out
    assert not any("would skip" in line for line in out)


# ------------------------------------- a pull request keeps its issue offered

@pytest.mark.parametrize("outcome, second", [
    ("pr https://x/pull/120 issue=12 pr=120", ""),
    ("parked issue=12", "12"),
])
def test_pull_request_leaves_the_issue_to_the_queue(checkout, outcome, second):
    items = [{"line": f"cost=1.0000 minutes=1.0 trouble=0 outcome={outcome}",
              "branch": "auto/12-first", "commit": True, "back": True},
             {"line": "cost=1.0000 minutes=1.0 trouble=0 outcome=parked issue=34"}]
    proc, calls, claude = checkout(AGENT_REVIEW="0", FAKE_QUEUE=["12 34", "12 34", ""],
                                   FAKE_ITEMS=items)
    assert proc.returncode == 0, proc.stderr
    assert [c[3] for c in calls if "--exclude" in c] == ["", second, " ".join(
        x for x in [second, "34"] if x)]
    assert len(claude) == 2


# ------------------------------------------------ review level of the class

@pytest.mark.parametrize("levels, issue, level, asked", [
    ({"12": "high"}, "12", "high", True),
    ({"12": "low"}, "12", "low", True),
    ({}, "12", "medium", True),
    ({"12": "max"}, "12", "medium", True),
    ({"12": "high"}, "-", "medium", False),
])
def test_review_level_from_the_issue_marker(checkout, levels, issue, level, asked):
    line = PR_LINE.replace("issue=-", f"issue={issue}")
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", FAKE_ITEMS=[dict(PR_ITEM, line=line)],
                                   FAKE_REVIEW_LEVELS=levels)
    assert proc.returncode == 0, proc.stderr
    assert [c["kind"] for c in claude] == ["item", "review"]
    assert claude[1]["argv"] == step_argv(f"/code-review {level} 120 --comment", "6.00")
    assert (["queue", "--review-level", "12"] in calls) == asked
    # The issue named in the line is asked directly, never through the pull request.
    assert (["queue", "--review-level-pull", "120"] in calls) == (not asked)


@pytest.mark.parametrize("levels, level", [
    ({"120": "low"}, "low"),
    ({"120": "high"}, "high"),
    ({}, "medium"),
    ({"120": "max"}, "medium"),
])
def test_review_level_from_the_pull_request_when_the_line_has_no_issue(checkout, levels,
                                                                        level):
    proc, calls, claude = checkout(AGENT_MAX_ITEMS="1", FAKE_ITEMS=[PR_ITEM],
                                   FAKE_PULL_LEVELS=levels,
                                   FAKE_REVIEW_LEVELS={"12": "high"})
    assert proc.returncode == 0, proc.stderr
    assert "issue=- pr=120" in PR_ITEM["line"]
    assert [c["kind"] for c in claude] == ["item", "review"]
    assert claude[1]["argv"] == step_argv(f"/code-review {level} 120 --comment", "6.00")
    assert ["queue", "--review-level-pull", "120"] in calls
    assert not [c for c in calls if "--review-level" in c]
