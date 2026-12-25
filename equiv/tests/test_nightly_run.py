"""scripts/nightly-run.sh: skips, the run, retention, in a throwaway checkout."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SKIP_STAMPS = [f"202001{d:02}T030000Z" for d in range(1, 17)]
HAND_NAMED = ["20261017-llvm23", "a3-usdt-final-20260907", "20200101T030000Z-old"]

FAKE_MAKE = """#!/bin/sh
echo "make $*" >> "$HOME/calls"
for a in "$@"; do case $a in NIGHTLY_OUT=*) out=${a#NIGHTLY_OUT=} ;; esac; done
[ -n "${FAKE_NO_SUMMARY:-}" ] && exit 2
mkdir -p "$out" && echo '{"status": "FAIL"}' > "$out/summary.json"
exit 1
"""
FAKE_RECHECK = """#!/bin/sh
echo "recheck $*" >> "$HOME/calls"
echo "recheck output"
exit "${FAKE_RECHECK_EXIT:-0}"
"""
FAKE_REPORT = """import sys, os
with open(os.path.join(os.environ["HOME"], "calls"), "a") as f:
    f.write("report " + " ".join(sys.argv[1:]) + "\\n")
"""
FAKE_SEED = """import sys, os
with open(os.path.join(os.environ["HOME"], "calls"), "a") as f:
    f.write("seed " + " ".join(sys.argv[1:]) + "\\n")
print("seed output")
sys.exit(int(os.environ.get("FAKE_SEED_EXIT", "0")))
"""


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


@pytest.fixture
def checkout(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    for name in ["nightly-run.sh", "paths.sh"]:
        shutil.copy(ROOT / "scripts" / name, repo / "scripts" / name)
    (repo / "scripts/ci_nightly.py").write_text("")
    (repo / "scripts/nightly_report.py").write_text(FAKE_REPORT)
    (repo / "scripts/agent_seed.py").write_text(FAKE_SEED)
    (repo / ".gitignore").write_text("nightly/\n.venv/\n")
    venv_python = repo / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text(FAKE_RECHECK)
    venv_python.chmod(0o755)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "init")
    home = tmp_path / "home"
    bin_dir = home / ".cargo" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "make").write_text(FAKE_MAKE)
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    output = tmp_path / "selftests"
    output.mkdir()
    env = {k: v for k, v in os.environ.items() if k not in {"BUILD_DIR", "SELFTESTS_OUTPUT"}}
    env.update(HOME=str(home), SELFTESTS_OUTPUT=str(output))

    def run(*args, **extra):
        proc = subprocess.run(["bash", str(repo / "scripts/nightly-run.sh"), *args],
                              env=dict(env, **extra), capture_output=True, text=True)
        calls = home / "calls"
        return proc, calls.read_text().splitlines() if calls.exists() else []
    run.repo, run.output = repo, output
    return run


def skipped(proc, calls, reason):
    assert proc.returncode == 0, proc.stderr
    assert f"nightly: skipped: {reason}" in proc.stdout
    assert calls == [f"report --skipped {reason}"]


def test_not_main_skips(checkout):
    git(checkout.repo, "checkout", "-q", "-b", "work")
    skipped(*checkout(), "branch is work, not main")


def test_modified_tracked_file_skips(checkout):
    (checkout.repo / "scripts/ci_nightly.py").write_text("changed")
    skipped(*checkout(), "tracked files are modified on main")


@pytest.mark.parametrize("which", ["nightly", "agent", "output"])
def test_held_lock_skips(checkout, which):
    if which in ("nightly", "agent"):
        # agent/.lock: an unattended agent window (scripts/agent-run.sh).
        (checkout.repo / which).mkdir()
        lock = checkout.repo / which / ".lock"
    else:
        lock = checkout.output / ".ci-nightly.lock"
    with lock.open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        skipped(*checkout(), f"lock held: {lock}")


def test_absent_lock_dirs_are_not_created(checkout, tmp_path):
    proc, calls = checkout("--dry-run", SELFTESTS_OUTPUT=str(tmp_path / "absent"))
    assert proc.returncode == 0, proc.stderr
    assert not (tmp_path / "absent").exists() and not (checkout.repo / "nightly").exists()
    assert not (checkout.repo / "agent").exists()


@pytest.fixture
def sleeper():
    """start(CWD, *ARGS): a sleeping `python3 -c ... ARGS` in directory CWD;
    start(CWD, SCRIPT, script=True): `python3 SCRIPT`. Killed after the test."""
    started = []

    def start(cwd, *args, script=False):
        sleep = [] if script else ["-c", "import time; time.sleep(120)"]
        started.append(subprocess.Popen([sys.executable, *sleep, *args], cwd=cwd,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL))
    yield start
    for p in started:
        p.kill()
        p.wait()


@pytest.mark.parametrize("where", ["repo", "absolute"])
def test_prover_running_skips(checkout, sleeper, tmp_path, where):
    if where == "repo":
        sleeper(checkout.repo, "equiv/check.py", "name")
    else:
        sleeper(tmp_path, str(checkout.repo / "equiv/guard.py"), "--jobs", "8")
    skipped(*checkout(), "the prover is running (equiv/guard.py or equiv/check.py)")


def test_another_projects_prover_does_not_skip(checkout, sleeper, tmp_path):
    # Another project on the machine with its own equiv/guard.py.
    other = tmp_path / "other-project"
    (other / "equiv").mkdir(parents=True)
    (other / "equiv/guard.py").write_text("import time\ntime.sleep(120)\n")
    sleeper(other, "equiv/guard.py", script=True)
    sleeper(other, "equiv/check.py")
    proc, calls = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "nightly: skipped" not in proc.stdout and "would run: make ci-nightly" in proc.stdout


def test_dry_run_runs_nothing(checkout):
    proc, calls = checkout("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "would run: make ci-nightly NIGHTLY_OUT=nightly/" in proc.stdout
    assert "would run: .venv/bin/python scripts/nightly_recheck.py nightly/" in proc.stdout
    lines = proc.stdout.splitlines()
    seed = lines.index("would run: python3 scripts/agent_seed.py")
    assert lines[seed + 1].startswith("would run: python3 scripts/nightly_report.py nightly/")
    assert calls == [] and not (checkout.repo / "nightly").exists()


def test_run_reports_and_prunes(checkout):
    nightly = checkout.repo / "nightly"
    for stamp in SKIP_STAMPS:
        (nightly / stamp).mkdir(parents=True)
        (nightly / f"{stamp}.log").write_text("")
    (nightly / "20191231T030000Z.log").write_text("")
    for name in HAND_NAMED:
        (nightly / name).mkdir()
    proc, calls = checkout()
    assert proc.returncode == 0, proc.stderr
    make, recheck, seed, report = calls
    out = make.split("NIGHTLY_OUT=")[1]
    assert recheck == f"recheck scripts/nightly_recheck.py {out}"
    assert report == f"report {out}"
    assert seed == "seed "
    # The steps' exit statuses, for the report to read.
    assert (checkout.repo / out / "post-steps.tsv").read_text() == "recheck\t0\nagent_seed\t0\n"
    log = (checkout.repo / f"{out}.log").read_text()
    assert "recheck output" in log and "seed output" in log
    assert "recheck failed" not in proc.stdout and "agent_seed.py failed" not in proc.stdout
    assert json.loads((checkout.repo / out / "summary.json").read_text())["status"] == "FAIL"
    assert (checkout.repo / f"{out}.log").exists()
    kept = sorted(p.name for p in nightly.iterdir() if p.is_dir())
    # The new run plus the 13 newest old ones; hand-named directories stay.
    assert kept == sorted(HAND_NAMED + SKIP_STAMPS[3:] + [Path(out).name])
    assert not (nightly / "20191231T030000Z.log").exists()
    assert not (nightly / f"{SKIP_STAMPS[2]}.log").exists()
    assert (nightly / f"{SKIP_STAMPS[3]}.log").exists()


def test_missing_summary_is_reported_as_skip(checkout):
    proc, calls = checkout(FAKE_NO_SUMMARY="1")
    assert proc.returncode == 0, proc.stderr
    out = calls[0].split("NIGHTLY_OUT=")[1]
    # No summary, no checklist refresh either.
    assert calls[1:] == [f"report --skipped no summary: see {out}.log"]


def test_failing_recheck_does_not_stop_the_report(checkout):
    proc, calls = checkout(FAKE_RECHECK_EXIT="2")
    assert proc.returncode == 0, proc.stderr
    make, recheck, seed, report = calls
    out = make.split("NIGHTLY_OUT=")[1]
    assert recheck.startswith("recheck ") and report == f"report {out}"
    assert f"nightly: recheck failed, exit 2; see {out}.log" in proc.stdout
    assert (checkout.repo / out / "post-steps.tsv").read_text() == "recheck\t2\nagent_seed\t0\n"


def test_failing_report_fails_the_unit(checkout):
    (checkout.repo / "scripts/nightly_report.py").write_text("import sys; sys.exit(3)")
    git(checkout.repo, "commit", "-qam", "failing reporter")
    proc, calls = checkout()
    assert proc.returncode != 0
    assert [c.split()[0] for c in calls] == ["make", "recheck", "seed"]


def test_failing_seed_changes_neither_exit_nor_retention(checkout):
    nightly = checkout.repo / "nightly"
    for stamp in SKIP_STAMPS:
        (nightly / stamp).mkdir(parents=True)
    proc, calls = checkout(FAKE_SEED_EXIT="4")
    assert proc.returncode == 0, proc.stderr
    make, recheck, seed, report = calls
    out = make.split("NIGHTLY_OUT=")[1]
    assert report == f"report {out}" and seed == "seed "
    assert f"nightly: agent_seed.py failed, exit 4; see {out}.log" in proc.stdout
    # The report runs after the seed and finds its status here.
    assert (checkout.repo / out / "post-steps.tsv").read_text() == "recheck\t0\nagent_seed\t4\n"
    assert "seed output" in (checkout.repo / f"{out}.log").read_text()
    kept = sorted(p.name for p in nightly.iterdir() if p.is_dir())
    assert kept == sorted(SKIP_STAMPS[3:] + [Path(out).name])


def branches(repo):
    out = subprocess.run(["git", "-C", str(repo), "for-each-ref", "--format=%(refname:short)",
                          "refs/heads", "refs/remotes"], check=True, capture_output=True, text=True)
    return set(out.stdout.split())


@pytest.fixture
def merged(checkout, tmp_path):
    """A local bare origin; auto/x and work merged into origin/main, auto/y
    not. auto/x was pushed with an upstream that origin has since deleted, as
    GitHub does on merge."""
    repo, origin = checkout.repo, tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    git(repo, "remote", "add", "origin", str(origin))
    for name in ["auto/x", "work", "auto/y"]:
        git(repo, "checkout", "-q", "-b", name, "main")
        (repo / f"{name.replace('/', '-')}.txt").write_text(name)
        git(repo, "add", ".")
        git(repo, "commit", "-q", "-m", name)
    git(repo, "push", "-q", "-u", "origin", "auto/x")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "auto/x", "work")
    git(repo, "push", "-q", "origin", "main")
    git(origin, "branch", "-q", "-D", "auto/x")
    return checkout


def test_merged_auto_branch_is_deleted(merged):
    proc, calls = merged()
    assert proc.returncode == 0, proc.stderr
    assert "nightly: deleted merged branch auto/x" in proc.stdout
    assert "auto/y" not in proc.stdout and "work" not in proc.stdout
    left = branches(merged.repo)
    assert "auto/x" not in left and "origin/auto/x" not in left
    assert {"main", "auto/y", "work", "origin/main"} <= left
    assert [c.split()[0] for c in calls] == ["make", "recheck", "seed", "report"]


def test_dry_run_deletes_no_branch(merged):
    before = branches(merged.repo)
    proc, calls = merged("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "would delete merged branch auto/x" in proc.stdout.splitlines()
    assert "auto/y" not in proc.stdout and "work" not in proc.stdout
    assert "deleted merged branch" not in proc.stdout
    # No fetch either: the pruned origin/auto/x is still there.
    assert branches(merged.repo) == before and "origin/auto/x" in before
    assert calls == []


def test_failing_fetch_does_not_change_the_run(merged, tmp_path):
    git(merged.repo, "remote", "set-url", "origin", str(tmp_path / "absent.git"))
    proc, calls = merged()
    assert proc.returncode == 0, proc.stderr
    assert "nightly: branch cleanup skipped: fetch failed" in proc.stdout
    assert "auto/x" in branches(merged.repo)
    make, recheck, seed, report = calls
    assert report == f"report {make.split('NIGHTLY_OUT=')[1]}"


def test_refused_delete_does_not_change_the_run(merged):
    # Local main is behind origin/main: auto/z is an ancestor of origin/main
    # but not of main, so `git branch -d` refuses it.
    repo = merged.repo
    git(repo, "checkout", "-q", "-b", "auto/z", "main")
    (repo / "z.txt").write_text("z")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "z")
    git(repo, "push", "-q", "origin", "auto/z:main")
    git(repo, "checkout", "-q", "main")
    proc, calls = merged()
    assert proc.returncode == 0, proc.stderr
    assert "nightly: deleted merged branch auto/x" in proc.stdout
    assert "deleted merged branch auto/z" not in proc.stdout
    assert "auto/z" in proc.stderr and "auto/z" in branches(repo)
    assert [c.split()[0] for c in calls] == ["make", "recheck", "seed", "report"]
