"""Hermetic tests for the rust-selftests PreToolUse guard hook.

The hook is loaded by path: $GUARD_HOOK_PATH, else ../../.claude/hooks/guard.py
relative to this file, else guard.py next to this file.  A fake repo is built
in tmp_path and the process lister is replaced.
"""

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def hook_path():
    env = os.environ.get("GUARD_HOOK_PATH")
    if env:
        return Path(env)
    cand = HERE / ".." / ".." / ".claude" / "hooks" / "guard.py"
    return cand if cand.is_file() else HERE / "guard.py"


HOOK = hook_path()
_spec = importlib.util.spec_from_file_location("guard_hook_under_test", HOOK)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)
REAL_LISTER = guard.list_processes

PROTECTED = """\
# protected files (test fixture)
scripts/known-bad-tests
scripts/extra-consumers
equiv/waivers.tsv
equiv/results/
qemu/gate/baseline.tsv
.claude/**
"""

GATE_CMD = "/repo/.venv/bin/python scripts/gate.py --workers 8 foo"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    r = tmp_path / "rust-selftests"
    for d in ("scripts", "equiv/results", "equiv/tests", "progs",
              "qemu/gate", ".claude/hooks"):
        (r / d).mkdir(parents=True)
    (r / "scripts/protected-files").write_text(PROTECTED)
    for f in ("scripts/known-bad-tests", "scripts/extra-consumers",
              "scripts/gate.py", "scripts/affected_tests.py",
              "equiv/waivers.tsv", "equiv/bpfcore.py", "equiv/guard.py",
              "equiv/results/baseline.tsv", "progs/foo.rs",
              "qemu/gate/baseline.tsv"):
        (r / f).write_text("x\n")
    monkeypatch.setenv("GUARD_HOOK_REPO", str(r))
    monkeypatch.setattr(guard, "list_processes", lambda: [])
    return r


def heavy(monkeypatch, cmd=GATE_CMD, cwd=None):
    """A heavy run CMD in directory CWD (default: the fake repo)."""
    cwd = cwd or os.path.realpath(os.environ["GUARD_HOOK_REPO"])
    monkeypatch.setattr(guard, "list_processes", lambda: [(999999, cmd, cwd)])


def edit(path, tool="Edit", cwd=None):
    return guard.decide({"tool_name": tool, "tool_input": {"file_path": str(path)},
                         "cwd": str(cwd or "/")})


def bash(cmd, cwd):
    return guard.decide({"tool_name": "Bash", "tool_input": {"command": cmd},
                         "cwd": str(cwd)})


def kind(res):
    return None if res is None else res[0]


# ---- process detection -----------------------------------------------------

def test_real_lister_sees_marker_and_skips_self(repo):
    marker = "guard-hook-test-marker-%d" % os.getpid()
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)",
                          marker])
    try:
        time.sleep(0.2)
        procs = list(REAL_LISTER())
        assert any(pid == p.pid and marker in cmd and cwd == os.getcwd()
                   for pid, cmd, cwd in procs)
        skip = guard.self_and_ancestors()
        assert os.getpid() in skip and os.getppid() in skip
        assert p.pid not in skip
    finally:
        p.kill()
        p.wait()


@pytest.mark.parametrize("cmd", [
    "python3 scripts/gate.py --workers 8 a", "python equiv/guard.py --all",
    "python3 scripts/ci_nightly.py", "bash scripts/swap-and-test.sh x",
    "sh equiv/sweep.sh", "scripts/gate-bench-run foo"])
def test_heavy_markers(repo, monkeypatch, cmd):
    heavy(monkeypatch, cmd)
    assert guard.heavy_runs() == [cmd]


def test_heavy_excludes_self_and_ancestors(repo, monkeypatch):
    cwd = str(repo)
    monkeypatch.setattr(guard, "list_processes",
                        lambda: [(os.getpid(), GATE_CMD, cwd), (os.getppid(), GATE_CMD, cwd)])
    assert guard.heavy_runs() == []


def test_another_projects_gate_is_not_counted(repo, monkeypatch, tmp_path):
    other = tmp_path / "other-project"
    (other / "scripts").mkdir(parents=True)
    heavy(monkeypatch, "python3 scripts/gate.py --all", cwd=str(other))
    assert guard.heavy_runs() == []
    heavy(monkeypatch, "python3 %s/scripts/gate.py" % other, cwd=str(other))
    assert guard.heavy_runs() == []
    # ... nor does it refuse an edit or a start here.
    assert kind(edit(repo / "equiv/bpfcore.py")) is None
    assert bash("python3 scripts/gate.py foo", repo) is None


def test_our_gate_started_by_a_relative_path_is_counted(repo, monkeypatch):
    heavy(monkeypatch, "python3 scripts/gate.py foo", cwd=str(repo / "scripts"))
    assert guard.heavy_runs() == ["python3 scripts/gate.py foo"]
    heavy(monkeypatch, "python3 ../scripts/gate.py foo", cwd=str(repo / "progs"))
    assert len(guard.heavy_runs()) == 1


def test_our_gate_started_by_an_absolute_path_from_elsewhere_is_counted(
        repo, monkeypatch, tmp_path):
    cmd = "python3 %s/scripts/gate.py --workers 8 foo" % repo
    heavy(monkeypatch, cmd, cwd=str(tmp_path))
    assert guard.heavy_runs() == [cmd]
    # A relative path from outside that leads into the repository counts too.
    heavy(monkeypatch, "python3 rust-selftests/equiv/guard.py --all", cwd=str(tmp_path))
    assert len(guard.heavy_runs()) == 1
    assert kind(edit(repo / "equiv/bpfcore.py")) == "deny"


def test_a_symlinked_path_into_the_repo_is_counted(repo, monkeypatch, tmp_path):
    (tmp_path / "link").symlink_to(repo)
    heavy(monkeypatch, "python3 link/scripts/gate.py", cwd=str(tmp_path))
    assert len(guard.heavy_runs()) == 1


def test_an_unreadable_cwd_is_not_counted(repo, monkeypatch):
    cmd = "python3 %s/scripts/gate.py foo" % repo
    monkeypatch.setattr(guard, "list_processes", lambda: [(999999, cmd, None)])
    assert guard.heavy_runs() == []


def test_real_lister_reports_an_unreadable_cwd_as_none(repo, monkeypatch):
    real_readlink = os.readlink
    marker = "guard-hook-cwd-marker-%d" % os.getpid()
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", marker])
    try:
        time.sleep(0.2)

        def readlink(path, *a, **k):
            if path == "/proc/%d/cwd" % p.pid:
                raise PermissionError(path)
            return real_readlink(path, *a, **k)
        monkeypatch.setattr(guard.os, "readlink", readlink)
        procs = [x for x in REAL_LISTER() if x[0] == p.pid]
        assert procs and procs[0][2] is None
    finally:
        p.kill()
        p.wait()


# ---- rule 1: outside REPO ---------------------------------------------------

def test_rule1_outside_repo_allowed(repo, monkeypatch, tmp_path):
    heavy(monkeypatch)
    assert edit(tmp_path / "elsewhere.txt") is None
    assert edit(tmp_path / "rust-selftests-other/scripts/known-bad-tests") is None


def test_rule1_relative_and_symlink(repo, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(repo)
    assert kind(edit(link / "scripts/known-bad-tests")) == "ask"
    assert kind(edit("scripts/known-bad-tests", cwd=repo)) == "ask"


# ---- rule 2: heavy run + hash files -----------------------------------------

@pytest.mark.parametrize("rel", [
    "scripts/known-bad-tests",          # protected and gate env
    "qemu/gate/baseline.tsv",           # protected only
    "equiv/bpfcore.py",                 # equiv/*.py
    "equiv/tests/test_x.py",            # equiv/**.py
    "scripts/affected_tests.py",        # gate env, not protected
])
def test_rule2_deny_during_heavy_run(repo, monkeypatch, rel):
    heavy(monkeypatch)
    for tool in ("Edit", "Write"):
        res = edit(repo / rel, tool)
        assert kind(res) == "deny" and "in progress" in res[1]


def test_rule2_notebook_path(repo, monkeypatch):
    heavy(monkeypatch)
    res = guard.decide({"tool_name": "NotebookEdit", "cwd": "/",
                        "tool_input": {"notebook_path": str(repo / "equiv/x.py")}})
    assert kind(res) == "deny"


def test_rule2_other_files_allowed_during_heavy_run(repo, monkeypatch):
    heavy(monkeypatch)
    assert edit(repo / "progs/foo.rs") is None
    assert edit(repo / "equiv/README.md") is None


def test_rule2_no_heavy_run_unprotected_hash_file_allowed(repo):
    assert edit(repo / "equiv/bpfcore.py") is None
    assert edit(repo / "scripts/affected_tests.py") is None


# ---- rule 3: protected, no heavy run -----------------------------------------

@pytest.mark.parametrize("rel", ["scripts/known-bad-tests", "equiv/waivers.tsv",
                                 "equiv/results/baseline.tsv",
                                 ".claude/hooks/guard.py",
                                 ".claude/settings.json"])
def test_rule3_ask(repo, rel):
    res = edit(repo / rel)
    assert kind(res) == "ask" and "maintainer" in res[1]


def test_rule3_unprotected_allowed(repo):
    assert edit(repo / "progs/foo.rs") is None
    assert edit(repo / "scripts/known-bad-tests.orig") is None


def test_missing_protected_list_is_empty(repo):
    (repo / "scripts/protected-files").unlink()
    assert edit(repo / "scripts/known-bad-tests") is None


def test_glob_double_star():
    g = guard.Globs(["a/**/b.txt", "c/*.py", "d/"[:-1] + "/**"])
    assert g.match("a/b.txt") and g.match("a/x/y/b.txt")
    assert g.match("c/z.py") and not g.match("c/sub/z.py")
    assert g.match("d/e/f")


# ---- rule 4 scope ------------------------------------------------------------

def test_rule4_unrelated_command_allowed(repo, monkeypatch, tmp_path):
    heavy(monkeypatch)
    other = tmp_path / "other"
    other.mkdir()
    for cmd in ("pkill -f foo", "git stash", "killall x"):
        assert bash(cmd, other) is None


def test_rule4_parent_cwd_relative_reference(repo, monkeypatch):
    res = bash("git -C rust-selftests stash", repo.parent)
    assert kind(res) == "deny"
    assert bash("git -C rust-selftests status", repo.parent) is None


# ---- 4a: pkill -f / killall ----------------------------------------------------

@pytest.mark.parametrize("cmd", ["pkill -f qemu", "pkill -9 -f gate.py",
                                 "sleep 1; killall qemu-system-x86_64",
                                 "echo \"$(pkill -fx vng)\"",
                                 "bash -c 'pkill -f vng'"])
def test_rule4a_deny(repo, cmd):
    res = bash(cmd, repo)
    assert kind(res) == "deny" and "kill <pid>" in res[1]


@pytest.mark.parametrize("cmd", ["kill 12345", "pkill -u me qemu",
                                 "command grep -n 'pkill -f' CLAUDE.md"])
def test_rule4a_allow(repo, cmd):
    assert bash(cmd, repo) is None


# ---- 4b / 4c: second heavy run -------------------------------------------------

@pytest.mark.parametrize("cmd", [
    ".venv/bin/python scripts/gate.py --workers 8 foo",
    "cd scripts && ../.venv/bin/python gate.py foo",
    "make ci-nightly", "make -j8 ci-local", "make test-foo",
    "nohup .venv/bin/python scripts/ci_nightly.py > /tmp/x.log 2>&1 &",
])
def test_rule4b_gate_denied_during_heavy(repo, monkeypatch, cmd):
    heavy(monkeypatch, "python3 equiv/guard.py --jobs 8 --all")
    res = bash(cmd, repo)
    assert kind(res) == "deny" and "one heavy run" in res[1]


@pytest.mark.parametrize("cmd", [
    ".venv/bin/python equiv/guard.py --jobs 8 a b",
    "bash equiv/sweep.sh", "timeout 600 equiv/sweep.sh",
])
def test_rule4c_prover_denied_during_heavy(repo, monkeypatch, cmd):
    heavy(monkeypatch)
    assert kind(bash(cmd, repo)) == "deny"


def test_rule4bc_allowed_without_heavy(repo):
    for cmd in (".venv/bin/python scripts/gate.py --workers 8 foo",
                "make ci-local", ".venv/bin/python equiv/guard.py --jobs 8 a"):
        assert bash(cmd, repo) is None


def test_rule4bc_reads_and_light_make_allowed_during_heavy(repo, monkeypatch):
    heavy(monkeypatch)
    for cmd in ("command grep -n workers scripts/gate.py",
                "tail -n 20 qemu/gate/logs/foo.log",
                "make ci-fast", "make $PWD/bld/foo.bpf.o",
                ".venv/bin/python equiv/check.py foo",
                ".venv/bin/python -m pytest equiv/tests"):
        assert bash(cmd, repo) is None, cmd


def test_rule4b_parent_cwd(repo, monkeypatch):
    heavy(monkeypatch)
    assert kind(bash("make -C rust-selftests ci-local", repo.parent)) == "deny"


# ---- 4d: git stash ---------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["git stash", "git stash push -m x",
                                 "git stash -u", "git add -A && git stash"])
def test_rule4d_deny(repo, cmd):
    res = bash(cmd, repo)
    assert kind(res) == "deny" and "commit locally" in res[1]


@pytest.mark.parametrize("cmd", ["git stash list", "git stash show -p",
                                 "git commit -m 'do not git stash'",
                                 "git status -sb"])
def test_rule4d_allow(repo, cmd):
    assert bash(cmd, repo) is None


# ---- 4e: writes to protected paths -------------------------------------------------

WRITES = [
    "echo foo >> scripts/known-bad-tests",
    "printf 'a\\n' > scripts/known-bad-tests",
    "echo x | tee -a equiv/waivers.tsv",
    "sed -i 's/a/b/' scripts/known-bad-tests",
    "sed -i.bak -e 's/a/b/' scripts/extra-consumers",
    "cp /tmp/x scripts/known-bad-tests",
    "cp /tmp/known-bad-tests scripts/",
    "mv scripts/known-bad-tests /tmp/y",
    "rm -f equiv/results/baseline.tsv",
    "rm -rf equiv/results",
    "truncate -s 0 qemu/gate/baseline.tsv",
    "git checkout -- scripts/known-bad-tests",
    "git checkout HEAD -- equiv/waivers.tsv",
    "git checkout scripts/known-bad-tests",
    "git restore scripts/known-bad-tests",
    "git restore .",
    "cd scripts && echo x > known-bad-tests",
    "cat > scripts/known-bad-tests <<'EOF'\nfoo\nEOF",
    "git apply <<'EOF'\ndiff --git a/equiv/waivers.tsv b/equiv/waivers.tsv\n"
    "--- a/equiv/waivers.tsv\n+++ b/equiv/waivers.tsv\n@@ -1 +1 @@\n-x\n+y\nEOF",
    "cp /tmp/x scripts/known-bad-tests 2>/dev/null",
]


@pytest.mark.parametrize("cmd", WRITES)
def test_rule4e_ask(repo, cmd):
    res = bash(cmd, repo)
    assert kind(res) == "ask" and "protected" in res[1], cmd


@pytest.mark.parametrize("cmd", WRITES[:6])
def test_rule4e_deny_during_heavy(repo, monkeypatch, cmd):
    heavy(monkeypatch)
    assert kind(bash(cmd, repo)) == "deny"


def test_rule4e_parent_cwd(repo):
    res = bash("echo x >> rust-selftests/scripts/known-bad-tests", repo.parent)
    assert kind(res) == "ask"
    res = bash("echo x >> %s/scripts/known-bad-tests" % repo, "/")
    assert kind(res) == "ask"


def test_rule4e_patch_file(repo, tmp_path):
    patch = tmp_path / "p.diff"
    patch.write_text("diff --git a/scripts/known-bad-tests b/scripts/known-bad-tests\n")
    assert kind(bash("git apply %s" % patch, repo)) == "ask"
    assert bash("git apply --check %s" % patch, repo) is None


@pytest.mark.parametrize("cmd", [
    "cat scripts/known-bad-tests",
    "command grep -n foo scripts/known-bad-tests equiv/waivers.tsv",
    "git diff scripts/known-bad-tests", "git show HEAD:equiv/waivers.tsv",
    "md5sum scripts/known-bad-tests equiv/waivers.tsv",
    "cat scripts/known-bad-tests > /tmp/copy",
    "cp scripts/known-bad-tests /tmp/copy",
    "sed -n 1,5p scripts/known-bad-tests",
    "diff scripts/known-bad-tests /tmp/x 2>&1 | head",
    "echo x > progs/foo.rs",
    "sed -i s/a/b/ equiv/bpfcore.py",
])
def test_rule4e_reads_allowed(repo, cmd):
    assert bash(cmd, repo) is None, cmd


def test_rule4e_hash_file_write_denied_only_during_heavy(repo, monkeypatch):
    assert bash("sed -i s/a/b/ equiv/bpfcore.py", repo) is None
    heavy(monkeypatch)
    assert kind(bash("sed -i s/a/b/ equiv/bpfcore.py", repo)) == "deny"


# ---- 4f: git push untouched -----------------------------------------------------

def test_rule4f_push_left_alone(repo, monkeypatch):
    heavy(monkeypatch)
    assert bash("git push", repo) is None
    assert bash("git push origin main", repo) is None


# ---- rule 5: errors never brick the session --------------------------------------

def run_hook(stdin, env_repo):
    env = dict(os.environ, GUARD_HOOK_REPO=str(env_repo))
    return subprocess.run([sys.executable, str(HOOK)], input=stdin, env=env,
                          capture_output=True, text=True, timeout=20)


@pytest.mark.parametrize("stdin", ["", "not json {", "[1, 2]", "\x00\xff garbage"])
def test_rule5_garbage_stdin(repo, stdin):
    p = run_hook(stdin, repo)
    assert p.returncode == 0 and p.stdout == ""
    assert len(p.stderr.strip().splitlines()) == 1


def test_rule5_unreadable_list(repo):
    lst = repo / "scripts/protected-files"
    lst.unlink()
    lst.mkdir()                       # unreadable as a file, even as root
    payload = json.dumps({"tool_name": "Edit", "cwd": str(repo),
                          "tool_input": {"file_path": str(repo / "x")}})
    p = run_hook(payload, repo)
    assert p.returncode == 0 and p.stdout == "" and p.stderr.count("\n") == 1


def test_rule5_bad_shell_quoting_falls_back(repo):
    assert kind(bash("git stash; echo 'unbalanced", repo)) == "deny"
    assert bash("echo 'unbalanced", repo) is None


def test_end_to_end_json_shape(repo):
    payload = json.dumps({"tool_name": "Edit", "cwd": str(repo),
                          "tool_input": {"file_path": str(repo / "equiv/waivers.tsv")}})
    p = run_hook(payload, repo)
    out = json.loads(p.stdout)["hookSpecificOutput"]
    assert p.returncode == 0
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "ask"
    assert "maintainer" in out["permissionDecisionReason"]
    p = run_hook(json.dumps({"tool_name": "Edit", "cwd": "/",
                             "tool_input": {"file_path": "/tmp/x"}}), repo)
    assert p.returncode == 0 and p.stdout == "" and p.stderr == ""


# ---- quoted text, heredoc bodies and comments are never commands -----------------

ISSUE_BODY = (
    "Gate run done -> 1018/0/15, prover 618 EQUIV.\n"
    "The new hook refuses \\`pkill -f\\` and \\`git stash\\`. That's the\n"
    "gate's job, see \\`scripts/gate.py --workers 8\\` (\\`kfree_skb\\` of #89).\n"
    "Next: rm -f equiv/waivers.tsv; killall qemu (not really) -> #31.")
PROSE = [
    "cd {repo} && gh issue comment 31 --body \"%s\" | tail -1" % ISSUE_BODY,
    "gh issue create --title \"x\" --label equiv --body \"Found while writing "
    "\\`scripts/accept.py\\`: %s\" | tail -1" % ISSUE_BODY,
    "gh issue comment 1 --body-file - <<'EOF'\nIt's done: pkill -f vng, then\n"
    "git stash; `git stash` and $(pkill -f x) > equiv/waivers.tsv\n"
    "python3 scripts/gate.py --workers 8 foo\nEOF",
    "gh issue comment 1 --body-file - <<-EOF\n\tpkill -f vng; git stash\n\tEOF\n"
    "echo ok",
    "gh issue comment 1 --body 'pkill -f x; git stash; $(git stash)' | tail -1",
    "echo \"\\$(git stash) \\`pkill -f x\\`\"",
    "echo $'git stash \\' pkill -f x'",
    "# git stash\necho x  # then pkill -f vng and killall qemu",
    "echo 'it'\"'\"'s git stash'",
    "echo \"a ; git stash > scripts/known-bad-tests\"",
]


@pytest.mark.parametrize("cmd", PROSE)
def test_prose_in_quotes_heredocs_comments_allowed(repo, monkeypatch, cmd):
    heavy(monkeypatch, "python3 equiv/guard.py --jobs 8 --all")
    assert bash(cmd.format(repo=repo), repo) is None, cmd


@pytest.mark.parametrize("cmd", [
    "cd x && git stash", "foo; git stash", "echo $(git stash)",
    "echo \"$(git stash)\"", "echo `git stash`", "echo \"`git stash`\"",
    "bash -c 'git stash'", "sh -c \"cd /tmp; git stash\"",
    "if git stash; then echo; fi", "{ git stash; }", "true &&\ngit stash",
    "cat <<'EOF'\nprose\nEOF\ngit stash",
    "gh issue comment 1 --body \"it's \\`fine\\`\"; git stash",
    "diff <(git stash) /dev/null",
    "echo \"$(echo 'a)' ; git stash)\"",
])
def test_real_stash_still_denied(repo, cmd):
    res = bash(cmd, repo)
    assert kind(res) == "deny" and "commit locally" in res[1], cmd


@pytest.mark.parametrize("cmd", [
    "pkill -f gate", "echo hi; pkill -f gate", "x=$(pkill -f gate)",
    "gh issue comment 1 --body \"\\`pkill -f\\`\" && killall qemu",
])
def test_real_pkill_still_denied(repo, cmd):
    res = bash(cmd, repo)
    assert kind(res) == "deny" and "kill <pid>" in res[1], cmd


def test_real_start_and_write_after_prose(repo, monkeypatch):
    heavy(monkeypatch)
    body = "gh issue comment 1 --body \"it's \\`x\\`\"; "
    assert kind(bash(body + "make ci-local", repo)) == "deny"
    assert kind(bash(body + "echo x >> scripts/known-bad-tests", repo)) == "deny"


@pytest.mark.parametrize("cmd,want", [
    ("gh issue comment 1 --body \"it's \\`pkill -f\\`; git stash", None),
    ("echo \"unterminated $(git stash", None),
    ("git stash && echo \"it's unbalanced", "deny"),
    ("echo 'a' && git stash; echo \"oops", "deny"),
    ("cat <<'EOF'\ngit stash \"\nEOF\necho 'x", None),
    ("echo `git stash; echo 'x", "deny"),
])
def test_unlexable_text_strips_quoted_parts(repo, cmd, want):
    assert kind(bash(cmd, repo)) == want, cmd
