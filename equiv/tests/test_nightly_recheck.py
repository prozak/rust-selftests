"""The nightly recheck re-proves non-proof moves alone; no prover runs here."""
import fcntl
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import nightly_recheck as rc  # noqa: E402

MOVES = [dict(name="slow", before="BAIL", after="TIMEOUT", regression=False),
         dict(name="odd", before="TIMEOUT", after="UNKNOWN", regression=False)]
REAL = [dict(name="a", before="EQUIV", after="BAIL", regression=True),
        dict(name="b", before="BAIL", after="EQUIV", regression=False),
        dict(name="c", before=None, after="TIMEOUT", regression=False)]
PROVED = "  BAIL p1 (reason)\nslow: 0/1 program(s) proved\n"


def test_candidates_are_the_nonproof_moves():
    assert rc.candidates(dict(proof_changes=REAL + MOVES)) == MOVES
    assert rc.candidates(dict(proof_changes=REAL)) == []
    assert rc.candidates({}) == []


@pytest.mark.parametrize("verdicts,expected", [
    (["BAIL", "BAIL", "BAIL"], "load-dependent"),
    (["TIMEOUT", "TIMEOUT"], "changed"),
    (["BAIL", "TIMEOUT", "BAIL"], "unstable-alone"),
    (["BAIL", "UNKNOWN"], "unstable-alone"),
    (["UNKNOWN"] * 3, "other"),
    (["BAIL"], "load-dependent"),
])
def test_conclusion(verdicts, expected):
    assert rc.conclusion("BAIL", "TIMEOUT", verdicts) == expected


def test_prove_runs_check_like_the_nightly(tmp_path, monkeypatch):
    seen = []

    def fake_run(argv, log, env, timeout=None):
        seen.append((argv, log, env, timeout))
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(PROVED if len(seen) == 1 else "partial output\n")
        return 1 if len(seen) == 1 else 124
    monkeypatch.setattr(rc.qemu_gate, "run", fake_run)
    log = tmp_path / "recheck" / "slow.1.log"
    verdict, seconds = rc.prove("slow", log, {"E": "1"}, 180)
    assert verdict == "BAIL" and isinstance(seconds, float)
    argv, got_log, env, timeout = seen[0]
    assert argv == [sys.executable, "-u", "equiv/check.py", "slow", "--timeout", "30000"]
    assert (got_log, env, timeout) == (log, {"E": "1"}, 180)
    assert rc.prove("slow", log, {}, 180)[0] == "TIMEOUT"


def test_prove_names_both_objects_of_an_idiomatic_variant(tmp_path, monkeypatch):
    seen = []

    def fake_run(argv, log, env, timeout=None):
        seen.append(argv)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(PROVED)
        return 1
    monkeypatch.setattr(rc.qemu_gate, "run", fake_run)
    monkeypatch.setattr(rc.guard, "REPO", str(tmp_path / "repo"))
    monkeypatch.setattr(rc.guard, "DEFAULT_C_DIR", str(tmp_path / "c"))
    rc.prove("slow", tmp_path / "recheck/slow.1.log", {}, 180)
    rc.prove("idiomatic/slow", tmp_path / "recheck/idiomatic/slow.1.log", {}, 180)
    assert seen == [
        [sys.executable, "-u", "equiv/check.py", "slow", "--timeout", "30000"],
        [sys.executable, "-u", "equiv/check.py", "idiomatic/slow",
         "--rust-obj", str(tmp_path / "repo/bld/idiomatic/slow.bpf.o"),
         "--c-obj", str(tmp_path / "c/slow.bpf.o"), "--timeout", "30000"]]


@pytest.fixture
def run(tmp_path, monkeypatch):
    """A run directory; the prover, pgrep, the lock and the environment faked."""
    out = tmp_path / "nightly" / "20261214T060503Z"
    out.mkdir(parents=True)
    lock = tmp_path / "nightly" / ".lock"
    lock.write_text("")
    verdicts = {}
    calls = []

    def fake_prove(name, log, env, timeout):
        calls.append((name, log.relative_to(out).as_posix(), timeout))
        return verdicts[name].pop(0), 170.0 + len(calls)
    monkeypatch.setattr(rc, "prove", fake_prove)
    monkeypatch.setattr(rc, "prover_running", lambda: False)
    monkeypatch.setattr(rc, "LOCK", lock)
    monkeypatch.setattr(rc.qemu_gate, "make_env", lambda *a: {"FLAVOR": "qemu"})

    def write(rows):
        (out / "summary.json").write_text(json.dumps(dict(proof_changes=rows)))
    return SimpleNamespace(dir=out, write=write, verdicts=verdicts, calls=calls, lock=lock)


def test_nothing_to_recheck_writes_nothing(run, capsys):
    run.write(REAL)
    assert rc.main([str(run.dir)]) == 0
    assert "nightly-recheck: nothing to recheck" in capsys.readouterr().out
    assert not (run.dir / "recheck.json").exists() and run.calls == []


def test_each_candidate_is_proved_alone_and_recorded(run, capsys):
    run.write(REAL + MOVES)
    run.verdicts.update(slow=["BAIL", "BAIL", "BAIL"], odd=["TIMEOUT", "BAIL", "TIMEOUT"])
    assert rc.main([str(run.dir), "--proof-timeout", "90"]) == 0
    assert [c[1] for c in run.calls] == [f"recheck/{n}.{k}.log"
                                         for n in ["slow", "odd"] for k in [1, 2, 3]]
    assert {c[2] for c in run.calls} == {90}
    data = json.loads((run.dir / "recheck.json").read_text())
    assert data["not_rechecked"] == []
    slow, odd = data["objects"]
    assert slow == dict(name="slow", before="BAIL", after="TIMEOUT", conclusion="load-dependent",
                        runs=[dict(verdict="BAIL", seconds=171.0),
                              dict(verdict="BAIL", seconds=172.0),
                              dict(verdict="BAIL", seconds=173.0)])
    assert odd["conclusion"] == "unstable-alone"
    out = capsys.readouterr().out
    assert "nightly-recheck: slow BAIL -> TIMEOUT: solo BAIL 171s, BAIL 172s, BAIL 173s: " \
           "load-dependent" in out
    assert sorted(p.name for p in run.dir.iterdir()) == ["recheck.json", "summary.json"]


def test_max_objects_and_runs(run, capsys):
    run.write(MOVES)
    run.verdicts.update(slow=["TIMEOUT"])
    assert rc.main([str(run.dir), "--runs", "1", "--max-objects", "1"]) == 0
    data = json.loads((run.dir / "recheck.json").read_text())
    assert [o["conclusion"] for o in data["objects"]] == ["changed"]
    assert data["not_rechecked"] == ["odd"]
    assert "odd: not rechecked" in capsys.readouterr().out


def test_refuses_while_the_prover_runs(run, monkeypatch, capsys):
    run.write(MOVES)
    monkeypatch.setattr(rc, "prover_running", lambda: True)
    assert rc.main([str(run.dir)]) == 2
    assert "the prover is running" in capsys.readouterr().err
    assert run.calls == [] and not (run.dir / "recheck.json").exists()


def test_refuses_while_the_nightly_lock_is_held(run, capsys):
    run.write(MOVES)
    with run.lock.open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert rc.main([str(run.dir)]) == 2
    assert "is held" in capsys.readouterr().err
    assert run.calls == [] and not (run.dir / "recheck.json").exists()


def test_absent_lock_is_not_created(run, tmp_path, monkeypatch):
    run.write(MOVES[:1])
    run.verdicts.update(slow=["BAIL"])
    monkeypatch.setattr(rc, "LOCK", tmp_path / "absent" / ".lock")
    assert rc.main([str(run.dir), "--runs", "1"]) == 0
    assert not (tmp_path / "absent").exists()


def test_missing_summary_fails(tmp_path):
    assert rc.main([str(tmp_path / "nope")]) == 2
