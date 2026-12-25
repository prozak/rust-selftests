"""Nightly orchestration must preserve C oracles and expose failed/incomplete runs."""
import importlib.util
import json
from pathlib import Path
import signal
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import fake_guest  # noqa: E402
import ci_nightly as nightly


@pytest.fixture
def stack(tmp_path, monkeypatch):
    repo = tmp_path / "repo with spaces"
    c_dir = tmp_path / "selftests"
    kernel = tmp_path / "kernel"
    for p in [repo / "progs", repo / "bld", repo / "scripts", c_dir, kernel]:
        p.mkdir(parents=True)
    (repo / "progs/a.rs").write_text("rust source")
    (repo / "kernel-commit").write_text("pin\n")
    (repo / "scripts/known-bad-tests").write_text("# existing exclusions\n")
    (c_dir / "a.bpf.o").write_text("contaminated Rust")
    (c_dir / "a.bpf.o.corig").write_text("C")
    (repo / "bld/a.bpf.o").write_text("old Rust")
    baseline = b"# baseline\na\tc\tr\tt\tEQUIV\ta: 1/1 program(s) proved\n"
    tracked = repo / "baseline.tsv"
    tracked.write_bytes(baseline)
    # What `git show HEAD:<path>` returns; a test may replace an entry.
    committed = {"HEAD:equiv/results/baseline.tsv": baseline,
                 "HEAD:qemu/gate/baseline.tsv":
                 b"# gate baseline\na\tr\tc\te\tPASS\tSummary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED\n"}
    monkeypatch.setattr(nightly, "REPO", repo)
    monkeypatch.setattr(nightly, "C_DIR", c_dir)
    monkeypatch.setattr(nightly, "KERNEL", kernel)
    monkeypatch.setattr(nightly.guard, "tool_hash", lambda: "tool")
    monkeypatch.setattr(nightly, "git", lambda *args: next(
        (text for path, text in committed.items() if path in args), b"head\n"))
    for key in ["FLAVOR", "KERNEL_SRC", "SELFTESTS_SRC", "SELFTESTS_OUTPUT", "VMLINUX_BTF", "QEMU_KERNEL", "TEST_RUNNER"]:
        monkeypatch.delenv(key, raising=False)
    calls = []
    controls = dict(proof="EQUIV", runtime=0, restore=0, interrupt=False, build=0,
                    committed=committed)

    def fake_run(argv, log, env, timeout=None):
        argv = [str(a) for a in argv]
        calls.append(argv)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("")
        if "restore-all" in argv:
            (c_dir / "a.bpf.o").write_bytes((c_dir / "a.bpf.o.corig").read_bytes())
        elif "all" in argv:
            assert (c_dir / "a.bpf.o").read_text() == "C"
            assert "-B" in argv
            (repo / "bld/a.bpf.o").write_text("fresh Rust")
            return controls["build"]
        elif "equiv/check.py" in argv:
            assert (c_dir / "a.bpf.o").read_text() == "C"
            assert (repo / "bld/a.bpf.o").read_text() == "fresh Rust"
            log.write_text(f"  {controls['proof']} a\na: 1/1 program(s) proved\n")
            if controls["proof"] == "TIMEOUT" or controls.get("timeout"):
                return 124
            return 0 if controls["proof"] == "EQUIV" else 1
        elif "scripts/swap-and-test.sh" in argv:
            if argv[-1] == "rust":
                (c_dir / "a.bpf.o").write_text("fresh Rust")
                if controls["interrupt"]:
                    raise KeyboardInterrupt
                if controls.get("no_oracle"):
                    log.write_text("no prog_tests consume a\n")
                    return 1
                log.write_text(controls.get("summary", "Summary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED") + "\n")
                return controls["runtime"]
            (c_dir / "a.bpf.o").write_text("C")
            if controls.get("no_oracle"):
                log.write_text("no prog_tests consume a\n")
                return 1
            if not env.get("SWAP_ONLY"):
                log.write_text("Summary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED\n")
            return controls["restore"]
        elif "codegen/compare.py" in argv:
            assert (c_dir / "a.bpf.o").read_text() == "C"
            current = Path(argv[argv.index("--baseline") + 1]).read_text()
            assert f"\t{controls['proof']}\t" in current
            assert tracked.read_bytes() == baseline
        return 0

    monkeypatch.setattr(nightly, "run", fake_run)
    controls["guests"] = []
    monkeypatch.setattr(nightly.qemu_gate, "spawn",
                        fake_guest.fake_spawn(controls, controls["guests"]))
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    yield repo, c_dir, calls, controls
    for sig, handler in handlers.items():
        signal.signal(sig, handler)


def execute(stack):
    repo, c_dir, calls, controls = stack
    out = repo / "report"
    rc = nightly.main(["--out", str(out)])
    report = json.loads((out / "summary.json").read_text())
    assert (c_dir / "a.bpf.o").read_text() == "C"
    assert calls[0][-1] == calls[-1][-1] == "restore-all"
    return rc, report


def test_fresh_sweep_and_codegen_use_run_baseline(stack):
    rc, report = execute(stack)
    assert rc == 0 and report["status"] == "PASS"
    assert report["proof"]["a"]["verdict"] == "EQUIV"
    assert report["runtime"]["a"]["verdict"] == "PASS"
    assert report["runtime"]["a"]["c_verdict"] == "NOT-RUN"
    assert not report["proof_changes"]
    # The run's verdicts in the gate baseline's format, keyed by this
    # run's object and environment hashes, for gate.py --reseed.
    after = nightly.qemu_gate.parse_baseline((stack[0] / "report/runtime-after.tsv").read_text())
    assert after["a"]["verdict"] == "PASS" and after["a"]["summary"].startswith("Summary:")
    assert after["a"]["r"] == nightly.guard.md5(stack[0] / "bld/a.bpf.o")
    assert after["a"]["e"] == nightly.qemu_gate.env_hash(stack[0], nightly.KERNEL, stack[1],
                                                           dict(QEMU_KERNEL=str(nightly.KERNEL / "arch/x86/boot/bzImage"), QEMU_CPUS="4"))


def test_shared_output_lock_blocks_another_checkout(stack):
    import fcntl

    with (stack[1] / ".ci-nightly.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(SystemExit) as error:
            nightly.main(["--out", str(stack[0] / "blocked")])
        assert error.value.code == 2
    assert stack[2] == []


def test_alternate_boot_kernel_is_rejected_before_mutation(stack, monkeypatch):
    monkeypatch.setenv("QEMU_KERNEL", "/some/other/bzImage")
    with pytest.raises(SystemExit) as error:
        nightly.main(["--out", str(stack[0] / "blocked")])
    assert error.value.code == 2
    assert stack[2] == []


def test_boot_image_is_pinned_and_recorded(stack, monkeypatch):
    image = nightly.KERNEL / "arch/x86/boot/bzImage"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"pinned image")
    original_run = nightly.run

    def check_run(argv, log, env, timeout=None):
        assert env["QEMU_KERNEL"] == str(image)
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", check_run)
    assert execute(stack)[0] == 0
    hashes = json.loads((stack[0] / "report/kernel-hashes.json").read_text())
    assert hashes[str(image)] == nightly.guard.md5(image)


@pytest.mark.parametrize("verdict", ["BAIL", "TIMEOUT", "UNKNOWN", "INEQUIV", "ERROR"])
def test_failed_proof_does_not_prevent_runtime_or_codegen(stack, verdict):
    stack[3]["proof"] = verdict
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "FAIL"
    assert report["proof_changes"][0]["regression"]
    assert report["runtime"]["a"]["verdict"] == "PASS"
    assert any("codegen/compare.py" in cmd for cmd in stack[2])


def test_runtime_failure_checks_c_and_returns_failure(stack):
    stack[3]["runtime"] = 1
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "FAIL"
    assert report["runtime"]["a"]["c_verdict"] == "PASS"
    assert report["runtime_changes"] == [dict(
        name="a", before="PASS", after="FAIL",
        before_summary="Summary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED",
        after_summary="Summary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED")]


def test_timeout_does_not_hide_an_already_reported_divergence(stack):
    stack[3].update(proof="INEQUIV", timeout=True)
    rc, report = execute(stack)
    assert rc == 1 and report["proof"]["a"]["verdict"] == "INEQUIV"
    assert report["proof"]["a"]["exit"] == 124


def test_losing_a_previously_passing_runtime_oracle_fails(stack):
    stack[3]["no_oracle"] = True
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "FAIL"
    assert report["runtime"]["a"]["verdict"] == "NO-ORACLE"


def test_matching_c_failure_is_not_waived_and_allows_codegen(stack):
    stack[3].update(runtime=1, restore=1)
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "FAIL"
    assert report["runtime"]["a"]["c_verdict"] == "FAIL"
    assert any("codegen/compare.py" in cmd for cmd in stack[2])


@pytest.mark.parametrize("failure", ["restore", "build"])
def test_infrastructure_failure_stops_dependent_work(stack, failure):
    stack[3][failure] = 1
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "ERROR"
    assert not any("codegen/compare.py" in cmd for cmd in stack[2])


def test_interruption_restores_active_object_and_reports_incomplete(stack):
    stack[3]["interrupt"] = True
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "INTERRUPTED"
    assert any(stage["name"] == "restore-active" for stage in report["stages"])


@pytest.mark.parametrize("mode", ["exception", "exit", "second_signal"])
def test_recovery_always_attempts_final_restore(stack, monkeypatch, mode):
    import os

    stack[3]["interrupt"] = True
    original_run = nightly.run
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def failing_recovery(argv, log, env, timeout=None):
        if log.name == "restore-active.log":
            if mode == "exception":
                raise OSError("cannot launch derived restore")
            if mode == "exit":
                return 1
            os.kill(os.getpid(), signal.SIGTERM)
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", failing_recovery)
    rc, report = execute(stack)
    assert rc == 1
    assert report["status"] == ("INTERRUPTED" if mode == "second_signal" else "ERROR")
    assert report["stages"][-1]["name"] == "restore-final"
    if mode != "second_signal":
        assert "restore-active" in report["error"]
    assert all(signal.getsignal(sig) == handler for sig, handler in handlers.items())


def test_final_restore_exception_cannot_leave_pass_report(stack, monkeypatch):
    original_run = nightly.run

    def failing_final(argv, log, env, timeout=None):
        if log.name == "restore-final.log":
            raise OSError("cannot launch final restore")
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", failing_final)
    rc = nightly.main(["--out", str(stack[0] / "report")])
    report = json.loads((stack[0] / "report/summary.json").read_text())
    assert rc == 1 and report["status"] == "ERROR"
    assert "cannot launch final restore" in report["error"]


def test_a_baseline_equal_inequiv_is_quiet_and_exits_zero(stack):
    # The known INEQUIV (#80): same verdict and detail as the baseline row.
    stack[3]["committed"]["HEAD:equiv/results/baseline.tsv"] = (
        b"# baseline\na\tc\tr\tt\tINEQUIV\tINEQUIV a\n")
    stack[3]["proof"] = "INEQUIV"
    rc, report = execute(stack)
    assert report["proof"]["a"]["verdict"] == "INEQUIV"
    assert rc == 0 and report["status"] == "PASS"
    assert report["proof_changes"] == [] and report["runtime_changes"] == []
    proof = next(s for s in report["stages"] if s["name"] == "proof")
    assert proof["exit"] == 0


def test_a_changed_detail_inside_an_inequiv_fails_and_is_listed(stack):
    stack[3]["committed"]["HEAD:equiv/results/baseline.tsv"] = (
        b"# baseline\na\tc\tr\tt\tINEQUIV\tINEQUIV other_program\n")
    stack[3]["proof"] = "INEQUIV"
    rc, report = execute(stack)
    assert rc == 1 and report["status"] == "FAIL"
    assert report["proof_changes"] == [dict(
        name="a", before="INEQUIV", after="INEQUIV", regression=False,
        before_detail="INEQUIV other_program", after_detail="INEQUIV a")]
    assert "INEQUIV other_program" in (stack[0] / "report/REPORT.md").read_text()


def test_proof_diff_compares_details_except_between_nonproof_verdicts():
    def row(verdict, detail):
        return {"verdict": verdict, "detail": detail}
    before = {"e": row("EQUIV", "e: 2/2 program(s) proved"),
              "b": row("BAIL", "b: 3/5 program(s) proved"),
              "t": row("INEQUIV", "INEQUIV x\ty")}
    after = {"e": row("EQUIV", "e: 1/1 program(s) proved"),
             "b": row("BAIL", "b: 2/5 program(s) proved"),
             "t": row("INEQUIV", "INEQUIV x y")}       # flattened as in the TSV
    assert [c["name"] for c in nightly.proof_diff(before, after)] == ["e"]


def test_a_pass_with_fewer_subtests_fails_and_is_listed(stack):
    stack[3]["committed"]["HEAD:qemu/gate/baseline.tsv"] = (
        b"# gate baseline\na\tr\tc\te\tPASS\t12.0\tSummary: 2/7 PASSED, 0 SKIPPED, 0/0 FAILED\n")
    stack[3]["summary"] = "Summary: 2/5 PASSED, 0 SKIPPED, 0/0 FAILED"
    rc, report = execute(stack)
    assert report["runtime"]["a"]["verdict"] == "PASS"
    assert rc == 1 and report["status"] == "FAIL"
    assert report["runtime_changes"] == [dict(
        name="a", before="PASS", after="PASS",
        before_summary="Summary: 2/7 PASSED, 0 SKIPPED, 0/0 FAILED",
        after_summary="Summary: 2/5 PASSED, 0 SKIPPED, 0/0 FAILED")]


def test_a_pass_whose_skip_count_or_seconds_moved_is_quiet(stack):
    stack[3]["committed"]["HEAD:qemu/gate/baseline.tsv"] = (
        b"# gate baseline\na\tr\tc\te\tPASS\t99.0\tSummary: 1/0 PASSED, 1 SKIPPED, 0/0 FAILED\n")
    rc, report = execute(stack)
    assert rc == 0 and report["runtime_changes"] == []


def test_runtime_changed_reads_bench_summaries():
    old = {"verdict": "PASS", "summary": "Summary: 5/5 PASSED, 0 FAILED"}
    assert not nightly.runtime_changed(old, dict(old))
    assert nightly.runtime_changed(old, {"verdict": "PASS", "summary": "Summary: 5/5 PASSED, 1 FAILED"})
    assert nightly.runtime_changed(None, {"verdict": "NO-ORACLE", "summary": ""})


def test_runtime_requires_a_summary_and_distinguishes_no_oracle():
    assert nightly.runtime_result("a", 0, "no tests ran")[0] == "FAIL"
    assert nightly.runtime_result("a", 1, "no prog_tests consume a")[0] == "NO-ORACLE"
    assert nightly.runtime_result("a", 124, "no prog_tests consume a")[0] == "FAIL"
    assert nightly.proof_diff({"a": {"verdict": "EQUIV"}}, {})[0]["regression"]


def test_prover_crash_is_not_noprogs():
    assert nightly.guard.classify("a: 0/0 program(s) proved\nTraceback: crash", 1)[0] == "ERROR"


def test_partial_checker_output_is_an_error_even_after_a_bail():
    assert nightly.guard.classify("  BAIL a\nTraceback (most recent call last):\ncrash", 1)[0] == "ERROR"
    assert nightly.guard.classify("  EQUIV a\n", 0)[0] == "ERROR"


def test_codegen_can_select_fresh_baseline(tmp_path):
    spec = importlib.util.spec_from_file_location("codegen_compare", ROOT / "codegen/compare.py")
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    baseline = tmp_path / "baseline.tsv"
    baseline.write_text("a\tc\tr\tt\tBAIL\t\nb\tc\tr\tt\tEQUIV\t\n")
    assert compare.proved_objects(baseline) == {"b"}


def test_timeout_kills_descendants(tmp_path):
    import os
    import time

    marker = tmp_path / "descendant survived"
    descendant = "import time; from pathlib import Path; time.sleep(0.8); Path(%r).touch()" % str(marker)
    parent = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', %r]); time.sleep(10)" % descendant
    rc = nightly.run([sys.executable, "-c", parent], tmp_path / "timeout.log", os.environ.copy(), 0.2)
    assert rc == 124
    time.sleep(0.8)
    assert not marker.exists()
    assert not nightly.CHILDREN


def test_guard_keeps_a_divergence_reported_before_the_wall_limit():
    partial = "  EQUIV    sec:a  [paths C=1 rust=1]\n  INEQUIV  sec:b  [observable 'g:err' differs]\n"
    verdict, detail = nightly.guard.classify_timeout(partial, 180)
    assert verdict == "INEQUIV" and "sec:b" in detail
    assert nightly.guard.classify_timeout(partial.encode(), 180)[0] == "INEQUIV"
    assert nightly.guard.classify_timeout("  EQUIV    sec:a\n", 180) == ("TIMEOUT", "killed after 180s")
    assert nightly.guard.classify_timeout(None, 180)[0] == "TIMEOUT"


@pytest.mark.parametrize("serial", [False, True])
def test_copy_mode_runs_each_object_in_a_worker_tree(stack, monkeypatch, tmp_path, serial):
    repo, c_dir, calls, _ = stack
    build = tmp_path / "build"
    monkeypatch.setattr(nightly.paths, "BUILD_DIR", str(build))
    monkeypatch.delenv("BUILD_DIR", raising=False)
    if serial:
        (repo / "scripts/gate-serial").write_text("# stress\na\n")
    envs = []
    original_run = nightly.run

    def record(argv, log, env, timeout=None):
        if "scripts/swap-and-test.sh" in [str(a) for a in argv]:
            envs.append((argv[-1], env["SELFTESTS_OUTPUT"]))
        if str(argv[0]) == "scripts/gate-workers.sh":
            calls.append([str(a) for a in argv])
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text("")
            return 0
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", record)
    rc = nightly.main(["--out", str(repo / "report"), "--gate-workers", "3",
                       "--gate-mode", "copy"])
    report = json.loads((repo / "report/summary.json").read_text())
    assert rc == 0 and report["runtime"]["a"]["verdict"] == "PASS"
    assert ["scripts/gate-workers.sh", "3"] in calls
    trees = {build / "gate" / f"w{k}" / c_dir.name for k in (1, 2, 3)}
    assert [w for w, _ in envs] == ["rust", "c"]
    if serial:  # the serial lane runs alone, in the shared tree
        assert {tree for _, tree in envs} == {str(c_dir)}
    else:
        assert all(Path(tree) in trees for _, tree in envs)


@pytest.mark.parametrize("rust_rc", [0, 1])
def test_overlay_mode_never_touches_the_shared_tree(stack, monkeypatch, tmp_path, rust_rc):
    repo, c_dir, calls, _ = stack
    build = tmp_path / "build"
    monkeypatch.setattr(nightly.paths, "BUILD_DIR", str(build))
    monkeypatch.delenv("BUILD_DIR", raising=False)
    runs = []
    original_run = nightly.run

    def overlay(argv, log, env, timeout=None):
        argv = [str(a) for a in argv]
        assert "scripts/swap-and-test.sh" not in argv
        if argv[0] == "scripts/gate-overlay.sh":
            runs.append(argv[1:])
            assert env["SELFTESTS_OUTPUT"] == str(c_dir)
            log.parent.mkdir(parents=True, exist_ok=True)
            if "GATE_PREPARE" in env and not rust_rc:
                # step 1 into a slot; the gate posts it, the worker's guest answers
                log.write_text("[gate-overlay] prepared\n")
                return 0
            log.write_text("Summary: 1/0 PASSED, 0 SKIPPED, 0/0 FAILED\n")
            return rust_rc if argv[-1] == "rust" else 0
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", overlay)
    rc = nightly.main(["--out", str(repo / "report"), "--gate-workers", "2"])
    row = json.loads((repo / "report/summary.json").read_text())["runtime"]["a"]
    workers = {str(build / "gate/w1"), str(build / "gate/w2")}
    # step 1 goes into a slot of a worker dir
    assert runs[0][1:] == ["a", "rust"] and str(Path(runs[0][0]).parent) in workers
    if rust_rc:  # a failing Rust run gets the C oracle, in a fresh layer
        assert rc == 1 and row["verdict"] == "FAIL" and row["c_verdict"] == "PASS"
        assert [r[1:] for r in runs] == [["a", "rust"], ["a", "c"]]
    else:        # a passing one needs no restore at all
        assert rc == 0 and row["verdict"] == "PASS" and row["c_verdict"] == "NOT-RUN"
        assert len(runs) == 1


@pytest.mark.parametrize("allow_tcg", [False, True])
def test_a_guest_without_kvm_is_an_environment_error(stack, monkeypatch, allow_tcg):
    repo, _, _, _ = stack
    if allow_tcg:
        monkeypatch.setenv("QEMU_ALLOW_TCG", "1")
    original_run = nightly.run

    def tcg_guest(argv, log, env, timeout=None):
        rc = original_run(argv, log, env, timeout)
        if "scripts/swap-and-test.sh" in [str(a) for a in argv]:
            log.write_text("[    0.000000] Linux version 7.2.0\n"
                           "smpboot: CPU0: AMD QEMU TCG CPU\n" + log.read_text())
        return rc

    monkeypatch.setattr(nightly, "run", tcg_guest)
    rc = nightly.main(["--out", str(repo / "report")])
    report = json.loads((repo / "report/summary.json").read_text())
    if allow_tcg:
        assert rc == 0 and report["runtime"]["a"]["verdict"] == "PASS"
    else:
        assert rc == 1 and report["status"] == "ERROR"
        assert "without KVM" in report["error"] and "a" not in report["runtime"]


def test_the_serial_lane_runs_in_the_shared_tree_under_overlay_mode(stack, monkeypatch, tmp_path):
    repo, c_dir, _, _ = stack
    monkeypatch.setattr(nightly.paths, "BUILD_DIR", str(tmp_path / "build"))
    monkeypatch.delenv("BUILD_DIR", raising=False)
    (repo / "scripts/gate-serial").write_text("a\n")
    seen = []
    original_run = nightly.run

    def record(argv, log, env, timeout=None):
        argv = [str(a) for a in argv]
        assert argv[0] != "scripts/gate-overlay.sh"
        if "scripts/swap-and-test.sh" in argv:
            seen.append((argv[-1], env["SELFTESTS_OUTPUT"], "GATE_DIR" in env))
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", record)
    rc = nightly.main(["--out", str(repo / "report"), "--gate-workers", "2"])
    assert rc == 0
    assert seen == [("rust", str(c_dir), False), ("c", str(c_dir), False)]


def test_an_idiomatic_variant_is_proved_and_gated_against_its_c_object(stack, monkeypatch):
    repo, c_dir, _, _ = stack
    (repo / "progs/idiomatic").mkdir()
    (repo / "progs/idiomatic/a.rs").write_text("idiomatic rust source")
    (repo / "bld/idiomatic").mkdir()
    variant = repo / "bld/idiomatic/a.bpf.o"
    variant.write_text("idiomatic Rust")
    seen = []
    original_run = nightly.run

    def record(argv, log, env, timeout=None):
        argv = [str(a) for a in argv]
        if "equiv/check.py" in argv:
            seen.append(("check", argv[argv.index("equiv/check.py") + 1:]))
        elif "scripts/swap-and-test.sh" in argv:
            seen.append(("swap", argv[1:], env.get("RUST_OBJ")))
        return original_run(argv, log, env, timeout)

    monkeypatch.setattr(nightly, "run", record)
    rc, report = execute(stack)
    assert rc == 0 and report["names"] == ["a", "idiomatic/a"]
    checks = sorted(args for kind, *args in seen if kind == "check")
    assert checks == [[["a", "--timeout", "30000"]],
                      [["idiomatic/a", "--rust-obj", str(variant),
                        "--c-obj", str(c_dir / "a.bpf.o"), "--timeout", "30000"]]]
    swaps = [args for kind, *args in seen if kind == "swap"]
    assert swaps == [[["a", "rust"], None], [["a", "c"], None],
                     [["a", "rust"], str(variant)], [["a", "c"], None]]
    assert report["runtime"]["idiomatic/a"]["verdict"] == "PASS"
    assert report["proof"]["idiomatic/a"]["r"] == nightly.guard.md5(variant)
    assert report["proof"]["idiomatic/a"]["c"] == report["proof"]["a"]["c"]
    hashes = json.loads((repo / "report/object-hashes.json").read_text())
    assert hashes["idiomatic/a"]["r"] == nightly.guard.md5(variant)
    after = nightly.qemu_gate.parse_baseline((repo / "report/runtime-after.tsv").read_text())
    assert after["idiomatic/a"]["r"] == nightly.guard.md5(variant)
    assert (repo / "report/proof/idiomatic/a.log").is_file()
    assert (repo / "report/runtime/idiomatic/a.log").is_file()
