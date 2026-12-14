"""The agent reporter records each window of unattended runs and reports trouble on one issue."""
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_report as ar  # noqa: E402
import nightly_report as nr  # noqa: E402

STAMP = "20261214T210003Z"
SESSION = "1b2c3d4e-0000-4000-8000-000000000001"
URL = "https://github.com/o/r/pull/120"


class Gh:
    """Stands in for gh, in the shape test_nightly_report.Gh uses: issues in
    REST shape with a "label" key (default `agent-run`), a created issue gets
    the next number from 7 and stays out of the lagging label list, a fetch
    of an unknown number fails like a 404. Every call is recorded."""

    def __init__(self, issues=()):
        self.issues = list(issues)
        self.calls = []
        self.next_number = 7

    def __call__(self, args, input=None):
        body = None
        if "--body-file" in args:
            body = Path(args[args.index("--body-file") + 1]).read_text()
        self.calls.append((list(args), body))
        if args[0] == "api":
            one = re.fullmatch(r"repos/\{owner\}/\{repo\}/issues/(\d+)", args[1])
            if one:
                for i in self.issues:
                    if i["number"] == int(one.group(1)):
                        return json.dumps(dict(number=i["number"], body=i.get("body"),
                                               state=i.get("state", "open"),
                                               labels=[{"name": i.get("label", ar.LABEL)}]))
                raise RuntimeError(f"gh {' '.join(args)}: exit 1: HTTP 404: Not Found")
            label = re.search(r"labels=([^&]+)", args[1]).group(1)
            return json.dumps([dict(number=i["number"], body=i.get("body"))
                               for i in self.issues
                               if i.get("label", ar.LABEL) == label
                               and i.get("state", "open") == "open"
                               and i.get("listed", True)])
        if args[:2] == ["issue", "create"]:
            number, self.next_number = self.next_number, self.next_number + 1
            self.issues.append(dict(number=number, label=args[args.index("--label") + 1],
                                    body=body, listed=False))
            return f"https://github.com/o/r/issues/{number}\n"
        return ""

    def writes(self):
        return [(a, b) for a, b in self.calls if a[0] != "api"]


def init(**over):
    event = dict(type="system", subtype="init", model="claude-fable", session_id=SESSION,
                 tools=["Bash", "Read", "Task"], agents=["translator", "toolsmith",
                                                         "investigator", "planner"])
    event.update(over)
    return event


def result(**over):
    event = dict(type="result", subtype="success", is_error=False, duration_ms=5_430_000,
                 num_turns=57, result=f"OUTCOME: pr {URL}\nTranslated foo.\nAccept exit 0.",
                 total_cost_usd=12.3456, session_id=SESSION,
                 usage=dict(input_tokens=1, output_tokens=2),
                 modelUsage={"claude-fable": dict(inputTokens=100, outputTokens=2000,
                                                  cacheReadInputTokens=1_000_000,
                                                  cacheCreationInputTokens=50_000,
                                                  costUSD=10.0),
                             "claude-opus": dict(inputTokens=10, outputTokens=300,
                                                 cacheReadInputTokens=200_000,
                                                 cacheCreationInputTokens=0, costUSD=2.3)},
                 permission_denials=[])
    event.update(over)
    return event


def no_result_key(**over):
    event = result(**over)
    del event["result"]
    return event


def window(repo, name=STAMP):
    run_dir = repo / "agent" / name
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def item(run_dir, n, *events, meta="exit=0\ncandidates=20 21 37\n"):
    """Item N of RUN_DIR: the stream EVENTS (None: no stream file) and META
    (None: no meta file)."""
    if events != (None,):
        lines = [e if isinstance(e, str) else json.dumps(e) for e in events]
        (run_dir / f"{n}.jsonl").write_text("".join(line + "\n" for line in lines))
    if meta is not None:
        (run_dir / f"{n}.meta").write_text(meta)
    return run_dir / f"{n}.jsonl"


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    def run(argv, issues=(), fake=None, code=0):
        fake = fake or Gh(issues)
        monkeypatch.setattr(nr, "gh", fake)
        assert ar.main([*[str(a) for a in argv], "--repo-dir", str(tmp_path)]) == code
        run.out = capsys.readouterr()
        return fake
    run.repo = tmp_path
    run.runs = tmp_path / "agent" / "runs.tsv"
    run.state = tmp_path / "agent" / "issues.json"
    return run


def rows(env):
    lines = env.runs.read_text().splitlines()
    assert lines[0].split("\t") == ar.HEADER
    return [dict(zip(ar.HEADER, line.split("\t"))) for line in lines[1:]]


def roadmap(fake):
    [(args, body)] = [(a, b) for a, b in fake.writes() if a[:3] == ["issue", "comment", "31"]]
    return body


def item_line(env, argv):
    env(["--item", *argv])
    assert env.out.err == ""
    return env.out.out


# --item: one line for the runner's loop, nothing written.
def test_item_line_for_a_pull_request(env):
    stream = item(window(env.repo), 1, init(), result())
    assert item_line(env, [stream]) == \
        "cost=12.3456 minutes=90.5 trouble=0 outcome=pr issue=-\n"
    assert not env.runs.exists() and not env.state.exists()


@pytest.mark.parametrize("message,kind,issue", [
    ("OUTCOME: parked #37\nneeds a protected file", "parked", "37"),
    ("OUTCOME: commented #101", "commented", "101"),
    ("OUTCOME: nothing", "nothing", "-")])
def test_item_line_for_each_outcome(env, message, kind, issue):
    stream = item(window(env.repo), 1, init(), result(result=message, total_cost_usd=0.5,
                                                      duration_ms=60_000))
    assert item_line(env, [stream]) == \
        f"cost=0.5000 minutes=1.0 trouble=0 outcome={kind} issue={issue}\n"


def test_item_line_without_outcome_is_trouble(env):
    stream = item(window(env.repo), 1, init(), result(result="done, I think"))
    assert item_line(env, [stream]).endswith("trouble=1 outcome=none issue=-\n")


def test_item_reads_meta_unless_told(env):
    run_dir = window(env.repo)
    stream = item(run_dir, 2, init(), result(), meta="exit=124\n")
    assert "trouble=1" in item_line(env, [stream])
    assert "trouble=0" in item_line(env, [stream, "--exit", "0"])
    (run_dir / "2.meta").write_text("exit=0\ncleanup=WIP commit on auto/37-x\n")
    assert "trouble=1" in item_line(env, [stream])
    assert "trouble=0" in item_line(env, [stream, "--cleanup", ""])
    (run_dir / "2.meta").unlink()
    assert "trouble=1" in item_line(env, [stream])
    assert "trouble=0" in item_line(env, [stream, "--exit", "0"])


def test_item_missing_stream_is_trouble_not_an_error(env):
    stream = window(env.repo) / "3.jsonl"
    assert item_line(env, [stream, "--exit", "0"]) == \
        "cost=0.0000 minutes=0.0 trouble=1 outcome=none issue=-\n"


def test_meta_parsing(tmp_path):
    meta = tmp_path / "1.meta"
    meta.write_text("exit=0\ncandidates=20 21 37\ncleanup=a=b, c \nnoise\n=x\nfuture=1\n")
    assert ar.read_meta(meta) == {"exit": "0", "candidates": "20 21 37",
                                  "cleanup": "a=b, c ", "future": "1"}
    assert ar.read_meta(tmp_path / "absent.meta") is None
    item = ar.Item(tmp_path / "1.jsonl")
    assert (item.exit, item.candidates, item.cleanup) == (0, "20 21 37", "a=b, c")
    meta.write_text("exit=lots\n")
    assert ar.Item(tmp_path / "1.jsonl").exit is None


# A window: several items, one #31 comment.
def mixed_window(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(duration_ms=186_000, total_cost_usd=1.52, num_turns=41))
    item(run_dir, 2, init(), result(result="OUTCOME: parked #37\nneeds a protected file",
                                    duration_ms=120_000, total_cost_usd=0.75, num_turns=12),
         meta="exit=0\ncandidates=21 37\n")
    capped = no_result_key(subtype="error_max_budget_usd", is_error=True,
                           errors=["Reached maximum budget ($5)"], total_cost_usd=5.08,
                           duration_ms=600_000, num_turns=80)
    item(run_dir, 3, init(), capped, meta="exit=1\ncandidates=21\n")
    return run_dir


def test_window_with_mixed_outcomes(env):
    fake = env([mixed_window(env), "--stop", "trouble in item 3"])
    (create, issue_body), (comment, note), (post, body) = fake.writes()
    assert create == ["issue", "create", "--label", "agent-run", "--label", "needs-user",
                      "--title", "Agent run: needs a look", "--body-file", create[-1]]
    assert issue_body == ar.ISSUE_BODY
    assert comment[:3] == ["issue", "comment", "7"] and post[:3] == ["issue", "comment", "31"]
    assert note.startswith("**Agent window 2026-12-14 21:00 UTC, item 3** needs a look\n")
    assert "- exit 1\n" in note
    assert "- result `error_max_budget_usd`, is_error yes: Reached maximum budget ($5)\n" in note
    assert "- no OUTCOME line in the last message\n" in note
    assert f"- stream: `agent/{STAMP}/3.jsonl`" in note
    assert f"`claude --resume {SESSION}`" in note and "- candidates offered: 21\n" in note
    assert body.startswith("**Agent window 2026-12-14 21:00 UTC** (unattended): "
                           "3 items, 15.1 min, $7.35\n\n"
                           "| # | outcome | min | turns | spend | refused | end |\n"
                           "|---|---|---|---|---|---|---|\n"
                           f"| 1 | pr {URL} | 3.1 | 41 | $1.52 | 0 | success |\n"
                           "| 2 | parked #37 | 2.0 | 12 | $0.75 | 0 | success |\n"
                           "| 3 | none | 10.0 | 80 | $5.08 | 0 | error_max_budget_usd |\n\n")
    assert "- stopped because: trouble in item 3\n" in body
    assert ("- tokens: claude-fable 3,150,300 in / 6,000 out; "
            "claude-opus 600,030 in / 900 out\n") in body
    assert "- candidates offered to item 1: 20 21 37\n" in body
    assert "\n\n**1.** Translated foo.\nAccept exit 0.\n\n**2.** needs a protected file\n" in body
    assert "**3.**" not in body and "note:" not in body
    assert body.endswith("\n\nNeeds a look: #7\n")
    assert [r["stamp"] for r in rows(env)] == [f"{STAMP}/1", f"{STAMP}/2", f"{STAMP}/3"]
    assert [r["outcome"] for r in rows(env)] == [f"pr {URL}", "parked #37", "none"]
    assert rows(env)[2] == dict(stamp=f"{STAMP}/3", outcome="none", exit="1",
                                subtype="error_max_budget_usd", minutes="10.0",
                                cost_usd="5.0800", input_tokens="1250110", output_tokens="2300",
                                turns="80", denials="0", session_id=SESSION)
    assert json.loads(env.state.read_text()) == {"agent-run": 7}
    assert env.out.out == (f"agent-report: window {STAMP}: 3 items; posted on #31; "
                           "trouble (item 3) on #7\n")


def test_clean_window_posts_only_on_roadmap(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result())
    item(run_dir, 2, init(), result(result="OUTCOME: nothing"))
    fake = env([run_dir])
    [(args, body)] = fake.writes()
    assert args[:3] == ["issue", "comment", "31"]
    assert "(unattended): 2 items, 181.0 min, $24.69\n" in body
    assert "- stopped because: not stated\n" in body and "Needs a look" not in body
    assert "| 2 | nothing |" in body and "**2.**" not in body
    assert not env.state.exists()


def test_items_in_numeric_order_and_meta_without_stream(env):
    run_dir = window(env.repo)
    for n in [10, 2, 1]:
        item(run_dir, n, init(), result(result=f"OUTCOME: commented #{n}"))
    item(run_dir, 11, None, meta="exit=137\ncandidates=21\n")
    (run_dir / "notes.txt").write_text("x")
    (run_dir / "x.jsonl").write_text("{}")
    fake = env([run_dir])
    body = roadmap(fake)
    order = re.findall(r"^\| (\d+) \|", body, re.M)
    assert order == ["1", "2", "10", "11"]
    assert "| 11 | none | ? | ? | ? | 0 | timed out |" in body
    [(_, note)] = [(a, b) for a, b in fake.writes() if a[:3] == ["issue", "comment", "7"]]
    assert "item 11** needs a look" in note
    assert "- no stream\n" in note and "- exit 137, timed out\n" in note
    assert "no result line" not in note and "- session: none in the stream" in note
    assert [r["stamp"] for r in rows(env)] == [f"{STAMP}/{n}" for n in [1, 2, 10, 11]]


def test_missing_meta_is_trouble(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(), meta=None)
    fake = env([run_dir])
    [(_, note)] = [(a, b) for a, b in fake.writes() if a[:3] == ["issue", "comment", "7"]]
    assert "- no meta, exit unknown\n" in note
    assert "- candidates offered to item 1: (not given)\n" in roadmap(fake)
    assert rows(env)[0]["exit"] == ""


def test_denial_is_trouble(env):
    denial = dict(tool_name="Bash", tool_use_id="t1",
                  tool_input=dict(command="git push origin main " + "x" * 300))
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(permission_denials=[denial] * 12))
    fake = env([run_dir], issues=[dict(number=50, body="old")])
    (comment, note), (_, body) = fake.writes()
    assert comment[:3] == ["issue", "comment", "50"]
    assert "- 12 refused action(s):\n  - `Bash`: `{\"command\": \"git push origin main xxx" in note
    assert note.count("  - `Bash`:") == 10 and "  - … and 2 more" in note
    line = next(x for x in note.splitlines() if x.startswith("  - `Bash`"))
    assert len(line) < 230 and line.endswith("…`")
    assert f"| 1 | pr {URL} | 90.5 | 57 | $12.35 | 12 | success |" in body
    assert body.endswith("Needs a look: #50\n")
    assert rows(env)[0]["denials"] == "12"


@pytest.mark.parametrize("code", [124, 137])
def test_killed_item_without_result_is_trouble(env, code):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), {"type": "assistant"}, meta=f"exit={code}\n")
    fake = env([run_dir])
    (_, _), (_, note), (_, body) = fake.writes()
    assert f"- exit {code}, timed out\n" in note
    assert "- no result line in the stream (the run was killed or crashed)\n" in note
    assert "no OUTCOME line" not in note and f"claude --resume {SESSION}" in note
    assert "| 1 | none | ? | ? | ? | 0 | timed out |" in body
    assert "(unattended): 1 item, 0.0 min, $0.00\n" in body
    assert "- tokens: no token counts\n" in body
    row = rows(env)[0]
    assert row["outcome"] == "none" and row["exit"] == str(code)
    assert [row[k] for k in ["subtype", "minutes", "cost_usd", "turns", "denials"]] == [""] * 5


def test_end_column():
    def end(exit_code, res, stream=True):
        item = ar.Item.__new__(ar.Item)
        item.exit, item.result = exit_code, res
        item.subtype = (res or {}).get("subtype")
        item.stream_error = None if stream else "no stream"
        return item.end()
    assert end(0, result()) == "success"
    assert end(2, result()) == "exit 2"
    assert end(1, result(subtype="error_max_turns")) == "error_max_turns"
    assert end(124, result()) == "timed out"
    assert end(0, None) == "no result"
    assert end(None, None, stream=False) == "no stream"


def test_missing_agent_type_is_trouble(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(agents=["toolsmith", {"name": "investigator"}]), result())
    fake = env([run_dir])
    assert "- init does not offer the agent type(s) translator\n" in fake.writes()[1][1]


def test_init_without_agents_is_one_note_not_trouble(env):
    event = init()
    del event["agents"]
    run_dir = window(env.repo)
    item(run_dir, 1, event, result())
    item(run_dir, 2, event, result())
    fake = env([run_dir])
    [(args, body)] = fake.writes()
    assert body.count("- note: init does not list agents (item 1, 2)\n") == 1
    assert "Needs a look" not in body


def test_cleanup_is_trouble(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(),
         meta="exit=0\ncleanup=committed WIP on auto/37-foo, back to main\n")
    fake = env([run_dir])
    note = fake.writes()[1][1]
    assert "- the runner had to clean up: committed WIP on auto/37-foo, back to main\n" in note


def test_result_without_outcome_line_is_trouble(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(result="I translated foo.\nOUTCOME: pr x"))
    fake = env([run_dir])
    assert "- no OUTCOME line in the last message\n" in fake.writes()[1][1]
    body = roadmap(fake)
    assert "| 1 | none |" in body and "\n**1.** I translated foo.\nOUTCOME: pr x\n" in body
    for bad in ["OUTCOME: merged #3", "OUTCOME: parked 37", "OUTCOME: pr", "outcome: nothing"]:
        assert ar.outcome_of(dict(result=bad))[0] == "none"
    assert ar.outcome_of(dict(result="OUTCOME: nothing"))[0] == "nothing"


def test_summary_lines_are_capped(env):
    run_dir = window(env.repo)
    message = "OUTCOME: commented #101\n" + "\n".join(f"line {i}" for i in range(9))
    item(run_dir, 1, init(), result(result=message))
    body = roadmap(env([run_dir]))
    assert "line 5\n" in body and "line 6" not in body and "… and 3 more lines" in body


def test_empty_or_unreadable_window_exits_1(env):
    run_dir = window(env.repo)
    (run_dir / "notes.txt").write_text("x")
    fake = env([run_dir], code=1)
    assert fake.calls == [] and "no items" in env.out.err
    fake = env([env.repo / "agent" / "absent"], code=1)
    assert fake.calls == [] and "cannot read" in env.out.err
    assert not env.runs.exists()


def test_skipped_records_a_row_and_posts_nothing(env):
    fake = env(["--skipped", "nightly\tlock   held"])
    assert fake.calls == []
    [row] = rows(env)
    assert re.fullmatch(r"\d{8}T\d{6}Z", row["stamp"])
    assert row["outcome"] == "skipped: nightly lock held"
    assert all(row[k] == "" for k in ar.HEADER[2:])
    env(["--skipped", "queue empty"])
    assert [r["outcome"] for r in rows(env)] == ["skipped: nightly lock held",
                                                 "skipped: queue empty"]


def test_dry_run_writes_nothing(env):
    run_dir = mixed_window(env)
    fake = env([run_dir, "--dry-run"])
    assert fake.writes() == []
    out = env.out.out
    assert f"would append to {env.runs}: {STAMP}/1\tpr {URL}\t0\tsuccess" in out
    assert f"would append to {env.runs}: {STAMP}/3\tnone\t1\terror_max_budget_usd" in out
    assert "would run: gh issue create --label agent-run --label needs-user" in out
    assert "would run: gh issue comment '<new>'" in out
    assert "would run: gh issue comment 31" in out
    assert "    Needs a look: #<new agent-run issue>" in out
    assert out.rstrip().endswith("trouble (item 3) on #<new agent-run issue>")
    fake = env(["--skipped", "r", "--dry-run"])
    assert fake.calls == [] and "would append to" in env.out.out
    env.state.write_text(json.dumps({"agent-run": 3}))
    fake = env([run_dir, "--dry-run"], issues=[dict(number=3, body="", state="closed")])
    assert fake.writes() == []
    assert json.loads(env.state.read_text()) == {"agent-run": 3}
    assert not env.runs.exists()
    assert sorted(p.name for p in (env.repo / "agent").iterdir()) == [STAMP, "issues.json"]


def test_trouble_issue_is_created_once_and_reused(env):
    first = window(env.repo, "20261214T090001Z")
    item(first, 1, init(), result(result="no outcome"))
    item(first, 2, init(), result(), meta="exit=0\ncleanup=dirty tree\n")
    fake = env([first])
    assert [a[:3] for a, _ in fake.writes()] == [["issue", "create", "--label"],
                                                 ["issue", "comment", "7"],
                                                 ["issue", "comment", "7"],
                                                 ["issue", "comment", "31"]]
    second = window(env.repo, "20261214T130001Z")
    item(second, 1, init(), meta="exit=137\n")
    done = len(fake.calls)
    env([second], fake=fake)
    later = fake.calls[done:]
    assert later[0][0] == ["api", "repos/{owner}/{repo}/issues/7"]
    assert [a[:3] for a, _ in later if a[0] != "api"] == [["issue", "comment", "7"],
                                                          ["issue", "comment", "31"]]
    assert later[-1][1].endswith("Needs a look: #7\n")
    assert "**Agent window 2026-12-14 13:00 UTC, item 1** needs a look" in later[-2][1]
    assert [r["stamp"] for r in rows(env)] == ["20261214T090001Z/1", "20261214T090001Z/2",
                                               "20261214T130001Z/1"]


def test_closed_trouble_issue_is_replaced(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(), meta="exit=2\n")
    env.state.write_text(json.dumps({"agent-run": 3}))
    fake = env([run_dir], issues=[dict(number=3, body="", state="closed")])
    assert fake.writes()[0][0][:2] == ["issue", "create"]
    assert json.loads(env.state.read_text()) == {"agent-run": 7}


def test_garbage_lines_are_skipped(env):
    run_dir = window(env.repo)
    stream = item(run_dir, 1, "not json at all", "{broken", "[1, 2]", '"text"', "",
                  init(), "\x00\x01 binary", json.dumps(result())[:40],
                  result(result="OUTCOME: nothing\nqueue had nothing doable"))
    with stream.open("ab") as f:
        f.write(b"\xff\xfe trailing bytes\n")
    fake = env([run_dir])
    [(args, body)] = fake.writes()
    assert "| 1 | nothing |" in body and "\n**1.** queue had nothing doable\n" in body


def test_first_init_and_last_result_count(env):
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result(subtype="error_during_execution"), init(agents=[]),
         result(result="OUTCOME: nothing"))
    fake = env([run_dir])
    [(args, body)] = fake.writes()
    assert "| 1 | nothing |" in body


def test_without_model_usage_the_usage_counts(env):
    plain = result(usage=dict(input_tokens=5, cache_read_input_tokens=10,
                              cache_creation_input_tokens=20, output_tokens=7))
    del plain["modelUsage"]
    run_dir = window(env.repo)
    item(run_dir, 1, init(), plain)
    assert "- tokens: (all models) 35 in / 7 out\n" in roadmap(env([run_dir]))


def test_missing_init_is_noted(env):
    run_dir = window(env.repo)
    item(run_dir, 1, result())
    body = roadmap(env([run_dir]))
    assert "- note: no init line in the stream (item 1)\n" in body and "Needs a look" not in body


def test_gh_failure_exits_1_after_the_rows(env, monkeypatch, capsys):
    def broken(args, input=None):
        raise RuntimeError("gh issue comment 31: exit 1: HTTP 502")
    monkeypatch.setattr(nr, "gh", broken)
    run_dir = window(env.repo)
    item(run_dir, 1, init(), result())
    assert ar.main([str(run_dir), "--repo-dir", str(env.repo)]) == 1
    assert "HTTP 502" in capsys.readouterr().err
    assert len(rows(env)) == 1


@pytest.mark.parametrize("argv", [["--exit", "0"], ["--cleanup", "x"],
                                  ["--item", "s.jsonl", "--stop", "x"],
                                  ["--skipped", "r", "--exit", "0"]])
def test_options_belong_to_their_form(env, capsys, argv):
    run_dir = window(env.repo)
    extra = [] if "--item" in argv or "--skipped" in argv else [str(run_dir)]
    with pytest.raises(SystemExit) as exc:
        ar.main([*extra, *argv, "--repo-dir", str(env.repo)])
    assert exc.value.code == 2 and re.search(r"go(es)? with", capsys.readouterr().err)
