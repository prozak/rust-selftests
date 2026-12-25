#!/usr/bin/env python3
"""PreToolUse guard for rust-selftests (Edit|Write|NotebookEdit|Bash).

Turns the prose safety rules of CLAUDE.md ("Standing constraints") into a
mechanism.  Installed as REPO/.claude/hooks/guard.py; REPO is two directories
above this file's real path, or $GUARD_HOOK_REPO.

Protected files: REPO/scripts/protected-files, one glob per line relative to
REPO ('#' comments, '**' crosses directories, a trailing '/' or a pattern
naming a directory protects everything below it).  Missing file = empty list.

A "heavy run" is a live process (not this hook or one of its ancestors) whose
/proc/<pid>/cmdline contains one of HEAVY_MARKERS and that belongs to REPO:
its working directory is REPO or below it, or the word of its command line
naming the marker resolves, relative to that directory, below REPO.

Never bricks a session: any internal error -> exit 0, nothing on stdout, one
line on stderr.  Standard library only, no subprocesses.
"""

import json
import os
import re
import sys

HEAVY_MARKERS = (
    "scripts/gate.py",
    "equiv/guard.py",
    "ci_nightly.py",
    "swap-and-test.sh",
    "equiv/sweep.sh",
    "gate-bench-run",
)
GATE_SCRIPTS = ("scripts/gate.py", "ci_nightly.py", "swap-and-test.sh",
                "gate-bench-run")
PROVER_SCRIPTS = ("equiv/guard.py", "equiv/sweep.sh")
GATE_MAKE_TARGETS = ("ci-nightly", "ci-local")      # plus test-*
RELEVANT_TEXT = HEAVY_MARKERS + ("make ci-nightly", "make ci-local",
                                 "make test-")

# Files that are part of a running gate's / prover's hash (CLAUDE.md
# "Standing constraints"); equiv/**/*.py is added by pattern below.
GATE_ENV_FILES = (
    "scripts/swap-and-test.sh", "scripts/affected_tests.py",
    "scripts/qemu-test-progs", "scripts/gate-overlay.sh",
    "scripts/gate-record-filter", "scripts/gate-guest-loop",
    "scripts/known-bad-tests", "scripts/gate-serial",
    "scripts/extra-consumers", "equiv/waivers.tsv",
)

MSG_HEAVY_EDIT = ("A gate or prover run is in progress and {rel} is part of "
                  "its hash, so changing it now would invalidate that run. "
                  "Wait for the run to finish, then retry.")
MSG_PROTECTED = ("{rel} is a protected file: changes need the maintainer's "
                 "approval. If you are running unattended, stop and report "
                 "the change you want instead of making it.")
MSG_PKILL = ("`pkill -f` and `killall` match by name and can kill the calling "
             "shell or another agent's run (rust-selftests CLAUDE.md). Stop "
             "only your own process by its id (`kill <pid>`).")
MSG_HEAVY_START = ("A gate or prover run is already in progress and only one "
                   "heavy run may go at a time. Wait for it to finish before "
                   "starting {what}.")
MSG_STASH = ("Bare `git stash` is forbidden in this repo (standing rule): "
             "commit locally instead. `git stash list` and `git stash show` "
             "are allowed.")

# ---------------------------------------------------------------- processes

def list_processes():
    """Yield (pid, cmdline, cwd) for every readable /proc entry; cwd is None
    when /proc/<pid>/cwd cannot be read (another user's process, or one gone
    meanwhile).  Tests replace this function."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % name, "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if not raw:
            continue
        try:
            cwd = os.readlink("/proc/%s/cwd" % name)
        except OSError:
            cwd = None
        yield int(name), raw.replace(b"\0", b" ").decode("utf-8", "replace"), cwd


def under(path, root):
    return path == root or path.startswith(root + os.sep)


def ours(cmd, cwd, repo):
    """A heavy run's command line CMD, started in CWD, belongs to the
    checkout at REPO: its cwd is REPO or below it, or a word of CMD naming a
    marker, taken relative to CWD, resolves below REPO (a script started by
    its path from elsewhere).  scripts/agent-run.sh's ours_running() makes
    the same test.  Without a readable cwd it is not ours."""
    if cwd is None:
        return False
    if under(cwd, repo):
        return True
    return any(under(os.path.realpath(os.path.join(cwd, tok)), repo)
               for tok in cmd.split() if any(m in tok for m in HEAVY_MARKERS))


def heavy_runs(repo=None):
    """Command lines of the live heavy runs of the checkout at REPO (default
    repo_root()); empty list if none."""
    repo = repo or repo_root()
    skip = self_and_ancestors()
    return [cmd for pid, cmd, cwd in list_processes()
            if pid not in skip and any(m in cmd for m in HEAVY_MARKERS)
            and ours(cmd, cwd, repo)]


def self_and_ancestors():
    pids = set()
    pid = os.getpid()
    while pid > 1 and pid not in pids:
        pids.add(pid)
        try:
            with open("/proc/%d/stat" % pid) as f:
                stat = f.read()
            pid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return pids


# ---------------------------------------------------------------- paths

def repo_root():
    env = os.environ.get("GUARD_HOOK_REPO")
    if env:
        return os.path.realpath(env)
    here = os.path.realpath(__file__)
    return os.path.dirname(os.path.dirname(os.path.dirname(here)))


def glob_to_regex(pat):
    out, i, n = [], 0, len(pat)
    while i < n:
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[" and "]" in pat[i + 2:]:
            j = pat.index("]", i + 2)
            body = pat[i + 1:j]
            if body.startswith("!"):
                body = "^" + body[1:]
            out.append("[" + body.replace("\\", "\\\\") + "]")
            i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def literal_prefix(pat):
    parts = []
    for seg in pat.split("/"):
        if any(c in seg for c in "*?["):
            break
        parts.append(seg)
    return "/".join(parts)


class Globs:
    def __init__(self, patterns):
        self.patterns = [p for p in patterns if p]
        self.regexes = [glob_to_regex(p) for p in self.patterns]

    def match(self, rel):
        """rel or one of its parent directories matches a pattern."""
        parts = rel.split("/")
        cands = ["/".join(parts[:k]) for k in range(len(parts), 0, -1)]
        return any(r.match(c) for r in self.regexes for c in cands)

    def under(self, rel_dir):
        """Some pattern may match a file below directory rel_dir."""
        for p in self.patterns:
            lp = literal_prefix(p)
            if (rel_dir == "" or lp == rel_dir or lp.startswith(rel_dir + "/")
                    or rel_dir.startswith(lp + "/") or lp == ""):
                return True
        return False


def load_protected(repo):
    path = os.path.join(repo, "scripts", "protected-files")
    try:
        f = open(path, encoding="utf-8")
    except FileNotFoundError:
        return Globs([])
    with f:
        pats = []
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            while line.startswith("./"):
                line = line[2:]
            line = line.lstrip("/")
            if line.endswith("/"):
                line += "**"
            pats.append(line)
    return Globs(pats)


HEAVY_SENSITIVE = Globs(list(GATE_ENV_FILES) + ["equiv/**/*.py"])


class Ctx:
    def __init__(self, repo):
        self.repo = repo
        self.protected = load_protected(repo)
        self._heavy = None

    def heavy(self):
        if self._heavy is None:
            self._heavy = heavy_runs()
        return self._heavy

    def rel(self, path):
        """Path relative to REPO ('' for REPO itself) or None if outside."""
        rp = os.path.realpath(path)
        if rp == self.repo:
            return ""
        if rp.startswith(self.repo + os.sep):
            return rp[len(self.repo) + 1:]
        return None

    def classify(self, rel):
        return self.protected.match(rel), HEAVY_SENSITIVE.match(rel)

    def classify_dir(self, rel):
        return self.protected.under(rel), HEAVY_SENSITIVE.under(rel)


def expand(tok, cwd):
    tok = (tok.replace("${HOME}", "$HOME").replace("${PWD}", "$PWD"))
    home = os.environ.get("HOME", "")
    if tok == "~" or tok.startswith("~/"):
        tok = home + tok[1:]
    tok = tok.replace("$HOME", home).replace("$PWD", cwd)
    return os.path.normpath(os.path.join(cwd, tok))


# ---------------------------------------------------------------- results

class Decision:
    def __init__(self):
        self.deny = []
        self.ask = []

    def add(self, kind, reason):
        lst = self.deny if kind == "deny" else self.ask
        if reason not in lst:
            lst.append(reason)

    def result(self):
        if self.deny:
            return "deny", " ".join(self.deny[:2])
        if self.ask:
            return "ask", " ".join(self.ask[:2])
        return None


# ---------------------------------------------------------------- Edit/Write

def decide_edit(ctx, tool_input, cwd):
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not isinstance(path, str) or not path:
        return None
    rel = ctx.rel(os.path.join(cwd, os.path.expanduser(path)))
    if rel is None or rel == "":
        return None                                          # rule 1
    d = Decision()
    note_write(ctx, d, rel, *ctx.classify(rel))
    return d.result()


def note_write(ctx, d, rel, protected, sensitive):
    if (protected or sensitive) and ctx.heavy():
        d.add("deny", MSG_HEAVY_EDIT.format(rel=rel))        # rule 2
    elif protected:
        d.add("ask", MSG_PROTECTED.format(rel=rel))          # rule 3


# ---------------------------------------------------------------- Bash

HEREDOC = re.compile(r"(?<!<)<<(-?)(?!<)\s*(['\"]?)([A-Za-z_][\w.-]*)\2")


def strip_heredocs(text):
    """Line-based heredoc removal, used only by the fallback."""
    out, pending = [], []
    for line in text.split("\n"):
        if pending:
            strip_tabs, delim = pending[0]
            if (line.lstrip("\t") if strip_tabs else line) == delim:
                pending.pop(0)
            continue
        out.append(line)
        for m in HEREDOC.finditer(line):
            pending.append((m.group(1) == "-", m.group(3)))
    return "\n".join(out)


class Word(str):
    """A shell word with quotes removed.  `subs` holds the bodies of the
    command substitutions bash would run while expanding it ($(...), `...`,
    <(...)), never text from single quotes, escapes, heredocs or comments."""
    subs = ()


class Op(str):
    """An unquoted control or redirection operator, or a newline."""


OPS = ("<<<", "<<-", "&>>", ";;&", "<<", ">>", "&&", "||", ";;", ";&", "|&",
       "<&", ">&", "<>", ">|", "&>", ";", "&", "|", "(", ")", "<", ">")
META = set("();<>|& \t\r\n")


class Lexer:
    """Small bash lexer: quotes, escapes, comments, heredoc bodies and
    command substitutions.  Raises ValueError on unterminated constructs."""

    def __init__(self, text):
        self.s, self.n = text, len(text)

    def tokens(self, i=0, until_paren=False):
        """Lex from i.  With until_paren, stop after the `)` closing a
        $( / <( opened just before i and return (tokens, index after it)."""
        s, n = self.s, self.n
        toks, depth, pending, delim_op = [], 0, [], None
        while i < n:
            c = s[i]
            if c in " \t\r":
                i += 1
            elif c == "\\" and s.startswith("\n", i + 1):
                i += 2
            elif c == "\n":
                toks.append(Op("\n"))
                i = self.skip_heredocs(i + 1, pending)
                pending = []
            elif c == "#":
                while i < n and s[i] != "\n":
                    i += 1
            elif c in "<>" and s.startswith("(", i + 1):
                body, i = self.subst(i + 2)
                w = Word(s[i - len(body) - 3:i])
                w.subs = (body,)
                toks.append(w)
            elif c in "();<>|&":
                op = next(o for o in OPS if s.startswith(o, i))
                i += len(op)
                if op == "(":
                    depth += 1
                elif op == ")":
                    if until_paren and depth == 0:
                        return toks, i
                    depth -= 1
                if op in ("<<", "<<-"):
                    delim_op = op
                toks.append(Op(op))
            else:
                w, i = self.word(i)
                if delim_op:
                    pending.append((delim_op == "<<-", str(w)))
                    delim_op = None
                toks.append(w)
        if until_paren:
            raise ValueError("unterminated $(")
        return toks, i

    def skip_heredocs(self, i, pending):
        s, n = self.s, self.n
        for strip_tabs, delim in pending:
            while i < n:
                e = s.find("\n", i)
                e = n if e < 0 else e
                line, i = s[i:e], e + 1
                if (line.lstrip("\t") if strip_tabs else line) == delim:
                    break
        return min(i, n)

    def subst(self, i):
        """Body of $( ... ) starting at i, and the index after its `)`."""
        _, end = self.tokens(i, until_paren=True)
        return self.s[i:end - 1], end

    def backtick(self, i, in_dq):
        s, n, buf = self.s, self.n, []
        esc = "`\\$\"" if in_dq else "`\\$"
        while i < n:
            c = s[i]
            if c == "\\" and i + 1 < n and s[i + 1] in esc:
                buf.append(s[i + 1])
                i += 2
            elif c == "`":
                return "".join(buf), i + 1
            else:
                buf.append(c)
                i += 1
        raise ValueError("unterminated `")

    def brace(self, i):
        """Index after the `}` closing a ${ opened just before i."""
        s, n, depth = self.s, self.n, 1
        while i < n:
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
            elif c == '"':
                _, i = self.dquote(i + 1, [], [])
                continue
            i += 1
        raise ValueError("unterminated ${")

    def dquote(self, i, buf, subs):
        s, n = self.s, self.n
        while i < n:
            c = s[i]
            if c == '"':
                return buf, i + 1
            if c == "\\" and i + 1 < n:
                if s[i + 1] in '$`"\\\n':
                    if s[i + 1] != "\n":
                        buf.append(s[i + 1])
                else:
                    buf.append(s[i:i + 2])
                i += 2
            elif s.startswith("$(", i):
                body, j = self.subst(i + 2)
                subs.append(body)
                buf.append(s[i:j])
                i = j
            elif s.startswith("${", i):
                j = self.brace(i + 2)
                buf.append(s[i:j])
                i = j
            elif c == "`":
                body, j = self.backtick(i + 1, True)
                subs.append(body)
                buf.append(s[i:j])
                i = j
            else:
                buf.append(c)
                i += 1
        raise ValueError('unterminated "')

    def word(self, i):
        s, n, buf, subs = self.s, self.n, [], []
        while i < n and s[i] not in META:
            c = s[i]
            if c == "\\":
                if s.startswith("\n", i + 1):
                    i += 2
                    continue
                buf.append(s[i + 1:i + 2])
                i += 2
            elif c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ValueError("unterminated '")
                buf.append(s[i + 1:j])
                i = j + 1
            elif s.startswith("$'", i):
                j = i + 2
                while j < n and s[j] != "'":
                    j += 2 if s[j] == "\\" else 1
                if j >= n:
                    raise ValueError("unterminated $'")
                buf.append(s[i + 2:j])
                i = j + 1
            elif c == '"' or s.startswith('$"', i):
                _, i = self.dquote(i + (1 if c == '"' else 2), buf, subs)
            elif s.startswith("$(", i):
                body, j = self.subst(i + 2)
                subs.append(body)
                buf.append(s[i:j])
                i = j
            elif s.startswith("${", i):
                j = self.brace(i + 2)
                buf.append(s[i:j])
                i = j
            elif c == "`":
                body, j = self.backtick(i + 1, False)
                subs.append(body)
                buf.append(s[i:j])
                i = j
            else:
                buf.append(c)
                i += 1
        w = Word("".join(buf))
        w.subs = tuple(subs)
        return w, i


def tokenize(text):
    return Lexer(text).tokens()[0]


def is_op(tok):
    return isinstance(tok, Op)


def segments(tokens):
    """Split into simple commands: (words, write_targets, redirect_operands)."""
    seg, redir, operands, i, n = [], [], [], 0, len(tokens)
    while i < n:
        t = tokens[i]
        if is_op(t):
            if ">" in t or "<" in t:
                if seg and seg[-1].isdigit():
                    seg.pop()                   # the fd of `2>/dev/null`
                nxt = tokens[i + 1] if i + 1 < n else ""
                if nxt and not is_op(nxt):
                    operands.append(nxt)
                    fd_dup = t.endswith("&") and (nxt.isdigit() or nxt == "-")
                    if ">" in t and not fd_dup:
                        redir.append(nxt)
                    i += 1
            else:
                if seg or operands:
                    yield seg, redir, operands
                seg, redir, operands = [], [], []
        else:
            seg.append(t)
        i += 1
    if seg or operands:
        yield seg, redir, operands


def strip_quoted(text):
    """Fallback for text the lexer rejects: drop complete quoted strings
    (each becomes the word `_`), comments, and everything from an unmatched
    quote on, since that is most likely quoted prose."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            out.append(text[i:i + 2])
            i += 2
        elif c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                break
            out.append(" _ ")
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                break
            out.append(" _ ")
            i = j + 1
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            while i < n and text[i] != "\n":
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


WRAPPERS_ARG = {"timeout": 1, "nice": 0, "ionice": 0, "stdbuf": 0,
                "taskset": 1, "flock": 1, "chrt": 1}
WRAPPERS = {"sudo", "command", "builtin", "exec", "nohup", "setsid", "time",
            "env", "xargs", "unbuffer", "caffeinate"} | set(WRAPPERS_ARG)
OPT_WITH_ARG = {"nice": {"-n"}, "ionice": {"-c", "-n"}, "sudo": {"-u", "-g"},
                "env": {"-u", "-C", "-S"}, "timeout": {"-s", "-k"},
                "xargs": {"-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a"},
                "flock": {"-w", "-E"}}
RESERVED = {"!", "{", "}", "if", "then", "elif", "else", "fi", "while",
            "until", "do", "done"}
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Start of a command in fallback text (after a separator, maybe a wrapper).
CMD_POS = (r"(?:^|[;&|(`]|\$\()\s*(?:(?:sudo|command|exec|nohup|time|env|"
           r"xargs|if|then|else|do|while|until|!|\{)\s+)*")


def unwrap(words):
    i = 0
    while i < len(words):
        w = words[i]
        if ASSIGN.match(w):
            i += 1
            continue
        if w in RESERVED:
            i += 1
            continue
        base = os.path.basename(w)
        if base not in WRAPPERS:
            break
        i += 1
        takes = OPT_WITH_ARG.get(base, set())
        while i < len(words) and (words[i].startswith("-")
                                  or (base == "env" and ASSIGN.match(words[i]))):
            i += 2 if words[i] in takes else 1
        i += WRAPPERS_ARG.get(base, 0)
    return words[i:]


def nonopts(args):
    out, after = [], False
    for a in args:
        if after or not a.startswith("-") or a == "-":
            out.append(a)
        elif a == "--":
            after = True
    return out


class BashScan:
    def __init__(self, ctx, cwd, text, d):
        self.ctx, self.cwd, self.text, self.d = ctx, cwd, text, d
        self.relevant = ctx.rel(cwd) is not None or any(
            s in text for s in RELEVANT_TEXT + (ctx.repo,))
        self.writes = []        # (rel, is_dir)
        self.starts = []        # (what)
        self.depth = 0
        self.d_pkill = False
        self.d_stash = False

    def path(self, tok, cwd):
        p = expand(tok, cwd)
        rel = self.ctx.rel(p)
        if rel is not None:
            self.relevant = True
        return p, rel

    def mark(self, tok, cwd):
        """Resolve every word so that `-C rust-selftests` etc. count."""
        if tok and not tok.startswith("-") and len(tok) < 4096:
            self.path(tok, cwd)

    def write(self, tok, cwd, recursive=False):
        p, rel = self.path(tok, cwd)
        if rel is None:
            return
        if recursive and os.path.isdir(p):
            self.writes.append((rel, True))
        else:
            self.writes.append((rel, False))

    def run(self, text, cwd):
        """Scan shell text; on a lex error fall back for this text only."""
        if self.depth >= 6:
            return cwd
        self.depth += 1
        try:
            try:
                toks = tokenize(text)
            except ValueError:
                return self.fallback(text, cwd)
            return self.run_tokens(toks, cwd)
        finally:
            self.depth -= 1

    def run_tokens(self, toks, cwd):
        for seg, redir, operands in segments(toks):
            for t in seg + operands:
                for body in t.subs:
                    self.run(body, cwd)
            for r in redir:
                self.write(r, cwd)
            cwd = self.simple(seg, cwd)
        return cwd

    def fallback(self, text, cwd):
        """Unlexable text (unbalanced quotes, ...): drop what is recognizably
        quoted or heredoc text and scan only the rest; nothing left = allow."""
        rest = strip_quoted(strip_heredocs(text))
        if not rest.strip():
            return cwd
        try:
            return self.run_tokens(tokenize(rest), cwd)
        except ValueError:
            pass
        if re.search(CMD_POS + r"(?:\S*/)?(?:pkill\b[^\n;|&]*\s(?:--full|-[a-z]*f)"
                     r"\b|killall5?\b)", rest, re.M):
            self.d_pkill = True
        if re.search(CMD_POS + r"git(?:\s+-[Cc]\s+\S+|\s+-\S+)*\s+stash\b"
                     r"(?!\s+(?:list|show)\b)", rest, re.M):
            self.d_stash = True
        for name in GATE_SCRIPTS + PROVER_SCRIPTS:
            if re.search(r"(?:python[0-9.]*\s+|\s|^)(?:\S*/)?%s\b"
                         % re.escape(name), rest, re.M):
                self.starts.append(name)
        return cwd

    def simple(self, seg, cwd):
        for t in seg:
            self.mark(t, cwd)
        argv = unwrap(seg)
        if not argv:
            return cwd
        cmd, args = os.path.basename(argv[0]), argv[1:]
        if cmd in ("cd", "pushd"):
            dests = nonopts(args)
            if not dests:
                return os.environ.get("HOME", cwd)
            if dests[0] == "-":
                return cwd
            return expand(dests[0], cwd)
        if cmd in ("bash", "sh", "zsh", "dash") and "-c" in args:
            i = args.index("-c")
            if i + 1 < len(args):
                self.run(args[i + 1], cwd)
            return cwd
        if cmd == "eval":
            self.run(" ".join(args), cwd)
            return cwd
        self.check_start(argv, cmd, args, cwd)
        if cmd == "pkill" and any(a == "--full" or re.fullmatch(r"-[a-z]*f[a-z]*", a)
                                  for a in args):
            self.d_pkill = True
        elif cmd in ("killall", "killall5"):
            self.d_pkill = True
        elif cmd == "git":
            self.git(args, cwd)
        elif cmd == "tee":
            for a in nonopts(args):
                self.write(a, cwd)
        elif cmd in ("sed", "gsed") and any(
                a.startswith("--in-place") or
                (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
                for a in args):
            for a in nonopts(args):
                self.write(a, cwd)
        elif cmd in ("cp", "mv", "install"):
            self.copy(cmd, args, cwd)
        elif cmd == "rm":
            rec = any(a in ("--recursive",) or (re.fullmatch(r"-[a-zA-Z]+", a)
                      and ("r" in a or "R" in a)) for a in args)
            for a in nonopts(args):
                self.write(a, cwd, recursive=rec)
        elif cmd == "truncate":
            i, out = 0, []
            while i < len(args):
                a = args[i]
                if a in ("-s", "-r", "--size", "--reference"):
                    i += 2
                    continue
                if not a.startswith("-"):
                    out.append(a)
                i += 1
            for a in out:
                self.write(a, cwd)
        return cwd

    def check_start(self, argv, cmd, args, cwd):
        script = argv[0]
        if re.fullmatch(r"python[0-9.]*|bash|sh|perl|uv", cmd):
            rest = [a for a in args if not a.startswith("-")]
            if cmd == "uv" and rest[:1] == ["run"]:
                rest = rest[1:]
                if rest and re.fullmatch(r"python[0-9.]*",
                                         os.path.basename(rest[0])):
                    rest = rest[1:]
            if "-m" in args or "-c" in args or not rest:
                return
            script = rest[0]
        resolved = expand(script, cwd)
        for name in GATE_SCRIPTS:
            if resolved.endswith("/" + name):
                self.starts.append("a gate (%s)" % name)
        for name in PROVER_SCRIPTS:
            if resolved.endswith("/" + name):
                self.starts.append("the prover (%s)" % name)
        if cmd in ("make", "gmake"):
            mdir, i, targets = cwd, 0, []
            while i < len(args):
                a = args[i]
                if a in ("-C", "--directory"):
                    if i + 1 < len(args):
                        mdir = expand(args[i + 1], mdir)
                    i += 2
                    continue
                if a.startswith("-C") and len(a) > 2:
                    mdir = expand(a[2:], mdir)
                elif a in ("-f", "-j", "-l", "-o", "-W", "-I", "--file"):
                    i += 2
                    continue
                elif not a.startswith("-") and "=" not in a:
                    targets.append(a)
                i += 1
            if self.ctx.rel(mdir) is not None:
                for t in targets:
                    if t in GATE_MAKE_TARGETS or t.startswith("test-"):
                        self.starts.append("a gate (make %s)" % t)

    def git(self, args, cwd):
        i = 0
        while i < len(args) and args[i].startswith("-"):
            a = args[i]
            if a == "-C" and i + 1 < len(args):
                cwd = expand(args[i + 1], cwd)
                self.path(args[i + 1], cwd)
                i += 2
                continue
            i += 2 if a in ("-c", "--git-dir", "--work-tree", "--namespace") else 1
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1:]
        if sub == "stash":
            if not rest or rest[0] not in ("list", "show"):
                self.d_stash = True
        elif sub == "checkout":
            if "--" in rest:
                for a in rest[rest.index("--") + 1:]:
                    self.write(a, cwd, recursive=True)
            else:
                for a in nonopts(rest):
                    p = expand(a, cwd)
                    if os.path.isfile(p):
                        self.write(a, cwd)
        elif sub == "restore":
            if ("--staged" in rest or "-S" in rest) and not (
                    "--worktree" in rest or "-W" in rest):
                return
            paths, j = [], 0
            while j < len(rest):
                if rest[j] == "--":
                    paths.extend(rest[j + 1:])
                    break
                if rest[j] in ("-s", "--source"):
                    j += 2
                    continue
                if not rest[j].startswith("-"):
                    paths.append(rest[j])
                j += 1
            for a in paths:
                self.write(a, cwd, recursive=True)
        elif sub == "apply":
            if any(a in ("--check", "--stat", "--numstat", "--summary")
                   for a in rest) and "--apply" not in rest:
                return
            base = self.ctx.repo if self.ctx.rel(cwd) is not None else cwd
            bodies = [self.text]
            for a in nonopts(rest):
                try:
                    with open(expand(a, cwd), encoding="utf-8",
                              errors="replace") as f:
                        bodies.append(f.read(4 << 20))
                except OSError:
                    pass
            for body in bodies:
                for m in re.finditer(r"^(?:diff --git a/\S+ b/|\+\+\+ b/|--- a/)(\S+)",
                                     body, re.M):
                    self.write(os.path.join(base, m.group(1)), cwd)

    def copy(self, cmd, args, cwd):
        target, files, i = None, [], 0
        while i < len(args):
            a = args[i]
            if a in ("-t", "--target-directory") and i + 1 < len(args):
                target = args[i + 1]
                i += 2
                continue
            if a.startswith("--target-directory="):
                target = a.split("=", 1)[1]
            elif a == "--":
                files.extend(args[i + 1:])
                break
            elif a in ("-S", "--suffix", "-m", "--mode", "-o", "-g"):
                i += 2
                continue
            elif not a.startswith("-"):
                files.append(a)
            i += 1
        if target is None and len(files) >= 2:
            target, files = files[-1], files[:-1]
        if target is None:
            return
        tdir = expand(target, cwd)
        if os.path.isdir(tdir):
            for f in files:
                self.write(os.path.join(tdir, os.path.basename(f)), cwd)
        else:
            self.write(target, cwd)
        if cmd == "mv":
            for f in files:
                self.write(f, cwd, recursive=True)


def decide_bash(ctx, tool_input, cwd):
    text = tool_input.get("command")
    if not isinstance(text, str) or not text.strip():
        return None
    d = Decision()
    scan = BashScan(ctx, cwd, text, d)
    scan.run(text, cwd)
    if not scan.relevant:
        return None                                         # rule 4 scope
    if scan.d_pkill:
        d.add("deny", MSG_PKILL)                            # 4a
    if scan.d_stash:
        d.add("deny", MSG_STASH)                            # 4d
    if scan.starts and ctx.heavy():                         # 4b, 4c
        d.add("deny", MSG_HEAVY_START.format(what=scan.starts[0]))
    for rel, is_dir in scan.writes:                         # 4e
        if is_dir:
            prot, sens = ctx.classify_dir(rel)
        else:
            prot, sens = ctx.classify(rel)
        note_write(ctx, d, rel or ".", prot, sens)
    return d.result()                                       # 4f: no rule


# ---------------------------------------------------------------- main

def decide(payload):
    """Return None (allow) or (decision, reason)."""
    if not isinstance(payload, dict):
        raise ValueError("payload is not a JSON object")
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return None
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        cwd = os.getcwd()
    ctx = Ctx(repo_root())
    if tool in ("Edit", "Write", "NotebookEdit", "MultiEdit"):
        return decide_edit(ctx, tool_input, cwd)
    if tool == "Bash":
        return decide_bash(ctx, tool_input, cwd)
    return None


def main():
    try:
        res = decide(json.loads(sys.stdin.read()))
        if res:
            sys.stdout.write(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": res[0],
                "permissionDecisionReason": res[1]}}) + "\n")
    except Exception as e:  # never brick the session
        sys.stderr.write("guard.py: internal error, allowing: %s: %s\n"
                         % (type(e).__name__, str(e).splitlines()[0][:200]
                            if str(e) else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
