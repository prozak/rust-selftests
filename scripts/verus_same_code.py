#!/usr/bin/env python3
"""The two checks `make verus-<n>` runs around the Verus proof of the copy
verus/<n>.rs (docs/verus-feasibility.md).

  verus_same_code.py [--objdump LLVM_OBJDUMP] COPY.bpf.o GATED.bpf.o
      The copy's BPF build must have the same code as the gated translation:
      per section `llvm-objdump -d --no-show-raw-insn` prints, the
      instruction text (labels included) must be identical. Prints the first
      difference and exits 1 otherwise.

  verus_same_code.py --lint FILE...
      The trust surface: `assume(`, `admit(` and `external_body` (as in
      #[verifier::external_body] or its cfg_attr form) are allowed only in
      verus/specs.rs and inside a function that has a
      `// VERUS_TRUSTED: <reason>` line directly above it (above its
      attributes). Three more ways out of the proof are findings:
      (a) `verifier::external`, or `external` anywhere in a `verifier(...)`
      list, on anything, also in a VERUS_TRUSTED function, since it drops
      the item from Verus together with its contract;
      (b) a `fn` item with neither a bare `verus_verify` among its attributes
      (plain or `cfg_attr(verus_keep_ghost, ...)`) nor a VERUS_TRUSTED line,
      since Verus skips it silently. `verus_verify(...)` with arguments does
      not count, and is itself a finding on anything. Inside a
      `verus! { ... }` block Verus checks every fn, so no mark is needed;
      (c) `cfg!(...)`, and any `#[cfg(...)]` other than
      `#[cfg(verus_keep_ghost)]`, anywhere, since it can hide code from
      Verus. The one exception is `#[cfg(not(verus_keep_ghost))]` on
      `bpf_object!`. A `cfg(...)` listed in a `cfg_attr(...)` is never
      allowed.
      Prints the count of trusted wrappers per file; exits 1 on any finding.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

SPECS = 'specs.rs'
UNTRUSTED = [(re.compile(r'\bassume\s*\('), 'assume('),
             (re.compile(r'\badmit\s*\('), 'admit('),
             (re.compile(r'\bexternal_body\b'), 'external_body')]
MARKER = re.compile(r'^\s*//\s*VERUS_TRUSTED:(.*)$')
FN = re.compile(r'^\s*(pub(\([^)]*\))?\s+)?'
                r'((const|async|unsafe|default|extern(\s+"[^"]*")?)\s+)*fn\s+\w+')
# A function item anywhere in a line, from its first qualifier; a function
# pointer type has no name after `fn`.
FN_ITEM = re.compile(r'\b(?:(?:pub(?:\s*\([^)]*\))?|const|async|unsafe|safe|default|'
                     r'extern(?:\s*"[^"]*")?)\s+)*fn\s+([\w$][\w$#]*)')
EXTERNAL = re.compile(r'\bverifier\s*(?:::\s*external\b|(\())')
VERUS_BLOCK = re.compile(r'\bverus!\s*([{(\[])')
VERIFY = re.compile(r'verus_verify\b')
GHOST_ATTR = re.compile(r'\s*cfg_attr\s*\(\s*verus_keep_ghost\s*,(.*)\)\s*$', re.S)
ATTR = re.compile(r'#\s*(!?)\s*(\[)')
CFG = re.compile(r'cfg\s*\(')
CFG_ATTR = re.compile(r'\s*cfg_attr\s*(\()')
CFG_MACRO = re.compile(r'\bcfg\s*!\s*([{(\[])')
BPF_OBJECT = re.compile(r'\s*bpf_object\s*!')
OUTER_ATTR = re.compile(r'\s*#\s*(\[)')
INSN = re.compile(r'^\s*\d+:')
RAW_STR = re.compile(r'(b?r)(#*)"')
CHAR_LIT = re.compile(r"'(\\.[^']*|[^'\\])'")


# ------------------------------------------------------------ same code

def sections(disassembly):
    """{section: [line, ...]} of `llvm-objdump -d --no-show-raw-insn` output,
    in order; the header naming the file and blank lines are left out."""
    out, current = {}, None
    for line in disassembly.splitlines():
        m = re.match(r'^Disassembly of section (.*):$', line)
        if m:
            current = out.setdefault(m[1], [])
            continue
        if current is None or not line.strip():
            continue
        current.append(line.rstrip())
    return out


def first_difference(copy, gated):
    """None when the two disassemblies have the same code, else a message
    naming the first difference."""
    a, b = sections(copy), sections(gated)
    if not a and not b:
        return 'no code section in either object'
    if list(a) != list(b):
        return f'sections differ: copy {list(a)}, gated {list(b)}'
    for name in a:
        la, lb = a[name], b[name]
        for i in range(max(len(la), len(lb))):
            x = la[i] if i < len(la) else '<end of section>'
            y = lb[i] if i < len(lb) else '<end of section>'
            if x != y:
                return (f'section {name}, line {i + 1}:\n'
                        f'  copy:  {x.strip()}\n  gated: {y.strip()}')
    return None


def disassemble(objdump, path):
    return subprocess.run([objdump, '-d', '--no-show-raw-insn', path], check=True,
                          capture_output=True, text=True).stdout


def same_code(objdump, copy, gated):
    diff = first_difference(disassemble(objdump, copy), disassemble(objdump, gated))
    if diff:
        print(f'[verus] {copy} and {gated} differ: {diff}', file=sys.stderr)
        return 1
    secs = sections(disassemble(objdump, gated))
    n = sum(1 for lines in secs.values() for line in lines if INSN.match(line))
    print(f'[verus] same code: {len(secs)} section(s), {n} instruction(s) as in {gated}')
    return 0


# ------------------------------------------------------------ trust lint

def code_lines(text):
    """The source's lines with comments removed and string/char literal
    contents blanked (quotes kept), line for line."""
    out, i, n = [], 0, len(text)
    buf, state, depth, hashes, raw = [], 'code', 0, 0, False
    while i < n:
        c = text[i]
        if c == '\n':
            out.append(''.join(buf))
            buf = []
            if state == 'line':
                state = 'code'
            i += 1
            continue
        if state == 'line':
            i += 1
        elif state == 'block':
            if text.startswith('*/', i):
                depth -= 1
                state = 'code' if depth == 0 else 'block'
                i += 2
            elif text.startswith('/*', i):
                depth += 1
                i += 2
            else:
                i += 1
        elif state == 'str':
            if c == '\\' and not raw and text[i + 1:i + 2] not in ('', '\n'):
                buf.append('  ')
                i += 2
            elif c == '"' and text.startswith('#' * hashes, i + 1):
                buf.append('"' + '#' * hashes)
                state = 'code'
                i += 1 + hashes
            else:
                buf.append(' ')
                i += 1
        elif text.startswith('//', i):
            state = 'line'
            i += 2
        elif text.startswith('/*', i):
            state, depth = 'block', 1
            i += 2
        else:
            m = RAW_STR.match(text, i)
            if c == '"' or (m and (i == 0 or not re.match(r'\w', text[i - 1]))):
                raw = c != '"'
                hashes = len(m[2]) if raw else 0
                opener = m[0] if raw else '"'
                buf.append(opener)
                state = 'str'
                i += len(opener)
                continue
            lit = CHAR_LIT.match(text, i)
            if c == "'" and lit:
                buf.append("'" + ' ' * (len(lit[0]) - 2) + "'")
                i += len(lit[0])
                continue
            buf.append(c)
            i += 1
    out.append(''.join(buf))
    return out


def attribute_starts(code):
    """{line: first line of its attribute} for every line inside an outer
    attribute `#[...]`, which may span lines."""
    starts, i = {}, 0
    while i < len(code):
        if code[i].lstrip().startswith('#['):
            depth, j = 0, i
            while j < len(code):
                depth += code[j].count('[') - code[j].count(']')
                starts[j] = i
                if depth <= 0:
                    break
                j += 1
            i = j + 1
        else:
            i += 1
    return starts


def function_end(code, line):
    """The last line of the function whose signature starts at `line`."""
    depth, opened = 0, False
    for j in range(line, len(code)):
        for c in code[j]:
            if c == '{':
                depth, opened = depth + 1, True
            elif c == '}':
                depth -= 1
            elif c == ';' and not opened:
                return j
            if opened and depth == 0:
                return j
    return len(code) - 1


def closing(flat, pos):
    """The position of the bracket closing the one at `pos`, or None."""
    opening, depth = flat[pos], 0
    close = {'{': '}', '(': ')', '[': ']'}[opening]
    for i in range(pos, len(flat)):
        depth += (flat[i] == opening) - (flat[i] == close)
        if depth == 0:
            return i
    return None


def top_items(text):
    """[(offset, item)] of a comma-separated list, split outside any bracket."""
    items, depth, start = [], 0, 0
    for i, c in enumerate(text + ','):
        depth += (c in '([{') - (c in ')]}')
        if c == ',' and (depth == 0 or i == len(text)):
            item = text[start:i]
            items.append((start + len(item) - len(item.lstrip()), item.strip()))
            start = i + 1
    return items


def verus_blocks(flat):
    """[(start, end)] of the `verus! { ... }` blocks in the joined code."""
    blocks = []
    for m in VERUS_BLOCK.finditer(flat):
        end = closing(flat, m.start(1))
        if end is not None:
            blocks.append((m.start(1), end))
    return blocks


def attributes_before(flat, pos):
    """The contents of the outer attributes `#[...]` directly before `pos`."""
    out = []
    while True:
        end = len(flat[:pos].rstrip())
        if not end or flat[end - 1] != ']':
            return out
        depth, i = 0, end
        while i > 0:
            i -= 1
            depth += (flat[i] == ']') - (flat[i] == '[')
            if depth == 0:
                break
        pos = len(flat[:i].rstrip()) - 1
        if depth or pos < 0 or flat[pos] != '#':
            return out
        out.append(flat[i + 1:end - 1])


def is_verified(attribute):
    """Whether an attribute's contents are a bare `verus_verify`, or a
    `cfg_attr(verus_keep_ghost, ...)` with it as one of the listed items."""
    m = GHOST_ATTR.match(attribute)
    items = [item for _, item in top_items(m[1])] if m else [attribute.strip()]
    return 'verus_verify' in items


def attribute_items(contents, pos=0):
    """[(position, item, in cfg_attr)] of an attribute's contents, which start
    at `pos`: the whole of it, or each item of a `cfg_attr(<predicate>, ...)`
    list, nested ones too."""
    m = CFG_ATTR.match(contents)
    if not m:
        start = len(contents) - len(contents.lstrip())
        return [(pos + start, contents.strip(), False)]
    out = []
    for start, item in top_items(contents[m.end():closing(contents, m.start(1))])[1:]:
        out += [(p, i, True) for p, i, _ in attribute_items(item, pos + m.end() + start)]
    return out


def attributes(flat):
    """[(start, whether inner, end, items)] of every `#[...]` and `#![...]`."""
    out = []
    for m in ATTR.finditer(flat):
        end = closing(flat, m.start(2))
        end = len(flat) if end is None else end
        out.append((m.start(), bool(m[1]), end, attribute_items(flat[m.end():end], m.end())))
    return out


def with_arguments(item):
    return item != 'verus_verify' and bool(VERIFY.match(item))


def externals(flat):
    """The positions of `verifier::external` and of the `verifier(...)` lists
    with `external` as one of the items."""
    for m in EXTERNAL.finditer(flat):
        if m[1] is None or any(item == 'external' for _, item in
                               top_items(flat[m.end():closing(flat, m.start(1))])):
            yield m.start()


def on_bpf_object(flat, pos):
    """Whether a `bpf_object!` follows `pos`, after any more attributes."""
    while m := OUTER_ATTR.match(flat, pos):
        end = closing(flat, m.start(1))
        if end is None:
            return False
        pos = end + 1
    return bool(BPF_OBJECT.match(flat, pos))


def hiding_cfgs(flat):
    """[(position, message)] of the cfgs that can hide code from Verus."""
    out = []
    for start, inner, end, items in attributes(flat):
        for pos, item, in_cfg_attr in items:
            if not CFG.match(item):
                continue
            shown = re.sub(r'\s*([()])\s*', r'\1', ' '.join(item.split()))
            if in_cfg_attr:
                out.append((pos, f'{shown} inside cfg_attr can hide code from Verus: '
                                 f'it is not allowed'))
                continue
            bare = ''.join(item.split())
            # An inner attribute #![cfg(...)] is on the whole file, not on the macro.
            if bare == 'cfg(verus_keep_ghost)' or (bare == 'cfg(not(verus_keep_ghost))' and not inner
                                                   and on_bpf_object(flat, end + 1)):
                continue
            out.append((start, f'{shown} can hide code from Verus: only cfg(verus_keep_ghost), and '
                               f'cfg(not(verus_keep_ghost)) on bpf_object!, are allowed'))
    for m in CFG_MACRO.finditer(flat):
        contents = flat[m.end():closing(flat, m.start(1))]
        out.append((m.start(), f'cfg!({" ".join(contents.split())}) can hide code from Verus: '
                               f'the cfg! macro is not allowed'))
    return sorted(out)


def lint(path, text):
    """(findings, trusted wrapper count) of one Verus copy."""
    raw = text.splitlines()
    code = code_lines(text)
    attrs = attribute_starts(code)
    findings, trusted, marked, trusted_fns = [], [], set(), set()
    for i, line in enumerate(code):
        fn = FN.match(line)
        if not fn or i in attrs:
            continue
        start = i
        while start - 1 in attrs:
            start = attrs[start - 1]
        m = MARKER.match(raw[start - 1]) if start > 0 else None
        if m:
            marked.add(start - 1)
            if not m[1].strip():
                findings.append(f'{path}:{start}: VERUS_TRUSTED needs a reason')
            trusted.append((start, function_end(code, i)))
            trusted_fns.add((i, fn.end()))
    for i, line in enumerate(raw):
        if MARKER.match(line) and i not in marked:
            findings.append(f'{path}:{i + 1}: VERUS_TRUSTED is not directly above a function')
    for i, line in enumerate(code):
        if any(a <= i <= b for a, b in trusted):
            continue
        for pattern, what in UNTRUSTED:
            if pattern.search(line):
                findings.append(f'{path}:{i + 1}: {what} outside a VERUS_TRUSTED function '
                                f'(and outside verus/{SPECS})')

    flat = '\n'.join(code)
    for pos in externals(flat):
        findings.append(f'{path}:{flat.count(chr(10), 0, pos) + 1}: verifier::external '
                        f'drops the item from the proof (a trusted wrapper uses external_body)')
    for pos, message in hiding_cfgs(flat):
        findings.append(f'{path}:{flat.count(chr(10), 0, pos) + 1}: {message}')
    for _, _, _, items in attributes(flat):
        for pos, item, _ in items:
            if with_arguments(item):
                findings.append(f'{path}:{flat.count(chr(10), 0, pos) + 1}: verus_verify with '
                                f'arguments ({" ".join(item.split())}) is not accepted, only the '
                                f'bare form')
    blocks = verus_blocks(flat)
    for m in FN_ITEM.finditer(flat):
        # The name's line and its end column, as FN gives them above.
        i = flat.count('\n', 0, m.start(1))
        column = re.compile(r'\w*').match(flat, m.start(1)).end() - (flat.rfind('\n', 0, m.start(1)) + 1)
        if (i, column) in trusted_fns or any(a < m.start() < b for a, b in blocks):
            continue
        before = attributes_before(flat, m.start())
        # verus_verify with arguments is already a finding above.
        if any(is_verified(a) or any(with_arguments(item) for _, item, _ in attribute_items(a))
               for a in before):
            continue
        findings.append(f'{path}:{i + 1}: fn {m[1]} has neither verus_verify nor a VERUS_TRUSTED '
                        f'line: Verus skips it silently')
    return findings, len(trusted)


def lint_files(paths):
    status = 0
    for path in paths:
        if Path(path).name == SPECS:
            print(f'[verus] {path}: the shared trusted specifications, not linted')
            continue
        findings, n = lint(path, Path(path).read_text())
        for f in findings:
            print(f, file=sys.stderr)
        status |= bool(findings)
        print(f'[verus] {path}: {n} trusted wrapper(s)')
    return status


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--lint', action='store_true', help='lint the given Verus copies')
    ap.add_argument('--objdump', default='llvm-objdump')
    ap.add_argument('files', nargs='+')
    args = ap.parse_args(argv)
    if args.lint:
        return lint_files(args.files)
    if len(args.files) != 2:
        ap.error('expected COPY.bpf.o GATED.bpf.o')
    return same_code(args.objdump, *args.files)


if __name__ == '__main__':
    sys.exit(main())
