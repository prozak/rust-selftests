#!/usr/bin/env python3
"""Repair the `ret` that rust-bpf's add_ksyms.py writes for `unreachable` in a
function returning an aggregate.

add_ksyms.py (fix_unreachable, rust-bpf d01782f, see rustbpf-commit) takes the
return type to be the last whitespace-separated token before `@name(`. rustc
1.100 returns a 16-byte value as `[2 x i64]` where 1.99 wrote `i128`, so the
token is `i64]` and the IR no longer parses:

    define noundef [2 x i64] @f() ... {
      ret i64] zeroinitializer, !dbg !7

This pass rewrites such a line with the function's whole return type. It
changes nothing else, and nothing at all once add_ksyms.py parses the type
(then it can go).

usage: agg_ret_fix.py in.ll out.ll
"""
import re
import sys

DEFINE = re.compile(r'define\s[^@]*?((?:\[[^@]*\]|\{[^@]*\}|<[^@]*>))\s+@')
BAD_RET = re.compile(r'^(\s+)ret (\S+) zeroinitializer(.*)$')


def fix(text):
    out, ret_type = [], None
    for line in text.split('\n'):
        if line.startswith('define'):
            m = DEFINE.match(line)
            ret_type = m.group(1) if m else None
        elif ret_type:
            m = BAD_RET.match(line)
            if m and m.group(2) == ret_type.split()[-1] and m.group(2) != ret_type:
                line = f'{m.group(1)}ret {ret_type} zeroinitializer{m.group(3)}'
        out.append(line)
    return '\n'.join(out)


if __name__ == '__main__':
    with open(sys.argv[1]) as f:
        text = f.read()
    with open(sys.argv[2], 'w') as f:
        f.write(fix(text))
