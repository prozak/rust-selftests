#!/usr/bin/env python3
"""Take back the arena types that rust-bpf's add_ksyms.py gives to kfuncs.

rust-bpf (c0a3971, "Keep all memory in arena with one LLVM feature") keeps
the whole memory of a program in arena. For that its add_ksyms.py reads from
the kernel's BTF which kfunc parameters and returns are arena memory, declares
them `ptr addrspace(1)`, and calls the kfunc through an alwaysinline wrapper
that casts:

    declare ptr addrspace(1) @bpf_arena_alloc_pages(ptr, ptr addrspace(1), ...)
    define internal ptr @bpf_arena_alloc_pages.flat(ptr %0, ptr %1, ...) alwaysinline {
      %a1 = addrspacecast ptr %1 to ptr addrspace(1)
      %r = call ptr addrspace(1) @bpf_arena_alloc_pages(ptr %0, ptr addrspace(1) %a1, ...)
      %c = addrspacecast ptr addrspace(1) %r to ptr
      ret ptr %c
    }

The translations here are not such programs. They mirror C objects built by
upstream clang, with the address-space casts written out where the C has
them, so a cast around every arena kfunc call is one cast too many. And the
wrapper takes the place of the kfunc wherever its address is used, also as the
`sym` operand of a naked asm block (verifier_zext, verifier_ldsx), which then
calls a subprogram that is not in the C at all.

This pass restores the IR add_ksyms.py was given in that respect: the
declaration gets its plain `ptr` types back, every `@name.flat` is `@name`
again, and the wrappers go. Run after each add_ksyms.py; it changes nothing
when there is no wrapper.

usage: arena_flat_undo.py in.ll out.ll
"""
import re
import sys

WRAPPER = re.compile(r'^define internal [^@\n]* @([A-Za-z0-9_]+)\.flat\([^\n]*\) alwaysinline \{\n'
                     r'(?:[^\n]*\n)*?\}\n', re.M)


def undo(text):
    names = WRAPPER.findall(text)
    if not names:
        return text
    text = WRAPPER.sub('', text)
    for name in names:
        text = re.sub(r'@' + re.escape(name) + r'\.flat(?![A-Za-z0-9_.$])', '@' + name, text)
        decl = re.compile(r'^declare\s[^\n]*@' + re.escape(name) + r'\([^\n]*section "\.ksyms"$', re.M)
        found = decl.findall(text)
        if len(found) != 1:
            raise ValueError(f'{name}: expected one .ksyms declaration, found {len(found)}')
        text = decl.sub(lambda m: m.group(0).replace('ptr addrspace(1)', 'ptr'), text)
    return text


if __name__ == '__main__':
    with open(sys.argv[1]) as f:
        text = f.read()
    with open(sys.argv[2], 'w') as f:
        f.write(undo(text))
