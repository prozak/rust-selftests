// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_loop_walk.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_loop_walk` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: walks_32 two_entries walk_goes_on zero_or_one two_trips two_trips_off_by_one walk_gives_up walk_gives_up_flag walk_goes_on_flag long_loop walk_fails_once

use bpf_rs_core::{bpf_map, bpf_object, test_tags};

test_tags! {
    walks_32:
        __description("walk: 32 walks at a time"),
        __success;
    two_entries:
        __description("walk: a loop with two entries"),
        __success,
        __retval("0"),
        __arch_x86_64,
        __arch_arm64,
        __xlated("if r13 == 0x0 goto"),
        __xlated("..."),
        __xlated("w3 += -1"),
        __xlated("if w3 s< 0x0 goto pc+2"),
        __xlated("if w3 < w2 goto pc-{{[0-9]+}}"),
        __xlated("goto pc-4"),
        __xlated("exit");
    walk_goes_on:
        __description("walk: goes on while an iteration decides a jump that leaves the loop"),
        __success;
    two_trips:
        __description("walk: two trips of a loop with a call"),
        __success,
        __retval("0");
    two_trips_off_by_one:
        __description("walk: two trips of a loop with a call, off by one"),
        __failure,
        __msg("invalid variable-offset write to stack R1");
    walk_gives_up:
        __description("walk: gives up when an iteration decides no jump that leaves the loop"),
        __success,
        __log_level("4"),
        __msg("processed {{..}} insns");
    walk_gives_up_flag:
        __description("walk: gives up when only a flag that went both ways decides the jump"),
        __success,
        __log_level("4"),
        __msg("processed {{..}} insns");
    walk_goes_on_flag:
        __description("walk: goes on when the flag that leaves the loop is known"),
        __success;
    walk_fails_once:
        __description("walk: no other try for a loop that is too long"),
        __success,
        __log_level("4"),
        __msg("processed {{[0-9][0-9]}} insns");
}

bpf_map! {
    map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const [i8; 2048],
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walks_32
extern "C" fn walks_32() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 2;",
            "*(u64 *)(r10 - 16) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 2;",
            "*(u64 *)(r10 - 24) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 2;",
            "*(u64 *)(r10 - 32) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 2;",
            "*(u64 *)(r10 - 40) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 2;",
            "*(u64 *)(r10 - 48) = r1;",
            "w8 = 0;",
            "r9 = 1;",
            "1:",
            "r1 = r6;",
            "r1 += r9;",
            "r2 = 0;",
            "*(u8 *)(r1 + 0) = r2;",
            "r9 <<= 1;",
            "r3 = r6;",
            "r3 += 1;",
            "r4 = r3;",
            "r4 += 1;",
            "r3 = r6;",
            "r3 += 1;",
            "r4 = r3;",
            "r4 += 1;",
            "r3 = r6;",
            "r3 += 1;",
            "r4 = r3;",
            "r4 += 1;",
            "r3 = r6;",
            "r3 += 1;",
            "r4 = r3;",
            "r4 += 1;",
            "w8 += 1;",
            "w2 = w8;",
            "w2 &= 255;",
            "if w2 < 11 goto 1b;",
            "r1 = *(u64 *)(r10 - 16);",
            "if r1 == 1 goto 9f;",
            "r1 = *(u64 *)(r10 - 24);",
            "if r1 == 1 goto 9f;",
            "r1 = *(u64 *)(r10 - 32);",
            "if r1 == 1 goto 9f;",
            "r1 = *(u64 *)(r10 - 40);",
            "if r1 == 1 goto 9f;",
            "r1 = *(u64 *)(r10 - 48);",
            "if r1 == 1 goto 9f;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_entries
extern "C" fn two_entries() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r2 = r0;",
            "r2 &= 7;",
            "r0 = 0;",
            "w3 = 7;",
            "if w3 >= w2 goto 2f;",
            "1:",
            "r1 = r10;",
            "r1 += r3;",
            "*(u8 *)(r1 - 8) = r0;",
            "2:",
            "w3 += -1;",
            "if w3 s< 0 goto 3f;",
            "if w3 < w2 goto 1b;",
            "goto 2b;",
            "3:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_goes_on
extern "C" fn walk_goes_on() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "w8 = 0;",
            "r9 = 1;",
            "1:",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "r1 = r6;",
            "r1 += r9;",
            "*(u8 *)(r1 + 0) = r0;",
            "r9 <<= 1;",
            "w8 += 1;",
            "w2 = w8;",
            "w2 &= 255;",
            "if w2 < 11 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_or_one
extern "C" fn zero_or_one() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_trips
extern "C" fn two_trips() {
    unsafe {
        core::arch::asm!(
            "r6 = 1;",
            "r7 = 0;",
            "1:",
            "call {zero_or_one};",
            "r7 += r0;",
            "r1 = r6;",
            "r6 = 0;",
            "if r1 != 0 goto 1b;",
            "r1 = r10;",
            "r1 += r7;",
            "r0 = 0;",
            "*(u8 *)(r1 - 3) = r0;",
            "exit;",
            zero_or_one = sym zero_or_one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_trips_off_by_one
extern "C" fn two_trips_off_by_one() {
    unsafe {
        core::arch::asm!(
            "r6 = 1;",
            "r7 = 0;",
            "1:",
            "call {zero_or_one};",
            "r7 += r0;",
            "r1 = r6;",
            "r6 = 0;",
            "if r1 != 0 goto 1b;",
            "r1 = r10;",
            "r1 += r7;",
            "r0 = 0;",
            "*(u8 *)(r1 - 2) = r0;",
            "exit;",
            zero_or_one = sym zero_or_one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_gives_up
extern "C" fn walk_gives_up() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "call 7;",
            "if r0 == 0 goto 2f;",
            "r6 += 1;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_gives_up_flag
extern "C" fn walk_gives_up_flag() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            "call 7;",
            "r6 += 1;",
            "w7 = 1;",
            "if r0 != 0 goto 2f;",
            "w7 = 0;",
            "2:",
            "w7 &= 1;",
            "if w7 != 0 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_goes_on_flag
extern "C" fn walk_goes_on_flag() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "r9 = 1;",
            "1:",
            "r1 = r6;",
            "r1 += r9;",
            "r2 = 0;",
            "*(u8 *)(r1 + 0) = r2;",
            "w8 = 1;",
            "if r9 > 512 goto 2f;",
            "w8 = 0;",
            "2:",
            "r9 <<= 1;",
            "call 7;",
            "w7 = 1;",
            "if r0 != 0 goto 3f;",
            "w7 = 0;",
            "3:",
            "if w7 == 0 goto 4f;",
            "r2 = 0;",
            "4:",
            "if w8 == 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: long_loop
extern "C" fn long_loop() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "w3 = 0;",
            "1:",
            "w3 += 1;",
            "w2 = w3;",
            "w2 &= 0xffff;",
            "if w2 < 5000 goto 1b;",
            "r0 = 0;",
            "*(u64 *)(r1 + 0) = r0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: walk_fails_once
extern "C" fn walk_fails_once() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "call {long_loop};",
            "r1 = r10;",
            "r1 += -16;",
            "call {long_loop};",
            "r1 = r10;",
            "r1 += -24;",
            "call {long_loop};",
            "r0 = 0;",
            "exit;",
            long_loop = sym long_loop,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
