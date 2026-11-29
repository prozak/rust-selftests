// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_barrier.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_barrier.rs
// (include!d below): level_0, level_4_a, level_4_b, level_4_c, level_4, level_8_a, level_8_b, level_8_c, level_8, level_12_a, level_12_b, level_12_c, level_12, level_16_a, level_16_b, level_16_c, level_16, level_20_a, level_20_b, level_20_c, level_20, level_24_a, level_24_b, level_24_c, level_24, calls_in_a_chain, global_func.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_barrier` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: nop_cb inlined_loop store_cb exit_of_callback unwind_exit in_front_of_guard way_of_guard recurse recursion recurse_in_frames recursion_in_frames level_0 level_4_a level_4_b level_4_c level_4 level_8_a level_8_b level_8_c level_8 level_12_a level_12_b level_12_c level_12 level_16_a level_16_b level_16_c level_16 level_20_a level_20_b level_20_c level_20 level_24_a level_24_b level_24_c level_24 calls_in_a_chain unlock_never behind_call never_exits behind_atomic behind_fastcall throw_if_zero never_returns other_mask bad_timer_cb timer_never stack_arg_never trap_never compare_far compare_near compare_far_loop far_by_trip_count access_far moves_up moves_down tail_call_never global_func calls_global one_by_one log_of_dropped_path log_of_leak reserve log_of_two_leaks log_of_speculative_state far_rodata far_target far_fall far_unwind_exit __kfunc_btf_root

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, btf_type_tags, test_tags};
use btf_macros::btf;
use core::ffi::c_void;

test_tags! {
    inlined_loop:
        __description("barrier: before the inlined bpf_loop()"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("r3 = 0"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("if r1 <= 0x800000 goto");
    exit_of_callback:
        __description("barrier: at the exit of a callback"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("*(u64 *)(r4 +0) = r6"),
        __xlated_unpriv("..."),
        __xlated_unpriv("r0 = 0"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("exit");
    unwind_exit:
        __description("barrier: on the way out of a loop that is out of budget"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("r0 = 1"),
        __xlated_unpriv("exit"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r0 = 0"),
        __xlated_unpriv("exit");
    in_front_of_guard:
        __description("barrier: before may_goto"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("r1 = *(u64 *)(r6 +8)"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("..."),
        __xlated_unpriv("if r1 > 0x7 goto");
    way_of_guard:
        __description("barrier: a speculative state does not select the way of may_goto"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    recursion:
        __description("barrier: a speculative state holds more in a recursion"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("recursive recurse() is allowed only to CAP_PERFMON");
    recursion_in_frames:
        __description("barrier: at the call of a recursion in the frames of the callers"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("recursive recurse_in_frames() is allowed only to CAP_PERFMON");
    calls_in_a_chain:
        __description("a speculative call has an instance like any other"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    behind_call:
        __description("barrier: after the call, the function released what its caller holds"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("call pc+"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r6 = 0");
    never_exits:
        __description("barrier: a speculative state goes into a loop that never exits"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    behind_atomic:
        __description("barrier: an atomic does not end a speculative path"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("lock *(u64 *)(r10 -8) += r7"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r0 = *(u8 *)(r1 +0)");
    behind_fastcall:
        __description("barrier: a spill that is removed does not end a speculative path"),
        __success,
        __arch_x86_64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("r0 = *(u32 *)(r0 +0)"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r0 = *(u8 *)(r1 +0)");
    never_returns:
        __description("barrier: after a call that never returns"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("r1 = 0"),
        __xlated_unpriv("call pc+"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("goto pc-2");
    other_mask:
        __description("barrier: a speculative state does not fit the mask"),
        __success,
        __success_unpriv,
        __xlated_unpriv("if r1 == 0x5 goto"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r3 += r2");
    timer_never:
        __description("barrier: a speculative state sets no timer"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    stack_arg_never:
        __description("a speculative state does not ask for a stack argument"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    trap_never:
        __description("a trap that no path gets to is no bug of the verifier"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    compare_far:
        __description("no compare of a far pointer to the packet"),
        __success,
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("R3 pointer comparison prohibited");
    compare_near:
        __description("a pointer to the packet plus a header and a 16-bit length"),
        __success,
        __caps_unpriv("39 | 12"),
        __success_unpriv;
    compare_far_loop:
        __description("no compare of a far pointer to the packet in a loop"),
        __success,
        __caps_unpriv("39 | 12"),
        __failure_unpriv,
        __msg_unpriv("R3 pointer comparison prohibited");
    far_by_trip_count:
        __description("a trip count does not make a far offset a constant"),
        __failure,
        __msg("R1 doesn't have constant offset");
    access_far:
        __description("no access through a far pointer"),
        __failure,
        __msg("R6 invalid variable buffer offset");
    moves_up:
        __description("a pointer that is not used moves up without a bound"),
        __success;
    moves_down:
        __description("a pointer that is not used moves down without a bound"),
        __success;
    tail_call_never:
        __description("fixups: a dead tail call is removed"),
        __success,
        __xlated("if r7 != 0x0 goto pc+0"),
        __xlated("r0 = 0"),
        __xlated("exit");
    one_by_one:
        __description("fixups: a dead load does not break the fastcall pattern"),
        __success,
        __arch_x86_64,
        __xlated("r1 = 7"),
        __xlated("r0 = {{.*}}"),
        __xlated("r0 = &(void __percpu *)(r0)");
    log_of_dropped_path:
        __description("log: a path that is dropped is not in the log"),
        __failure,
        __log_level("4"),
        __not_msg("off=-2"),
        __msg("value_size=64 off=64");
    log_of_leak:
        __description("log: the report of a leak starts at the acquire"),
        __failure,
        __msg("Unreleased reference"),
        __msg("Causal path:"),
        __not_msg("(15) if r0 == 0x0"),
        __msg("acquired: owned resource");
    log_of_two_leaks:
        __description("log: one insn acquires twice, each report has its acquire and one id"),
        __failure,
        __msg("Unreleased reference id=4 "),
        __msg("acquired: owned resource (id=4)"),
        __msg("branch: took the false branch"),
        __msg("Unreleased reference id=12 "),
        __msg("acquired: owned resource (id=12)"),
        __not_msg("branch: took the false branch");
    log_of_speculative_state:
        __description("log: no report for a speculative state"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __log_level("2"),
        __msg_unpriv("R7 invalid mem access 'scalar'"),
        __not_msg_unpriv("Verification failed");
    far_rodata:
        __description("a far pointer to .rodata that comes back loads no constant"),
        __success,
        __retval("0"),
        __xlated("r0 = r2");
    far_target:
        __description("barrier: where a far jump lands"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("8: gotol pc+32803"),
        __xlated_unpriv("..."),
        __xlated_unpriv("32812: nospec");
    far_fall:
        __description("barrier: after a far jump"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("8: gotol pc+32804"),
        __xlated_unpriv("9: nospec");
    far_unwind_exit:
        __description("barrier: on the far exit that is out of budget"),
        __success,
        __arch_x86_64,
        __caps_unpriv("39 | 12"),
        __success_unpriv,
        __xlated_unpriv("16: gotol pc+32810"),
        __xlated_unpriv("..."),
        __xlated_unpriv("32827: nospec");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    elem.task: kptr;
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_timer {
    __opaque: [u64; 2],
}

/// An opaque stand-in for the kernel's: only pointed at.
#[allow(non_camel_case_types)]
#[btf]
struct task_struct {}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct elem {
    timer: bpf_timer,
    task: *mut task_struct,
}

bpf_map! {
    array {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const i64,
    }
}

bpf_map! {
    progs {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const i32,
    }
}

bpf_map! {
    timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const elem,
    }
}

bpf_map! {
    ring {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 4096],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut data: [i64; 8] = [0; 8];

#[no_mangle]
#[allow(non_upper_case_globals)]
static bytes: [i8; 4] = [1, 2, 3, 4];

extern "C" {
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
    fn bpf_task_release(a0: *mut c_void);
    fn __bpf_trap();
    fn bpf_throw(a0: u64);
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: nop_cb
extern "C" fn nop_cb() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: inlined_loop
extern "C" fn inlined_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r1 = 2;",
            "r2 = {nop_cb} ll;",
            "r3 = r7;",
            "r4 = 0;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "r3 = 0;",
            "1:",
            "call 181;",
            "r0 = 0;",
            "exit;",
            data = sym data,
            nop_cb = sym nop_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_cb
extern "C" fn store_cb() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r4 + 0) = r7;",
            "if r7 == 3 goto 1f;",
            "*(u64 *)(r4 + 8) = r7;",
            "1:",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 2f;",
            "*(u64 *)(r4 + 0) = r6;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: exit_of_callback
extern "C" fn exit_of_callback() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 16) = r6;",
            "*(u64 *)(r10 - 8) = r7;",
            "r1 = {array} ll;",
            "r2 = {store_cb} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 164;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "r0 = 0;",
            "exit;",
            data = sym data,
            array = sym array,
            store_cb = sym store_cb,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwind_exit
extern "C" fn unwind_exit() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "1:",
            "r1 = *(u64 *)(r6 + 8);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: in_front_of_guard
extern "C" fn in_front_of_guard() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "1:",
            "r1 = r6;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 2f;",
            "r1 = *(u64 *)(r6 + 8);",
            "2:",
            "if r1 > 7 goto 1b;",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: way_of_guard
extern "C" fn way_of_guard() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "call bpf_rcu_read_lock;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "call bpf_rcu_read_unlock;",
            "1:",
            "r1 = *(u64 *)(r6 + 8);",
            "if r1 > 7 goto 1b;",
            "r1 <<= 3;",
            "r6 += r1;",
            "r0 = *(u64 *)(r6 + 0);",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: recurse
extern "C" fn recurse() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r8 = r1;",
            "if r8 == 0 goto 2f;",
            "r9 = r7;",
            "r9 &= 1;",
            "if r9 == 0 goto 1f;",
            "call bpf_rcu_read_lock;",
            "1:",
            "r1 = r8;",
            "r1 += -1;",
            "call {recurse};",
            "if r9 == 0 goto 2f;",
            "call bpf_rcu_read_unlock;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            recurse = sym recurse,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion
extern "C" fn recursion() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "call bpf_rcu_read_lock;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "call bpf_rcu_read_unlock;",
            "1:",
            "r1 = 1;",
            "call {recurse};",
            "r0 = 0;",
            "exit;",
            data = sym data,
            recurse = sym recurse,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: recurse_in_frames
extern "C" fn recurse_in_frames() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call bpf_rcu_read_unlock;",
            "call bpf_rcu_read_lock;",
            "if r6 == 0 goto 1f;",
            "r1 = r6;",
            "r1 += -1;",
            "call {recurse_in_frames};",
            "1:",
            "r0 = 0;",
            "exit;",
            recurse_in_frames = sym recurse_in_frames,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_in_frames
extern "C" fn recursion_in_frames() {
    unsafe {
        core::arch::asm!(
            "call bpf_rcu_read_lock;",
            "r1 = 1;",
            "call {recurse_in_frames};",
            "call bpf_rcu_read_unlock;",
            "r0 = 0;",
            "exit;",
            recurse_in_frames = sym recurse_in_frames,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: unlock_never
extern "C" fn unlock_never() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "goto 2f;",
            "1:",
            "call bpf_rcu_read_unlock;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_call
extern "C" fn behind_call() {
    unsafe {
        core::arch::asm!(
            "call bpf_rcu_read_lock;",
            "call {unlock_never};",
            "r6 = 0;",
            "call bpf_rcu_read_unlock;",
            "r0 = 0;",
            "exit;",
            unlock_never = sym unlock_never,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: never_exits
extern "C" fn never_exits() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r0 = 0;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "exit;",
            "1:",
            "r0 += 1;",
            "goto 1b;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_atomic
extern "C" fn behind_atomic() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 8) = r7;",
            "r1 = r7;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "r1 = r6;",
            "1:",
            "lock *(u64 *)(r10 - 8) += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_fastcall
extern "C" fn behind_fastcall() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 8) = r7;",
            "r1 = r7;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "r1 = r6;",
            "1:",
            "*(u64 *)(r10 - 16) = r1;",
            "call 8;",
            "r1 = *(u64 *)(r10 - 16);",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: throw_if_zero
extern "C" fn throw_if_zero() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 != 0 goto 1f;",
            "call bpf_throw;",
            "1:",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: never_returns
extern "C" fn never_returns() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "if r7 == 5 goto 1f;",
            "r6 = r7;",
            "r1 = 0;",
            "call {throw_if_zero};",
            "r0 = *(u8 *)(r6 + 1);",
            "exit;",
            "1:",
            "r0 = *(u8 *)(r6 + 0);",
            "r1 = 1;",
            "call {throw_if_zero};",
            "r0 = 0;",
            "exit;",
            data = sym data,
            throw_if_zero = sym throw_if_zero,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: other_mask
extern "C" fn other_mask() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r1 = 1;",
            "r2 = 4;",
            "r3 = r6;",
            "if r7 < 9 goto 1f;",
            "r1 = 5;",
            "r2 = r6;",
            "r3 = r7;",
            "r3 &= 15;",
            "1:",
            "if r1 == 5 goto 2f;",
            "r3 += r2;",
            "r0 = *(u8 *)(r3 + 0);",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: bad_timer_cb
extern "C" fn bad_timer_cb() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r0 + 0);",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: timer_never
extern "C" fn timer_never() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 8) = r7;",
            "r1 = {timers} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "goto 2f;",
            "1:",
            "r1 = r0;",
            "r2 = {bad_timer_cb} ll;",
            "call 170;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            timers = sym timers,
            bad_timer_cb = sym bad_timer_cb,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_never
extern "C" fn stack_arg_never() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "goto 2f;",
            "1:",
            ".8byte 0xfff86b7b;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trap_never
extern "C" fn trap_never() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r8 = 0;",
            "r9 = 0;",
            "if r7 == 0 goto 1f;",
            "r8 = 1;",
            "r9 = 5;",
            "1:",
            "if r8 != 0 goto 2f;",
            "if r9 != 0 goto 3f;",
            "2:",
            "r0 = 0;",
            "exit;",
            "3:",
            "call __bpf_trap;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: compare_far
extern "C" fn compare_far() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r2 = *(u32 *)(r1 + 76);",
            "r3 = *(u32 *)(r1 + 80);",
            "r4 = *(u32 *)(r6 + 8);",
            "r2 += 14;",
            "r2 += r4;",
            "if r2 > r3 goto 1f;",
            "*(u64 *)(r6 + 16) = r4;",
            "1:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: compare_near
extern "C" fn compare_near() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r2 = *(u32 *)(r1 + 76);",
            "r3 = *(u32 *)(r1 + 80);",
            "r4 = *(u16 *)(r6 + 8);",
            "r2 += 14;",
            "r2 += r4;",
            "if r2 > r3 goto 1f;",
            "*(u64 *)(r6 + 16) = r4;",
            "1:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: compare_far_loop
extern "C" fn compare_far_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r2 = *(u32 *)(r1 + 76);",
            "r3 = *(u32 *)(r1 + 80);",
            "r0 = 0;",
            "1:",
            "r2 += 0x4000;",
            "if r2 > r3 goto 2f;",
            "r0 += 1;",
            "if r0 < 8 goto 1b;",
            "2:",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_by_trip_count
extern "C" fn far_by_trip_count() {
    unsafe {
        core::arch::asm!(
            "r7 = 0;",
            "*(u64 *)(r10 - 8) = r7;",
            "r1 = {timers} ll;",
            "r2 = r10;",
            "r2 += -8;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r6 += 16;",
            "1:",
            "r8 = r6;",
            "r6 += 0x7fffffff;",
            "r6 += 0x7fffffff;",
            "r6 += 2;",
            "if r7 == 1 goto 2f;",
            "r1 = r6;",
            "r2 = 0;",
            "call 194;",
            "if r0 == 0 goto 3f;",
            "r1 = r0;",
            "call bpf_task_release;",
            "3:",
            "r6 = r8;",
            "r6 += 8;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            timers = sym timers,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp.w"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: access_far
extern "C" fn access_far() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r1 + 0);",
            "r6 += 0x7fffffff;",
            "r6 += 0x7fffffff;",
            "r6 += 2;",
            "r0 = *(u8 *)(r6 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moves_up
extern "C" fn moves_up() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r2 = r6;",
            "1:",
            "r2 += 1;",
            "r0 = *(u64 *)(r6 + 8);",
            "if r0 != 0 goto 1b;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moves_down
extern "C" fn moves_down() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r2 = r6;",
            "1:",
            "r2 += -1;",
            "r0 = *(u64 *)(r6 + 8);",
            "if r0 != 0 goto 1b;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "iter/bpf_map_elem"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_never
extern "C" fn tail_call_never() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 7;",
            "r7 = 0;",
            "r8 = 0;",
            "if w0 & 1 goto 1f;",
            "r7 = 1;",
            "r8 = 5;",
            "1:",
            "if r7 != 0 goto 9f;",
            "if r8 == 0 goto 9f;",
            "r1 = r6;",
            "r2 = {progs} ll;",
            "r3 = 0;",
            "call 12;",
            "9:",
            "r0 = 0;",
            "exit;",
            progs = sym progs,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_global
extern "C" fn calls_global() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "call {global_func};",
            "exit;",
            global_func = sym global_func,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: one_by_one
extern "C" fn one_by_one() {
    unsafe {
        core::arch::asm!(
            "r9 = *(u32 *)(r1 + 76);",
            "r6 = *(u32 *)(r1 + 80);",
            "call {calls_global};",
            "r1 = 7;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 8;",
            "r1 = *(u64 *)(r10 - 8);",
            "if r9 > r6 goto 9f;",
            "call 7;",
            "r7 = 0;",
            "r8 = 0;",
            "if w0 & 1 goto 1f;",
            "r7 = 1;",
            "r8 = 5;",
            "1:",
            "if r7 != 0 goto 9f;",
            "if r8 == 0 goto 9f;",
            "r0 = *(u64 *)(r10 - 8);",
            "9:",
            "r0 = 0;",
            "exit;",
            calls_global = sym calls_global,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_dropped_path
extern "C" fn log_of_dropped_path() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r3 = *(u64 *)(r6 + 16);",
            "if r3 < 2 goto 2f;",
            "r2 = *(u64 *)(r6 + 8);",
            "r2 &= 63;",
            "r2 += -32;",
            "r9 = 0;",
            "if r7 < 5 goto 1f;",
            "r2 = *(u64 *)(r6 + 8);",
            "r9 = 64;",
            "1:",
            "if r2 != r3 goto 2f;",
            "if r2 > 40 goto 2f;",
            "r4 = r6;",
            "r4 += r2;",
            "r0 = *(u8 *)(r4 - 2);",
            "r6 += r9;",
            "r0 = *(u64 *)(r6 + 0);",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_leak
extern "C" fn log_of_leak() {
    unsafe {
        core::arch::asm!(
            "r1 = {ring} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto 1f;",
            "r0 = 0;",
            "1:",
            "exit;",
            ring = sym ring,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: reserve
extern "C" fn reserve() {
    unsafe {
        core::arch::asm!(
            "r1 = {ring} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "call 131;",
            "exit;",
            ring = sym ring,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_two_leaks
extern "C" fn log_of_two_leaks() {
    unsafe {
        core::arch::asm!(
            "call {reserve};",
            "if r0 == 0 goto 1f;",
            "call {reserve};",
            "1:",
            "r0 = 0;",
            "exit;",
            reserve = sym reserve,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: log_of_speculative_state
extern "C" fn log_of_speculative_state() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r0 = *(u64 *)(r7 + 0);",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_rodata
extern "C" fn far_rodata() {
    unsafe {
        core::arch::asm!(
            "r1 = {bytes} ll;",
            "r1 += 0x20000001;",
            "r1 += -0x1fffffff;",
            "r2 = *(u8 *)(r1 + 0);",
            "r3 = 2;",
            "r3 *= 2;",
            "r0 = 0;",
            "if r2 != r3 goto 1f;",
            "r0 = r2;",
            "1:",
            "exit;",
            bytes = sym bytes,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_target
extern "C" fn far_target() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r8 = r7;",
            "r5 = r7;",
            "r5 &= 1;",
            "if r5 > 1 goto 1f;",
            "r8 = r6;",
            "r2 = r7;",
            "r3 = r7;",
            ".rept 8200;",
            "r2 /= r3;",
            ".endr;",
            "1:",
            "r0 = *(u64 *)(r8 + 8);",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_fall
extern "C" fn far_fall() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "r8 = r6;",
            "if r7 == 5 goto 1f;",
            "r8 = r7;",
            "1:",
            "if r7 != 5 goto 2f;",
            "r0 = *(u64 *)(r8 + 8);",
            "r2 = r7;",
            "r3 = r7;",
            ".rept 8200;",
            "r2 /= r3;",
            ".endr;",
            "2:",
            "r0 = 0;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_unwind_exit
extern "C" fn far_unwind_exit() {
    unsafe {
        core::arch::asm!(
            "r6 = {data} ll;",
            "r7 = *(u64 *)(r6 + 0);",
            "1:",
            "r1 = *(u64 *)(r6 + 8);",
            "if r1 != 0 goto 1b;",
            "r2 = r7;",
            "r3 = r7;",
            ".rept 8200;",
            "r2 /= r3;",
            ".endr;",
            "r0 = 1;",
            "exit;",
            data = sym data,
            options(nostack)
        );
    }
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        bpf_task_release(core::ptr::null_mut());
        __bpf_trap();
        bpf_throw(0);
    }
}

include!("hand/verifier_barrier.rs");

bpf_object!("GPL");
