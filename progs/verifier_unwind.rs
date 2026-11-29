// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_unwind.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_unwind.rs
// (include!d below): async_callback_unwinds, exception_cb_unwinds, exception_callback_unwinds.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_unwind` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: may_unwind far_pad_returns far_pad_unwinds passes_on always_unwinds never_unwinds global_returns global_unwinds callee_returns callee_unwinds two_frames_return two_frames_unwind pad_sees_callee_saved pad_reads_r3 main_prog_unwinds main_prog_unwinds_no_r0 callee_never_returns callee_never_unwinds pad_unlocks pad_does_not_unlock same_regs no_pruning_after_the_call ctx_or_unwind speculative_fall_through calls_global_returns calls_global_unwinds global_pad_is_checked global_never_unwinds calls_global_never_unwinds shared_pad global_no_unwind_goto static_no_unwind_goto static_does_not_get_there callx_returns callx_unwinds unwind_goto_after_mov unwind_goto_first unwind_goto_after_helper unwind_goto_after_kfunc jump_to_unwind_goto unwind_goto_reserved jcond_unknown exit_unknown cb_unwinds callback_unwinds async_cb_unwinds async_callback_unwinds exception_cb_unwinds exception_callback_unwinds cb_catches callback_catches does_tail_call tail_call_in_subprog does_ld_abs ld_abs_in_subprog jit may_unwind_big_stack private_stack_unwinds private_stack_returns __kfunc_btf_root

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    far_pad_returns:
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("7"),
        __load_if_JITed;
    far_pad_unwinds:
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("105"),
        __load_if_JITed;
    callee_returns:
        __description("unwind: the callee returns"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    callee_unwinds:
        __description("unwind: the callee unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("42");
    two_frames_return:
        __description("unwind: return through two frames"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("8");
    two_frames_unwind:
        __description("unwind: unwind through two frames, r0 reaches the pad"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("15");
    pad_sees_callee_saved:
        __description("unwind: r6-r9 and the stack are intact in the pad"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("1111");
    pad_reads_r3:
        __description("unwind: r1-r5 are not readable in the pad"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("R3 !read_ok");
    main_prog_unwinds:
        __description("unwind: unwind_exit of the main prog is exit"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("3");
    main_prog_unwinds_no_r0:
        __description("unwind: unwind_exit of the main prog needs r0"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("R0 !read_ok");
    callee_never_returns:
        __description("unwind: the callee never returns"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("42"),
        __xlated("0: call pc+4"),
        __xlated("1: unwind_goto pc+1"),
        __xlated("2: goto pc-1"),
        __xlated("3: r0 = 42"),
        __xlated("4: exit");
    callee_never_unwinds:
        __description("unwind: the callee never unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7"),
        __xlated("0: call pc+1"),
        __xlated("1: exit"),
        __xlated("2: r0 = 7"),
        __xlated("3: exit");
    pad_unlocks:
        __description("unwind: the pad drops what the frame owns"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("42");
    pad_does_not_unlock:
        __description("unwind: the pad is checked like any other code"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("in main prog cannot be used inside bpf_rcu_read_lock-ed region");
    no_pruning_after_the_call:
        __description("unwind: the way the callee left is a part of the state"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("R0 invalid mem access 'scalar'"),
        __flag("BPF_F_TEST_STATE_FREQ");
    speculative_fall_through:
        __description("unwind: what follows unwind_goto runs speculatively"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("50"),
        __success_unpriv,
        __retval_unpriv("50"),
        __caps_unpriv("39"),
        __xlated_unpriv("unwind_goto pc+{{.*}}"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r0 = *(u32 *)(r0 +{{.*}})");
    calls_global_returns:
        __description("unwind: a global subprog returns"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    calls_global_unwinds:
        __description("unwind: a global subprog unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("15");
    global_pad_is_checked:
        __description("unwind: the pad of a call of a global subprog is always checked"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("R0 invalid mem access 'scalar'");
    calls_global_never_unwinds:
        __description("unwind: a global subprog that cannot unwind"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    shared_pad:
        __description("unwind: a pad shared with a call of a subprog that cannot unwind"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    global_no_unwind_goto:
        __description("unwind: no unwind_goto after a call of a global subprog"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("no unwind_goto after the call of global_returns()");
    static_no_unwind_goto:
        __description("unwind: no unwind_goto after a call of a static subprog"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("unwind_exit, but no unwind_goto after the call at insn 1");
    static_does_not_get_there:
        __description("unwind: no unwind_goto is fine when the callee doesn't unwind"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    callx_returns:
        __description("unwind: callx, the callee returns"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    callx_unwinds:
        __description("unwind: callx, the callee unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("42");
    unwind_goto_after_mov:
        __description("unwind: unwind_goto after a plain insn"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("unwind_goto at insn 1 doesn't follow a call of a subprog");
    unwind_goto_first:
        __description("unwind: unwind_goto is the first insn"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("unwind_goto at insn 0 doesn't follow a call of a subprog");
    unwind_goto_after_helper:
        __description("unwind: unwind_goto after a call of a helper"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("unwind_goto at insn 1 doesn't follow a call of a subprog");
    unwind_goto_after_kfunc:
        __description("unwind: unwind_goto after a call of a kfunc"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("unwind_goto at insn 1 doesn't follow a call of a subprog");
    jump_to_unwind_goto:
        __description("unwind: jump to unwind_goto"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("jump to unwind_goto at insn 3");
    unwind_goto_reserved:
        __description("unwind: reserved fields of unwind_goto"),
        __failure,
        __msg("invalid may_goto imm 1");
    jcond_unknown:
        __description("unwind: unknown kind of jcond"),
        __failure,
        __msg("invalid may_goto imm 0");
    exit_unknown:
        __description("unwind: unknown kind of exit"),
        __failure,
        __msg("BPF_EXIT uses reserved fields");
    callback_unwinds:
        __description("unwind: callback unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __failure,
        __msg("callback cannot unwind");
    async_callback_unwinds:
        __description("unwind: async callback unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("0");
    exception_callback_unwinds:
        __description("unwind: exception callback unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    callback_catches:
        __description("unwind: callback catches"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("3");
    tail_call_in_subprog:
        __description("unwind: tail call in a subprog that can unwind"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    ld_abs_in_subprog:
        __description("unwind: ld_abs in a subprog that can unwind"),
        __arch_x86_64,
        __arch_arm64,
        __load_if_JITed,
        __success,
        __retval("7");
    jit:
        __description("unwind: jit"),
        __success,
        __retval("42"),
        __load_if_JITed,
        __arch_x86_64,
        __jited("\tmovl\t$0x1234, %esi"),
        __jited("..."),
        __jited("\tcallq\t0x{{.*}}"),
        __jited("\tmovl\t$0x7, %eax"),
        __jited("..."),
        __jited("\tmovl\t$0x5, %eax"),
        __jited("\tpushq\t%rax"),
        __jited("\tpushq\t%rsi"),
        __jited("\tmovq\t0x8(%rbp), %rdi"),
        __jited("..."),
        __jited("\tcallq\t0x{{.*}}"),
        __jited("\tmovq\t%rax, 0x8(%rbp)"),
        __jited("\tpopq\t%rsi"),
        __jited("\tpopq\t%rax"),
        __arch_arm64,
        __jited("\tmov\tx1, #0x1234"),
        __jited("\tbl\t{{.*}}"),
        __jited("\tmov\tx8, x0"),
        __jited("\tmov\tx8, #0x7"),
        __jited("..."),
        __jited("\tmov\tx8, #0x5"),
        __jited("\tstp\tx8, x1, [sp, #-0x10]!"),
        __jited("\tldr\tx0, [x29, #0x8]"),
        __jited("..."),
        __jited("\tmov\tx10, x0"),
        __jited("\tldp\tx8, x1, [sp], #0x10"),
        __jited("..."),
        __jited("\tadd\tx30, x30, x10"),
        __jited("\tret");
    private_stack_unwinds:
        __description("unwind: private stack, the callee unwinds"),
        __success,
        __retval("47"),
        __load_if_JITed,
        __arch_x86_64,
        __jited("\tmovl\t$0x1234, %esi"),
        __jited("\tpushq\t%r9"),
        __jited("..."),
        __jited("\tcallq\t0x{{.*}}"),
        __jited("\tpopq\t%r9"),
        __jited("\tjmp\tL{{.*}}"),
        __jited("\tpopq\t%r9"),
        __jited("\tjmp\tL{{.*}}"),
        __arch_arm64;
    private_stack_returns:
        __description("unwind: private stack, the callee returns"),
        __success,
        __retval("49"),
        __load_if_JITed,
        __arch_x86_64,
        __arch_arm64;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon26 {
    flow_keys: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon30 {
    sk: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct __sk_buff {
    len: u32,
    pkt_type: u32,
    mark: u32,
    queue_mapping: u32,
    protocol: u32,
    vlan_present: u32,
    vlan_tci: u32,
    vlan_proto: u32,
    priority: u32,
    ingress_ifindex: u32,
    ifindex: u32,
    tc_index: u32,
    cb: [u32; 5],
    hash: u32,
    tc_classid: u32,
    data: u32,
    data_end: u32,
    napi_id: u32,
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    data_meta: u32,
    __anon26: __sk_buff__anon26,
    tstamp: u64,
    wire_len: u32,
    gso_segs: u32,
    __anon30: __sk_buff__anon30,
    gso_size: u32,
    tstamp_type: u8,
    hwtstamp: u64,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_timer {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct timer_elem {
    t: bpf_timer,
}

bpf_map! {
    timer_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const timer_elem,
    }
}

bpf_map! {
    prog_array {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut zero: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut one: u64 = 1;

extern "C" {
    fn bpf_throw(a0: u64);
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_unwind
extern "C" fn may_unwind() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "if r1 != 0 goto 1f;",
            "r0 = 7;",
            "exit;",
            "1:",
            "r0 = 5;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pad_returns
extern "C" fn far_pad_returns() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r1 = r6;",
            "r1 -= 64;",
            "call {may_unwind};",
            ".8byte 537530597;",
            "r7 = 1;",
            ".rept 8200;",
            "r7 /= r6;",
            ".endr;",
            "exit;",
            "r0 += 100;",
            "exit;",
            may_unwind = sym may_unwind,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_pad_unwinds
extern "C" fn far_pad_unwinds() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r1 = r6;",
            "r1 -= 0;",
            "call {may_unwind};",
            ".8byte 537530597;",
            "r7 = 1;",
            ".rept 8200;",
            "r7 /= r6;",
            ".endr;",
            "exit;",
            "r0 += 100;",
            "exit;",
            may_unwind = sym may_unwind,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: passes_on
extern "C" fn passes_on() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call {may_unwind};",
            ".8byte 135397;",
            "r0 += 1;",
            "exit;",
            ".8byte 4245;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: always_unwinds
extern "C" fn always_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 5;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: never_unwinds
extern "C" fn never_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 7;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_returns
extern "C" fn global_returns() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = {zero} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "if r1 != 0 goto 1f;",
            "r0 = 7;",
            "exit;",
            "1:",
            "r0 = 5;",
            ".8byte 4245;",
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_unwinds
extern "C" fn global_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = {one} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "if r1 != 0 goto 1f;",
            "r0 = 7;",
            "exit;",
            "1:",
            "r0 = 5;",
            ".8byte 4245;",
            one = sym one,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_returns
extern "C" fn callee_returns() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r1 -= 64;",
            "call {may_unwind};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_unwinds
extern "C" fn callee_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "call {may_unwind};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_frames_return
extern "C" fn two_frames_return() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r1 -= 64;",
            "call {passes_on};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            passes_on = sym passes_on,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_frames_unwind
extern "C" fn two_frames_unwind() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "call {passes_on};",
            ".8byte 69861;",
            "exit;",
            "r0 += 10;",
            "exit;",
            passes_on = sym passes_on,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pad_sees_callee_saved
extern "C" fn pad_sees_callee_saved() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r6 = 1;",
            "r7 = 10;",
            "r8 = 100;",
            "r9 = 400;",
            "*(u64 *)(r10 - 8) = 600;",
            "call {passes_on};",
            ".8byte 135397;",
            "r0 = 0;",
            "exit;",
            "r0 = r6;",
            "r0 += r7;",
            "r0 += r8;",
            "r0 += r9;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            passes_on = sym passes_on,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pad_reads_r3
extern "C" fn pad_reads_r3() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r3 = 0;",
            "call {always_unwinds};",
            ".8byte 69861;",
            "exit;",
            "r0 = r3;",
            "exit;",
            always_unwinds = sym always_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: main_prog_unwinds
extern "C" fn main_prog_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 3;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: main_prog_unwinds_no_r0
extern "C" fn main_prog_unwinds_no_r0() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_never_returns
extern "C" fn callee_never_returns() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {always_unwinds};",
            ".8byte 135397;",
            "r0 = 1;",
            "exit;",
            "r0 = 42;",
            "exit;",
            always_unwinds = sym always_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_never_unwinds
extern "C" fn callee_never_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {never_unwinds};",
            ".8byte 69861;",
            "exit;",
            "r0 = *(u64 *)(r0 + 0);",
            "exit;",
            never_unwinds = sym never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pad_unlocks
extern "C" fn pad_unlocks() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "call {bpf_rcu_read_lock};",
            "r1 = r6;",
            "call {may_unwind};",
            ".8byte 200933;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 0;",
            "exit;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 42;",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pad_does_not_unlock
extern "C" fn pad_does_not_unlock() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "call {bpf_rcu_read_lock};",
            "r1 = r6;",
            "call {may_unwind};",
            ".8byte 200933;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 0;",
            "exit;",
            "r0 = 42;",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_regs
extern "C" fn same_regs() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r1 != 0 goto 1f;",
            "exit;",
            "1:",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_pruning_after_the_call
extern "C" fn no_pruning_after_the_call() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "call {same_regs};",
            ".8byte 69861;",
            "exit;",
            "r0 = *(u64 *)(r0 + 0);",
            "exit;",
            same_regs = sym same_regs,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: ctx_or_unwind
extern "C" fn ctx_or_unwind() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = *(u32 *)(r1 + 0);",
            "if r2 > 100 goto 1f;",
            "r0 = r1;",
            "exit;",
            "1:",
            "r0 = 0;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: speculative_fall_through
extern "C" fn speculative_fall_through() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {ctx_or_unwind};",
            ".8byte 135397;",
            "r0 = *(u32 *)(r0 + 0);",
            "exit;",
            "r0 = 42;",
            "exit;",
            ctx_or_unwind = sym ctx_or_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_global_returns
extern "C" fn calls_global_returns() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {global_returns};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            global_returns = sym global_returns,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_global_unwinds
extern "C" fn calls_global_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {global_unwinds};",
            ".8byte 69861;",
            "exit;",
            "r0 += 10;",
            "exit;",
            global_unwinds = sym global_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_pad_is_checked
extern "C" fn global_pad_is_checked() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {global_returns};",
            ".8byte 69861;",
            "exit;",
            "r0 = *(u64 *)(r0 + 0);",
            "exit;",
            global_returns = sym global_returns,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_never_unwinds
extern "C" fn global_never_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 7;",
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
// BPF_NAKED: calls_global_never_unwinds
extern "C" fn calls_global_never_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {global_never_unwinds};",
            "exit;",
            global_never_unwinds = sym global_never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shared_pad
extern "C" fn shared_pad() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = 1;",
            "call {global_returns};",
            ".8byte 266469;",
            "r6 = 2;",
            "call {global_never_unwinds};",
            ".8byte 69861;",
            "exit;",
            "r0 = r6;",
            "exit;",
            global_returns = sym global_returns,
            global_never_unwinds = sym global_never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_no_unwind_goto
extern "C" fn global_no_unwind_goto() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {global_returns};",
            "exit;",
            global_returns = sym global_returns,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: static_no_unwind_goto
extern "C" fn static_no_unwind_goto() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "call {may_unwind};",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: static_does_not_get_there
extern "C" fn static_does_not_get_there() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "call {may_unwind};",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_returns
extern "C" fn callx_returns() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r1 -= 64;",
            "r6 = {may_unwind} ll;",
            "callx r6;",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_unwinds
extern "C" fn callx_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r6 = {may_unwind} ll;",
            "callx r6;",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwind_goto_after_mov
extern "C" fn unwind_goto_after_mov() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            ".8byte 4325;",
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
// BPF_NAKED: unwind_goto_first
extern "C" fn unwind_goto_first() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 4325;",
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
// BPF_NAKED: unwind_goto_after_helper
extern "C" fn unwind_goto_after_helper() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            ".8byte 4325;",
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
// BPF_NAKED: unwind_goto_after_kfunc
extern "C" fn unwind_goto_after_kfunc() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {bpf_rcu_read_lock};",
            ".8byte 4325;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 0;",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump_to_unwind_goto
extern "C" fn jump_to_unwind_goto() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r1 != 0 goto 1f;",
            "call {never_unwinds};",
            "1:",
            ".8byte 4325;",
            "exit;",
            never_unwinds = sym never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwind_goto_reserved
extern "C" fn unwind_goto_reserved() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {never_unwinds};",
            ".8byte 4294971621;",
            "exit;",
            never_unwinds = sym never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jcond_unknown
extern "C" fn jcond_unknown() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {never_unwinds};",
            ".8byte 8421;",
            "exit;",
            never_unwinds = sym never_unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: exit_unknown
extern "C" fn exit_unknown() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            ".8byte 8341;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: cb_unwinds
extern "C" fn cb_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r1 != 0 goto 1f;",
            "exit;",
            "1:",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_unwinds
extern "C" fn callback_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 3;",
            "r2 = {cb_unwinds};",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "exit;",
            cb_unwinds = in(reg) cb_unwinds as usize,
            out("r0") ret,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: async_cb_unwinds
extern "C" fn async_cb_unwinds() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: cb_catches
extern "C" fn cb_catches() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call {may_unwind};",
            ".8byte 4325;",
            "r0 = 0;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_catches
extern "C" fn callback_catches() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 3;",
            "r2 = {cb_catches};",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "exit;",
            cb_catches = in(reg) cb_catches as usize,
            out("r0") ret,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: does_tail_call
extern "C" fn does_tail_call() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r2 = {prog_array} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 7;",
            "if r6 == 64 goto 1f;",
            ".8byte 4245;",
            "1:",
            "exit;",
            prog_array = sym prog_array,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_in_subprog
extern "C" fn tail_call_in_subprog() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {does_tail_call};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            does_tail_call = sym does_tail_call,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: does_ld_abs
extern "C" fn does_ld_abs() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r0 = *(u8 *)skb[1000];",
            "r0 = 5;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ld_abs_in_subprog
extern "C" fn ld_abs_in_subprog() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {does_ld_abs};",
            ".8byte 135397;",
            "r0 += 7;",
            "exit;",
            "r0 = 42;",
            "exit;",
            does_ld_abs = sym does_ld_abs,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jit
extern "C" fn jit() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u32 *)(r1 + 0);",
            "r2 = 0x1234;",
            "call {may_unwind};",
            ".8byte 135397;",
            "r0 = 7;",
            "exit;",
            "r0 = 42;",
            "exit;",
            may_unwind = sym may_unwind,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_unwind_big_stack
extern "C" fn may_unwind_big_stack() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 200) = r1;",
            "if r1 != 0 goto 1f;",
            "r0 = 7;",
            "exit;",
            "1:",
            "r0 = 5;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: private_stack_unwinds
extern "C" fn private_stack_unwinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 200) = 42;",
            "r1 = {one} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = 0x1234;",
            "call {may_unwind_big_stack};",
            ".8byte 69861;",
            "exit;",
            "r1 = *(u64 *)(r10 - 200);",
            "r0 += r1;",
            "exit;",
            one = sym one,
            may_unwind_big_stack = sym may_unwind_big_stack,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: private_stack_returns
extern "C" fn private_stack_returns() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 200) = 42;",
            "r1 = {zero} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "call {may_unwind_big_stack};",
            ".8byte 200933;",
            "r1 = *(u64 *)(r10 - 200);",
            "r0 += r1;",
            "exit;",
            "r0 = 0;",
            "exit;",
            zero = sym zero,
            may_unwind_big_stack = sym may_unwind_big_stack,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
    }
}

include!("hand/verifier_unwind.rs");

bpf_object!("GPL");
