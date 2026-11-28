// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/test_global_func_deep_stack.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/test_global_func_deep_stack.rs
// (include!d below): f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, global_func_many_chains, global_func_deep_stack_success, global_func_deep_stack_fail, global_func_deep_stack_fail_large.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py test_global_func_deep_stack` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 f23 f24 f25 f26 f27 f28 f29 f30 f31 f32 f33 f34 f35 f36 f37 either0 either1 either2 either3 either4 either5 either6 either7 either8 either9 either10 either11 either12 either13 either14 either15 either16 either17 either18 either19 either20 either21 either22 either23 either24 either25 either26 either27 either28 either29 either30 either31 either32 global_func_many_chains fs0 fs1 fs2 fs3 fs4 fs5 fs6 fs7 fs8 fs9 fs10 fs11 fs12 fs13 fs14 fs15 fs16 fs17 fs18 fs19 fs20 fs21 fs22 fs23 fs24 fs25 fs26 fs27 fs28 fs29 fs30 fs31 static_func_deep_stack_second_caller static_func_deep_stack_dead_call fm0 fm1 fm2 fm3 fm4 fm5 fm6 fm7 fm8 fm9 fm10 fm11 fm12 fm13 fm14 fm15 fm16 fm17 fm18 fm19 fm20 fm21 fm22 fm23 fm24 fm25 fm26 fm27 fm28 fm29 fm30 static_func_deep_stack_marks global_func_deep_stack_success global_func_deep_stack_fail global_func_deep_stack_fail_large

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{test_tags};
use core::ffi::c_void;

test_tags! {
    global_func_many_chains:
        __success,
        __load_if_JITed;
    static_func_deep_stack_second_caller:
        __failure,
        __msg("the call stack of 32 frames is too deep !"),
        __load_if_JITed;
    static_func_deep_stack_dead_call:
        __success,
        __load_if_JITed;
    static_func_deep_stack_marks:
        __failure,
        __msg("R2 invalid mem access 'scalar'"),
        __flag("BPF_F_TEST_STATE_FREQ");
    global_func_deep_stack_success:
        __success;
    global_func_deep_stack_fail:
        __load_if_no_large_stack,
        __failure,
        __msg("combined stack size of 34 calls");
    global_func_deep_stack_fail_large:
        __failure,
        __msg("combined stack size of {{[0-9]+}} calls");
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

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either0
extern "C" fn either0() -> i32 {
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

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either1
extern "C" fn either1() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either0};",
            "goto +1;",
            "call {either0};",
            "r0 = 0;",
            "exit;",
            either0 = sym either0,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either2
extern "C" fn either2() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either1};",
            "goto +1;",
            "call {either1};",
            "r0 = 0;",
            "exit;",
            either1 = sym either1,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either3
extern "C" fn either3() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either2};",
            "goto +1;",
            "call {either2};",
            "r0 = 0;",
            "exit;",
            either2 = sym either2,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either4
extern "C" fn either4() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either3};",
            "goto +1;",
            "call {either3};",
            "r0 = 0;",
            "exit;",
            either3 = sym either3,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either5
extern "C" fn either5() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either4};",
            "goto +1;",
            "call {either4};",
            "r0 = 0;",
            "exit;",
            either4 = sym either4,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either6
extern "C" fn either6() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either5};",
            "goto +1;",
            "call {either5};",
            "r0 = 0;",
            "exit;",
            either5 = sym either5,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either7
extern "C" fn either7() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either6};",
            "goto +1;",
            "call {either6};",
            "r0 = 0;",
            "exit;",
            either6 = sym either6,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either8
extern "C" fn either8() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either7};",
            "goto +1;",
            "call {either7};",
            "r0 = 0;",
            "exit;",
            either7 = sym either7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either9
extern "C" fn either9() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either8};",
            "goto +1;",
            "call {either8};",
            "r0 = 0;",
            "exit;",
            either8 = sym either8,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either10
extern "C" fn either10() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either9};",
            "goto +1;",
            "call {either9};",
            "r0 = 0;",
            "exit;",
            either9 = sym either9,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either11
extern "C" fn either11() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either10};",
            "goto +1;",
            "call {either10};",
            "r0 = 0;",
            "exit;",
            either10 = sym either10,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either12
extern "C" fn either12() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either11};",
            "goto +1;",
            "call {either11};",
            "r0 = 0;",
            "exit;",
            either11 = sym either11,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either13
extern "C" fn either13() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either12};",
            "goto +1;",
            "call {either12};",
            "r0 = 0;",
            "exit;",
            either12 = sym either12,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either14
extern "C" fn either14() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either13};",
            "goto +1;",
            "call {either13};",
            "r0 = 0;",
            "exit;",
            either13 = sym either13,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either15
extern "C" fn either15() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either14};",
            "goto +1;",
            "call {either14};",
            "r0 = 0;",
            "exit;",
            either14 = sym either14,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either16
extern "C" fn either16() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either15};",
            "goto +1;",
            "call {either15};",
            "r0 = 0;",
            "exit;",
            either15 = sym either15,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either17
extern "C" fn either17() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either16};",
            "goto +1;",
            "call {either16};",
            "r0 = 0;",
            "exit;",
            either16 = sym either16,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either18
extern "C" fn either18() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either17};",
            "goto +1;",
            "call {either17};",
            "r0 = 0;",
            "exit;",
            either17 = sym either17,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either19
extern "C" fn either19() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either18};",
            "goto +1;",
            "call {either18};",
            "r0 = 0;",
            "exit;",
            either18 = sym either18,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either20
extern "C" fn either20() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either19};",
            "goto +1;",
            "call {either19};",
            "r0 = 0;",
            "exit;",
            either19 = sym either19,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either21
extern "C" fn either21() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either20};",
            "goto +1;",
            "call {either20};",
            "r0 = 0;",
            "exit;",
            either20 = sym either20,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either22
extern "C" fn either22() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either21};",
            "goto +1;",
            "call {either21};",
            "r0 = 0;",
            "exit;",
            either21 = sym either21,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either23
extern "C" fn either23() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either22};",
            "goto +1;",
            "call {either22};",
            "r0 = 0;",
            "exit;",
            either22 = sym either22,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either24
extern "C" fn either24() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either23};",
            "goto +1;",
            "call {either23};",
            "r0 = 0;",
            "exit;",
            either23 = sym either23,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either25
extern "C" fn either25() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either24};",
            "goto +1;",
            "call {either24};",
            "r0 = 0;",
            "exit;",
            either24 = sym either24,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either26
extern "C" fn either26() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either25};",
            "goto +1;",
            "call {either25};",
            "r0 = 0;",
            "exit;",
            either25 = sym either25,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either27
extern "C" fn either27() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either26};",
            "goto +1;",
            "call {either26};",
            "r0 = 0;",
            "exit;",
            either26 = sym either26,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either28
extern "C" fn either28() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either27};",
            "goto +1;",
            "call {either27};",
            "r0 = 0;",
            "exit;",
            either27 = sym either27,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either29
extern "C" fn either29() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either28};",
            "goto +1;",
            "call {either28};",
            "r0 = 0;",
            "exit;",
            either28 = sym either28,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either30
extern "C" fn either30() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either29};",
            "goto +1;",
            "call {either29};",
            "r0 = 0;",
            "exit;",
            either29 = sym either29,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either31
extern "C" fn either31() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either30};",
            "goto +1;",
            "call {either30};",
            "r0 = 0;",
            "exit;",
            either30 = sym either30,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: either32
extern "C" fn either32() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 == 0 goto +2;",
            "call {either31};",
            "goto +1;",
            "call {either31};",
            "r0 = 0;",
            "exit;",
            either31 = sym either31,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs0
extern "C" fn fs0() -> i32 {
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

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs1
extern "C" fn fs1() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs0};",
            "r0 = 0;",
            "exit;",
            fs0 = sym fs0,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs2
extern "C" fn fs2() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs1};",
            "r0 = 0;",
            "exit;",
            fs1 = sym fs1,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs3
extern "C" fn fs3() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs2};",
            "r0 = 0;",
            "exit;",
            fs2 = sym fs2,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs4
extern "C" fn fs4() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs3};",
            "r0 = 0;",
            "exit;",
            fs3 = sym fs3,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs5
extern "C" fn fs5() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs4};",
            "r0 = 0;",
            "exit;",
            fs4 = sym fs4,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs6
extern "C" fn fs6() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs5};",
            "r0 = 0;",
            "exit;",
            fs5 = sym fs5,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs7
extern "C" fn fs7() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs6};",
            "r0 = 0;",
            "exit;",
            fs6 = sym fs6,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs8
extern "C" fn fs8() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs7};",
            "r0 = 0;",
            "exit;",
            fs7 = sym fs7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs9
extern "C" fn fs9() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs8};",
            "r0 = 0;",
            "exit;",
            fs8 = sym fs8,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs10
extern "C" fn fs10() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs9};",
            "r0 = 0;",
            "exit;",
            fs9 = sym fs9,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs11
extern "C" fn fs11() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs10};",
            "r0 = 0;",
            "exit;",
            fs10 = sym fs10,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs12
extern "C" fn fs12() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs11};",
            "r0 = 0;",
            "exit;",
            fs11 = sym fs11,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs13
extern "C" fn fs13() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs12};",
            "r0 = 0;",
            "exit;",
            fs12 = sym fs12,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs14
extern "C" fn fs14() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs13};",
            "r0 = 0;",
            "exit;",
            fs13 = sym fs13,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs15
extern "C" fn fs15() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs14};",
            "r0 = 0;",
            "exit;",
            fs14 = sym fs14,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs16
extern "C" fn fs16() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs15};",
            "r0 = 0;",
            "exit;",
            fs15 = sym fs15,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs17
extern "C" fn fs17() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs16};",
            "r0 = 0;",
            "exit;",
            fs16 = sym fs16,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs18
extern "C" fn fs18() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs17};",
            "r0 = 0;",
            "exit;",
            fs17 = sym fs17,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs19
extern "C" fn fs19() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs18};",
            "r0 = 0;",
            "exit;",
            fs18 = sym fs18,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs20
extern "C" fn fs20() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs19};",
            "r0 = 0;",
            "exit;",
            fs19 = sym fs19,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs21
extern "C" fn fs21() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs20};",
            "r0 = 0;",
            "exit;",
            fs20 = sym fs20,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs22
extern "C" fn fs22() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs21};",
            "r0 = 0;",
            "exit;",
            fs21 = sym fs21,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs23
extern "C" fn fs23() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs22};",
            "r0 = 0;",
            "exit;",
            fs22 = sym fs22,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs24
extern "C" fn fs24() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs23};",
            "r0 = 0;",
            "exit;",
            fs23 = sym fs23,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs25
extern "C" fn fs25() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs24};",
            "r0 = 0;",
            "exit;",
            fs24 = sym fs24,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs26
extern "C" fn fs26() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs25};",
            "r0 = 0;",
            "exit;",
            fs25 = sym fs25,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs27
extern "C" fn fs27() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs26};",
            "r0 = 0;",
            "exit;",
            fs26 = sym fs26,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs28
extern "C" fn fs28() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs27};",
            "r0 = 0;",
            "exit;",
            fs27 = sym fs27,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs29
extern "C" fn fs29() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs28};",
            "r0 = 0;",
            "exit;",
            fs28 = sym fs28,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs30
extern "C" fn fs30() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs29};",
            "r0 = 0;",
            "exit;",
            fs29 = sym fs29,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fs31
extern "C" fn fs31() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto +2;",
            "r1 += -1;",
            "call {fs30};",
            "r0 = 0;",
            "exit;",
            fs30 = sym fs30,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: static_func_deep_stack_second_caller
extern "C" fn static_func_deep_stack_second_caller() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 15;",
            "call {fs15};",
            "r1 = 15;",
            "call {fs31};",
            "r1 = 1;",
            "call {fs16};",
            "exit;",
            fs15 = sym fs15,
            fs31 = sym fs31,
            fs16 = sym fs16,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: static_func_deep_stack_dead_call
extern "C" fn static_func_deep_stack_dead_call() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = 15;",
            "call {fs15};",
            "r1 = 15;",
            "call {fs31};",
            "exit;",
            fs15 = sym fs15,
            fs31 = sym fs31,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm0
extern "C" fn fm0() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 0xff;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 0xff;",
            "call 7;",
            "if r0 > 1 goto +1;",
            "r7 = r6;",
            "*(u64 *)(r10 - 16) = r6;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = -8;",
            "r3 = r10;",
            "r3 += r2;",
            "*(u64 *)(r3 + 0) = r1;",
            "r1 = *(u64 *)(r3 + 0);",
            "goto +0;",
            "if r7 > 7 goto +3;",
            "r2 = *(u64 *)(r1 + 0);",
            "if r2 <= 7 goto +1;",
            "r0 = *(u8 *)(r2 + 0);",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm1
extern "C" fn fm1() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm0};",
            "r0 = 0;",
            "exit;",
            fm0 = sym fm0,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm2
extern "C" fn fm2() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm1};",
            "r0 = 0;",
            "exit;",
            fm1 = sym fm1,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm3
extern "C" fn fm3() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm2};",
            "r0 = 0;",
            "exit;",
            fm2 = sym fm2,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm4
extern "C" fn fm4() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm3};",
            "r0 = 0;",
            "exit;",
            fm3 = sym fm3,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm5
extern "C" fn fm5() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm4};",
            "r0 = 0;",
            "exit;",
            fm4 = sym fm4,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm6
extern "C" fn fm6() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm5};",
            "r0 = 0;",
            "exit;",
            fm5 = sym fm5,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm7
extern "C" fn fm7() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm6};",
            "r0 = 0;",
            "exit;",
            fm6 = sym fm6,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm8
extern "C" fn fm8() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm7};",
            "r0 = 0;",
            "exit;",
            fm7 = sym fm7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm9
extern "C" fn fm9() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm8};",
            "r0 = 0;",
            "exit;",
            fm8 = sym fm8,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm10
extern "C" fn fm10() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm9};",
            "r0 = 0;",
            "exit;",
            fm9 = sym fm9,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm11
extern "C" fn fm11() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm10};",
            "r0 = 0;",
            "exit;",
            fm10 = sym fm10,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm12
extern "C" fn fm12() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm11};",
            "r0 = 0;",
            "exit;",
            fm11 = sym fm11,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm13
extern "C" fn fm13() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm12};",
            "r0 = 0;",
            "exit;",
            fm12 = sym fm12,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm14
extern "C" fn fm14() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm13};",
            "r0 = 0;",
            "exit;",
            fm13 = sym fm13,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm15
extern "C" fn fm15() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm14};",
            "r0 = 0;",
            "exit;",
            fm14 = sym fm14,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm16
extern "C" fn fm16() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm15};",
            "r0 = 0;",
            "exit;",
            fm15 = sym fm15,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm17
extern "C" fn fm17() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm16};",
            "r0 = 0;",
            "exit;",
            fm16 = sym fm16,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm18
extern "C" fn fm18() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm17};",
            "r0 = 0;",
            "exit;",
            fm17 = sym fm17,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm19
extern "C" fn fm19() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm18};",
            "r0 = 0;",
            "exit;",
            fm18 = sym fm18,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm20
extern "C" fn fm20() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm19};",
            "r0 = 0;",
            "exit;",
            fm19 = sym fm19,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm21
extern "C" fn fm21() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm20};",
            "r0 = 0;",
            "exit;",
            fm20 = sym fm20,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm22
extern "C" fn fm22() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm21};",
            "r0 = 0;",
            "exit;",
            fm21 = sym fm21,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm23
extern "C" fn fm23() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm22};",
            "r0 = 0;",
            "exit;",
            fm22 = sym fm22,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm24
extern "C" fn fm24() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm23};",
            "r0 = 0;",
            "exit;",
            fm23 = sym fm23,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm25
extern "C" fn fm25() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm24};",
            "r0 = 0;",
            "exit;",
            fm24 = sym fm24,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm26
extern "C" fn fm26() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm25};",
            "r0 = 0;",
            "exit;",
            fm25 = sym fm25,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm27
extern "C" fn fm27() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm26};",
            "r0 = 0;",
            "exit;",
            fm26 = sym fm26,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm28
extern "C" fn fm28() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm27};",
            "r0 = 0;",
            "exit;",
            fm27 = sym fm27,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm29
extern "C" fn fm29() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm28};",
            "r0 = 0;",
            "exit;",
            fm28 = sym fm28,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fm30
extern "C" fn fm30() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {fm29};",
            "r0 = 0;",
            "exit;",
            fm29 = sym fm29,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: static_func_deep_stack_marks
extern "C" fn static_func_deep_stack_marks() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "call {fm30};",
            "exit;",
            fm30 = sym fm30,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/test_global_func_deep_stack.rs");

// The C source declares no license.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
