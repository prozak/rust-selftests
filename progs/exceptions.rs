// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![feature(linkage)]

// Direct translation of tools/testing/selftests/bpf/progs/exceptions.c
// (bpf-rs-core idiom).
//
// Runtime tests for bpf_throw() (prog_tests/exceptions.c:
// test_exceptions_success): every program runs once on pkt_v4 and its
// return value is checked, and exceptions_ext.bpf.o attaches
// fentry/fexit/fmod_ret/freplace programs to exception_ext_global,
// exception_cb_mod(_global), exception_throw_subprog and its subprograms,
// so those keep their C names and prototypes (`struct __sk_buff *ctx`).
//
// C's __noinline global functions are #[no_mangle] #[inline(never)]
// extern "C" (GLOBAL subprograms in .text); __noinline static ones are
// private #[inline(never)] fns (LOCAL; their ELF symbols are mangled, the
// BTF FUNC name is the C name). `__weak void throw_11(void)` is a
// #[linkage = "weak"] function. __exception_cb(cb) is the decl tag
// "exception_callback:cb" on the program (#[btf_tag]).
//
// The C object is built with __BPF_FEATURE_STACK_ARGUMENT (LLVM 23,
// .rodata has_stack_arg = 1), so this translates the #if branch: the
// ten-argument static subprograms pass arguments six to ten through the
// r11 stack-argument area (scripts/stack_args.py checks IR against BTF).
// C `long` globals are isize; `.data` keeps the C's order (C_LAYOUT).
//
// bpf_cmp_unlikely(LHS, OP, RHS) is bpf_experimental.h's asm goto
// `if lhs OP rhs goto l_true` (an `int` RHS is an immediate, a signed
// LHS gets the s-prefixed operator, == stays unsigned), rendered with
// asm!'s label operand as in exceptions_assert.rs; `_bpf_cmp` copies the
// volatile LHS into a volatile temporary and reads it twice (the
// `(void)(__lhs OP __rhs)` type check and the asm operand), as here.
// bpf_assert_range(_with) is barrier_var() plus the two __bpf_assert asm
// blocks (`if lhs OP rhs goto +2; r1 = VAL; call bpf_throw`, no clobbers
// like the C: the clobbering path never returns); the 8-byte END
// (~0ULL) goes through a register, a 4-byte BEG/END is an immediate.
// bpf_tail_call_static(ctx, &jmp_table, 0) is the bpf_tail_call helper
// with the constant index 0 (the C's asm only pins the constant in r3).

// C_LAYOUT: .data

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::{barrier_var, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_tail_call};
use bpf_rs_core::{bpf_map, bpf_object, maps};
use btf_macros::btf_tag;
use core::ffi::c_void;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

const ETH_P_IP: u64 = 0x0800;

bpf_map! {
    jmp_table {
        r#type: *const [i32; maps::PROG_ARRAY],
        max_entries: *const [i32; 4],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

extern "C" {
    fn bpf_throw(cookie: u64);
}

// Keeps a parameter the C body never reads alive in the IR, with one
// self-move (`rN = rN`). Without it rustc drops the parameter's noundef and
// dead-arg-elim passes `poison` at the call sites, which llc lowers to
// `r1 = 0`: a global subprog declared `struct __sk_buff *ctx` would then be
// called with a scalar (the verifier wants PTR_TO_CTX), and the callers
// would no longer hand the C's value to the function the freplace and
// fentry programs of exceptions_ext replace. The C object keeps the value
// in r1 at those calls. A zero-insn asm would duplicate a .BTF.ext
// line_info offset, hence the one real instruction.
#[inline(always)]
fn keep_arg(v: u64) {
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) v => _, options(nomem, nostack, preserves_flags));
    }
}

#[inline(never)]
fn static_func(i: u64) -> i32 {
    unsafe { bpf_throw(32) };
    i as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn global2static_simple(i: u64) -> i32 {
    static_func(i.wrapping_add(2));
    i.wrapping_sub(1) as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn global2static(i: u64) -> i32 {
    if i == ETH_P_IP {
        unsafe { bpf_throw(16) };
    }
    static_func(i)
}

#[inline(never)]
fn static2global(i: u64) -> i32 {
    // int + u64: the sum is u64, truncated to the int return
    (global2static(i) as i64 as u64).wrapping_add(i) as i32
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_always_1(_ctx: *const __sk_buff) -> i32 {
    unsafe { bpf_throw(64) };
    0
}

// In this case, the global func will never be seen executing after call to
// static subprog, hence verifier will DCE the remaining instructions. Ensure we
// are resilient to that.
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_always_2(ctx: *const __sk_buff) -> i32 {
    global2static_simple(unsafe { (*ctx).protocol } as u64)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_unwind_1(ctx: *const __sk_buff) -> i32 {
    // bpf_ntohs(ctx->protocol): __u16, zero-extended to the u64 parameter
    static2global(u16::from_be(unsafe { (*ctx).protocol } as u16) as u64)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_unwind_2(ctx: *const __sk_buff) -> i32 {
    // bpf_ntohs(ctx->protocol) - 1: an int, sign-extended to the u64 parameter
    let v = u16::from_be(unsafe { (*ctx).protocol } as u16) as i32 - 1;
    static2global(v as i64 as u64)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_default(_ctx: *const __sk_buff) -> i32 {
    unsafe { bpf_throw(0) };
    1
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_default_value(_ctx: *const __sk_buff) -> i32 {
    unsafe { bpf_throw(5) };
    1
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_tail_call_target(_ctx: *const __sk_buff) -> i32 {
    unsafe { bpf_throw(16) };
    0
}

#[inline(never)]
fn exception_tail_call_subprog(ctx: *const __sk_buff) -> i32 {
    let mut ret: i32 = 0;
    unsafe { write_volatile(&mut ret, 10) };

    bpf_tail_call(ctx as *const c_void, addr_of!(jmp_table), 0);
    unsafe { read_volatile(&ret) }
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_tail_call(ctx: *const __sk_buff) -> i32 {
    let mut ret: i32 = 0;
    unsafe { write_volatile(&mut ret, 0) };

    unsafe { write_volatile(&mut ret, exception_tail_call_subprog(ctx)) };
    unsafe { read_volatile(&ret) }.wrapping_add(8)
}

// __weak void throw_11(void)
#[no_mangle]
#[inline(never)]
#[linkage = "weak"]
extern "C" fn throw_11() {
    unsafe { bpf_throw(11) };
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_from_void_global(_ctx: *const __sk_buff) -> i32 {
    throw_11();

    0
}

#[no_mangle]
#[inline(never)]
extern "C" fn exception_ext_global(ctx: *const __sk_buff) -> i32 {
    keep_arg(ctx as u64);
    let mut ret: i32 = 0;
    unsafe { write_volatile(&mut ret, 0) };

    unsafe { read_volatile(&ret) }
}

#[inline(never)]
fn exception_ext_static(ctx: *const __sk_buff) -> i32 {
    exception_ext_global(ctx)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_ext(ctx: *const __sk_buff) -> i32 {
    exception_ext_static(ctx)
}

#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_mod_global(cookie: u64) -> i32 {
    keep_arg(cookie);
    let mut ret: i32 = 0;
    unsafe { write_volatile(&mut ret, 0) };

    unsafe { read_volatile(&ret) }
}

// Example of how the exception callback supplied during verification can still
// introduce extensions by calling to dummy global functions, and alter runtime
// behavior.
//
// Right now we don't allow freplace attachment to exception callback itself,
// but if the need arises this restriction is technically feasible to relax in
// the future.
#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_mod(cookie: u64) -> i32 {
    // int + u64 + int: a u64 sum, truncated to the int return
    (exception_cb_mod_global(cookie) as i64 as u64)
        .wrapping_add(cookie)
        .wrapping_add(10) as i32
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_mod")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_ext_mod_cb_runtime(_ctx: *const __sk_buff) -> i32 {
    unsafe { bpf_throw(25) };
    0
}

#[inline(never)]
fn subprog(_ctx: *const __sk_buff) -> i32 {
    bpf_ktime_get_ns() as i32
}

#[inline(never)]
fn throwing_subprog(ctx: *const __sk_buff) -> i32 {
    // A volatile load (the same single ldx): with a plain one, argument
    // promotion moves the ctx->tstamp read into the caller and passes the
    // value instead of ctx, while BTF keeps `struct __sk_buff *ctx`.
    if unsafe { read_volatile(addr_of!((*ctx).tstamp)) } != 0 {
        unsafe { bpf_throw(0) };
    }
    bpf_ktime_get_ns() as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn global_subprog(ctx: *const __sk_buff) -> i32 {
    keep_arg(ctx as u64);
    bpf_ktime_get_ns() as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn throwing_global_subprog(ctx: *const __sk_buff) -> i32 {
    if unsafe { (*ctx).tstamp } != 0 {
        unsafe { bpf_throw(0) };
    }
    bpf_ktime_get_ns() as i32
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_subprog(ctx: *const __sk_buff) -> i32 {
    match unsafe { (*ctx).protocol } {
        1 => return subprog(ctx),
        2 => return global_subprog(ctx),
        3 => return throwing_subprog(ctx),
        4 => return throwing_global_subprog(ctx),
        _ => {}
    }
    unsafe { bpf_throw(1) };
    0
}

#[no_mangle]
static mut exception_cb_stack_src: u64 = 0x1234;

// The address handed to the helper has to be this callback's own stack
// slot, not one from a frame that is already gone.
#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_stack(_cookie: u64) -> i32 {
    let mut val: u64 = 0;
    unsafe { write_volatile(&mut val, 0xdead) };

    bpf_probe_read_kernel(&mut val, 8, addr_of!(exception_cb_stack_src) as *const c_void);
    unsafe { read_volatile(&val) as i32 }
}

// Throws from a subprogram that has a stack of its own.
#[inline(never)]
fn throwing_subprog_stack(_ctx: *const __sk_buff) -> i32 {
    let mut pad: [u64; 4] = [0; 4];
    // volatile u64 pad[4] = {};
    for i in 0..4 {
        unsafe { write_volatile(addr_of_mut!(pad[i]), 0) };
    }

    unsafe { bpf_throw(read_volatile(addr_of!(pad[0]))) };
    0
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_stack")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_subprog_stack_cb(ctx: *const __sk_buff) -> i32 {
    throwing_subprog_stack(ctx)
}

// The assert_*_gfunc's `return 0;`, through barrier_var(): a global
// function's constant return is otherwise propagated into its callers
// (IPSCCP), which then return a constant 1 instead of the C's
// `name(cookie) + 1` on whatever the global function returned. One
// self-move in the callee, the callers are the C's.
#[inline(always)]
fn ret0() -> i32 {
    let mut ret: usize = 0;
    barrier_var(&mut ret);
    ret as i32
}

// bpf_cmp_unlikely(cookie, OP, RHS) on a volatile 8-byte cookie: the
// volatile copy `__lhs`, read once for the C's `(void)(__lhs OP __rhs)` and
// once as the asm operand; true when the branch is taken.
macro_rules! cmp_unlikely {
    ($cookie:expr, $ty:ty, $op:literal, $rhs:expr) => {{
        let mut lhs: $ty = 0;
        unsafe {
            write_volatile(&mut lhs, read_volatile(&$cookie));
            let _ = read_volatile(&lhs);
            let v = read_volatile(&lhs);
            let mut ret = false;
            core::arch::asm!(
                concat!("if {lhs} ", $op, " {rhs} goto {l}"),
                lhs = in(reg) v,
                rhs = const $rhs,
                l = label { ret = true; },
            );
            ret
        }
    }};
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_nz_gfunc(c: u64) -> i32 {
    let mut cookie: u64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    // bpf_assert(cookie != 0)
    if unsafe { read_volatile(&cookie) } == 0 {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_zero_gfunc(c: u64) -> i32 {
    let mut cookie: u64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, u64, "==", 0i32) {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_neg_gfunc(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s<", 0i32) {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_pos_gfunc(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s>", 0i32) {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_negeq_gfunc(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s<=", -1i32) {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_poseq_gfunc(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s>=", 1i32) {
        unsafe { bpf_throw(0) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_nz_gfunc_with(c: u64) -> i32 {
    let mut cookie: u64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    // bpf_assert_with(cookie != 0, cookie + 100)
    if unsafe { read_volatile(&cookie) } == 0 {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100)) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_zero_gfunc_with(c: u64) -> i32 {
    let mut cookie: u64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, u64, "==", 0i32) {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100)) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_neg_gfunc_with(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s<", 0i32) {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100) as u64) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_pos_gfunc_with(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s>", 0i32) {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100) as u64) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_negeq_gfunc_with(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s<=", -1i32) {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100) as u64) };
    }
    ret0()
}

#[no_mangle]
#[inline(never)]
extern "C" fn assert_poseq_gfunc_with(c: i64) -> i32 {
    let mut cookie: i64 = 0;
    unsafe { write_volatile(&mut cookie, c) };

    if !cmp_unlikely!(cookie, i64, "s>=", 1i32) {
        unsafe { bpf_throw(read_volatile(&cookie).wrapping_add(100) as u64) };
    }
    ret0()
}

// #define check_assert(name, cookie, tag)
// SEC("tc") int exception##tag##name(struct __sk_buff *ctx)
// { return name(cookie) + 1; }
macro_rules! check_assert {
    ($prog:ident, $name:ident, $cookie:expr) => {
        #[link_section = "tc"]
        #[no_mangle]
        extern "C" fn $prog(_ctx: *const __sk_buff) -> i32 {
            $name($cookie).wrapping_add(1)
        }
    };
}

check_assert!(exception_assert_nz_gfunc, assert_nz_gfunc, 5);
check_assert!(exception_assert_zero_gfunc, assert_zero_gfunc, 0);
check_assert!(exception_assert_neg_gfunc, assert_neg_gfunc, -100);
check_assert!(exception_assert_pos_gfunc, assert_pos_gfunc, 100);
check_assert!(exception_assert_negeq_gfunc, assert_negeq_gfunc, -1);
check_assert!(exception_assert_poseq_gfunc, assert_poseq_gfunc, 1);

check_assert!(exception_assert_nz_gfunc_with, assert_nz_gfunc_with, 5);
check_assert!(exception_assert_zero_gfunc_with, assert_zero_gfunc_with, 0);
check_assert!(exception_assert_neg_gfunc_with, assert_neg_gfunc_with, -100);
check_assert!(exception_assert_pos_gfunc_with, assert_pos_gfunc_with, 100);
check_assert!(exception_assert_negeq_gfunc_with, assert_negeq_gfunc_with, -1);
check_assert!(exception_assert_poseq_gfunc_with, assert_poseq_gfunc_with, 1);

check_assert!(exception_bad_assert_nz_gfunc, assert_nz_gfunc, 0);
check_assert!(exception_bad_assert_zero_gfunc, assert_zero_gfunc, 5);
check_assert!(exception_bad_assert_neg_gfunc, assert_neg_gfunc, 100);
check_assert!(exception_bad_assert_pos_gfunc, assert_pos_gfunc, -100);
check_assert!(exception_bad_assert_negeq_gfunc, assert_negeq_gfunc, 1);
check_assert!(exception_bad_assert_poseq_gfunc, assert_poseq_gfunc, -1);

check_assert!(exception_bad_assert_nz_gfunc_with, assert_nz_gfunc_with, 0);
check_assert!(exception_bad_assert_zero_gfunc_with, assert_zero_gfunc_with, 5);
check_assert!(exception_bad_assert_neg_gfunc_with, assert_neg_gfunc_with, 100);
check_assert!(exception_bad_assert_pos_gfunc_with, assert_pos_gfunc_with, -100);
check_assert!(exception_bad_assert_negeq_gfunc_with, assert_negeq_gfunc_with, 1);
check_assert!(exception_bad_assert_poseq_gfunc_with, assert_poseq_gfunc_with, -1);

// bpf_assert_range(_with)(time, BEG, END, VAL) on a u64: barrier_var(time)
// (the first block's inout) and the unsigned `>=` / `<=` __bpf_assert
// blocks; `end` is an asm operand so an 8-byte END can go in a register.
macro_rules! assert_range {
    ($time:ident, beg = $beg:expr, end = $end_kind:ident $end:expr, val = $val:expr) => {
        unsafe {
            core::arch::asm!(
                "if {lhs} >= {rhs} goto +2",
                "r1 = {value}",
                "call {throw}",
                lhs = inout(reg) $time,
                rhs = const $beg,
                value = const $val,
                throw = sym bpf_throw,
            );
            assert_range!(@end $time, $end_kind $end, $val);
        }
    };
    (@end $time:ident, reg $end:expr, $val:expr) => {
        core::arch::asm!(
            "if {lhs} <= {rhs} goto +2",
            "r1 = {value}",
            "call {throw}",
            lhs = in(reg) $time,
            rhs = in(reg) $end,
            value = const $val,
            throw = sym bpf_throw,
        )
    };
    (@end $time:ident, imm $end:expr, $val:expr) => {
        core::arch::asm!(
            "if {lhs} <= {rhs} goto +2",
            "r1 = {value}",
            "call {throw}",
            lhs = in(reg) $time,
            rhs = const $end,
            value = const $val,
            throw = sym bpf_throw,
        )
    };
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_assert_range(_ctx: *const __sk_buff) -> i32 {
    let mut time: u64 = bpf_ktime_get_ns();

    // bpf_assert_range(time, 0, ~0ULL)
    assert_range!(time, beg = 0i32, end = reg !0u64, val = 0);
    1
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_assert_range_with(_ctx: *const __sk_buff) -> i32 {
    let mut time: u64 = bpf_ktime_get_ns();

    // bpf_assert_range_with(time, 0, ~0ULL, 10)
    assert_range!(time, beg = 0i32, end = reg !0u64, val = 10);
    1
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_bad_assert_range(_ctx: *const __sk_buff) -> i32 {
    let mut time: u64 = bpf_ktime_get_ns();

    // bpf_assert_range(time, -100, 100)
    assert_range!(time, beg = -100i32, end = imm 100i32, val = 0);
    1
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_bad_assert_range_with(_ctx: *const __sk_buff) -> i32 {
    let mut time: u64 = bpf_ktime_get_ns();

    // bpf_assert_range_with(time, -1000, 1000, 10)
    assert_range!(time, beg = -1000i32, end = imm 1000i32, val = 10);
    1
}

// const volatile bool has_stack_arg = true;
#[link_section = ".rodata"]
#[no_mangle]
static has_stack_arg: bool = true;

// long arg1 = 1, ..., arg10 = 10;
#[no_mangle]
static mut arg1: isize = 1;
#[no_mangle]
static mut arg2: isize = 2;
#[no_mangle]
static mut arg3: isize = 3;
#[no_mangle]
static mut arg4: isize = 4;
#[no_mangle]
static mut arg5: isize = 5;
#[no_mangle]
static mut arg6: isize = 6;
#[no_mangle]
static mut arg7: isize = 7;
#[no_mangle]
static mut arg8: isize = 8;
#[no_mangle]
static mut arg9: isize = 9;
#[no_mangle]
static mut arg10: isize = 10;

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn throwing_many_args(
    a: isize,
    b: isize,
    c: isize,
    d: isize,
    e: isize,
    f: isize,
    g: isize,
    h: isize,
    i: isize,
    j: isize,
) -> isize {
    let sum = a
        .wrapping_add(b)
        .wrapping_add(c)
        .wrapping_add(d)
        .wrapping_add(e)
        .wrapping_add(f)
        .wrapping_add(g)
        .wrapping_add(h)
        .wrapping_add(i)
        .wrapping_add(j);
    unsafe { bpf_throw(sum as u64) };
    0
}

#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_sa(cookie: u64) -> i32 {
    cookie.wrapping_add(1) as i32
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_sa")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_stack_arg(_ctx: *const __sk_buff) -> i32 {
    unsafe {
        throwing_many_args(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10);
    }
    0
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn no_throw_many_args(
    a: isize,
    b: isize,
    c: isize,
    d: isize,
    e: isize,
    f: isize,
    g: isize,
    h: isize,
    i: isize,
    j: isize,
) -> isize {
    a.wrapping_add(b)
        .wrapping_add(c)
        .wrapping_add(d)
        .wrapping_add(e)
        .wrapping_add(f)
        .wrapping_add(g)
        .wrapping_add(h)
        .wrapping_add(i)
        .wrapping_add(j)
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_sa")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_after_stack_arg(_ctx: *const __sk_buff) -> i32 {
    let ret = unsafe {
        no_throw_many_args(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10)
    };
    if ret > 0 {
        unsafe { bpf_throw(ret as u64) };
    }
    0
}

#[inline(never)]
fn subprog_throw_sa(val: isize) -> isize {
    throwing_many_args(
        val,
        val.wrapping_add(1),
        val.wrapping_add(2),
        val.wrapping_add(3),
        val.wrapping_add(4),
        val.wrapping_add(5),
        val.wrapping_add(6),
        val.wrapping_add(7),
        val.wrapping_add(8),
        val.wrapping_add(9),
    );
    0
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_sa")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_subprog_stack_arg(_ctx: *const __sk_buff) -> i32 {
    subprog_throw_sa(unsafe { arg1 });
    0
}

#[inline(never)]
fn subprog_throw_after_sa(val: isize) -> isize {
    let ret = no_throw_many_args(
        val,
        val.wrapping_add(1),
        val.wrapping_add(2),
        val.wrapping_add(3),
        val.wrapping_add(4),
        val.wrapping_add(5),
        val.wrapping_add(6),
        val.wrapping_add(7),
        val.wrapping_add(8),
        val.wrapping_add(9),
    );
    if ret > 0 {
        unsafe { bpf_throw(ret as u64) };
    }
    0
}

#[btf_tag(decl_tag = "exception_callback:exception_cb_sa")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn exception_throw_subprog_after_stack_arg(_ctx: *const __sk_buff) -> i32 {
    subprog_throw_after_sa(unsafe { arg1 });
    0
}

bpf_object!("GPL");
