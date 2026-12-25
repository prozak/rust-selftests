// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy, proc_macro_hygiene))]

// Verus copy of progs/test_stack_var_off.rs (docs/verus-feasibility.md):
// `make verus-test_stack_var_off` proves it and checks that its BPF build has
// the same instructions as bld/test_stack_var_off.bpf.o. Repair the
// translation in progs/ first, then carry the change over here.
//
// Direct translation of tools/testing/selftests/bpf/progs/test_stack_var_off.c
// (bpf-rs-core idiom).

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::bpf_get_current_pid_tgid;
use core::ffi::c_void;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
include!("specs.rs");

// VERUS: property (issue #123) = the variable-offset stack accesses stay
// inside the 16-byte stack buffer. Proved = the write offset `len` and the
// read offset `last` (both `& 0xf`) are < 16, and the 4-byte copy reads
// input[i] with i < 4 and writes stack_buf[i] with i < 16, whatever
// test_pid, input and the helper return (annotations: one bit-vector lemma
// `forall x: u64. (x & 0xf) < 16`, and a `requires` on each of the 3 access
// wrappers input_rd, stack_wr, stack_rd, discharged at their 5 call sites;
// the `for` loop's range gives i < 4 with no invariant). One constant,
// STACK_BUF_LEN, is the length in the types of stack_buf and of the stack
// wrappers' `&mut [u8; STACK_BUF_LEN]` parameter, and the bound in their
// `requires 0 <= off < STACK_BUF_LEN as isize`, so `off` is bounded by the
// length of the buffer passed (rustc rejects a buffer of another length).
// Trusted = the 5 VERUS_TRUSTED wrappers below (static mut load of
// test_pid, volatile load of input[i], volatile store and volatile load of
// stack_buf[off], static mut store of probe_res; their bodies are not
// checked, their requires are) and specs.rs (bpf_get_current_pid_tgid,
// as_mut_ptr). Broken variants rejected: `last` masked with 0x1f
// (`precondition not satisfied` at the stack_rd call), copy loop 0..5
// (`precondition not satisfied` at the input_rd call).
// Minutes spent: ~10.

#[no_mangle]
static mut probe_res: i32 = 0;

#[no_mangle]
static mut input: [u8; 4] = [0; 4];

#[no_mangle]
static mut test_pid: i32 = 0;

#[cfg_attr(verus_keep_ghost, verus_verify)]
const STACK_BUF_LEN: usize = 16;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const INPUT_LEN: isize = 4;

// VERUS_TRUSTED: plain load of a static mut (Verus cannot read static mut)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn get_test_pid() -> i32 {
    unsafe { test_pid }
}

// VERUS_TRUSTED: one volatile load of input[i] (raw borrow); the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires 0 <= i < INPUT_LEN))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn input_rd(i: isize) -> u8 {
    unsafe { core::ptr::read_volatile((core::ptr::addr_of!(input) as *const u8).offset(i)) }
}

// VERUS_TRUSTED: one volatile store to stack_buf[off]; the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires 0 <= off < STACK_BUF_LEN as isize))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn stack_wr(buf: &mut [u8; STACK_BUF_LEN], off: isize, v: u8) {
    unsafe { core::ptr::write_volatile(buf.as_mut_ptr().offset(off), v) }
}

// VERUS_TRUSTED: one volatile load of stack_buf[off]; the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires 0 <= off < STACK_BUF_LEN as isize))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn stack_rd(buf: &mut [u8; STACK_BUF_LEN], off: isize) -> u8 {
    unsafe { core::ptr::read_volatile(buf.as_mut_ptr().offset(off)) }
}

// VERUS_TRUSTED: plain store to a static mut (Verus cannot write static mut)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn set_probe_res(v: i32) {
    unsafe { probe_res = v }
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[link_section = "tracepoint/syscalls/sys_enter_nanosleep"]
#[no_mangle]
extern "C" fn probe(_ctx: *const c_void) -> i32 {
    // This BPF program performs variable-offset reads and writes on a
    // stack-allocated buffer.
    if (bpf_get_current_pid_tgid() >> 32) as u32 != get_test_pid() as u32 {
        return 0;
    }

    let mut stack_buf: [u8; STACK_BUF_LEN] = [0; STACK_BUF_LEN];

    // Copy the input to the stack.
    for i in 0..4isize {
        stack_wr(&mut stack_buf, i, input_rd(i));
    }

    // The first byte in the buffer indicates the length.
    let len = (stack_rd(&mut stack_buf, 0) as u64) & 0xf;
    let last = len.wrapping_sub(1) & 0xf;

    // Verus: masking with 0xf keeps both offsets below 16 (bit-vector fact).
    #[cfg(verus_keep_ghost)]
    proof! { assert(forall|x: u64| #[trigger] (x & 0xf) < 16) by (bit_vector); }

    // Append something to the buffer. The offset where we write is not
    // statically known; this is a variable-offset stack write.
    stack_wr(&mut stack_buf, len as isize, 42);

    // Index into the buffer at an unknown offset. This is a
    // variable-offset stack read.
    //
    // Note that if it wasn't for the preceding variable-offset write, this
    // read would be rejected because the stack slot cannot be verified as
    // being initialized. With the preceding variable-offset write, the
    // stack slot still cannot be verified, but the write inhibits the
    // respective check on the reasoning that, if there was a
    // variable-offset to a higher-or-equal spot, we're probably reading
    // what we just wrote.
    set_probe_res(stack_rd(&mut stack_buf, last as isize) as i32);

    0
}

#[cfg(not(verus_keep_ghost))]
bpf_object!("GPL");
