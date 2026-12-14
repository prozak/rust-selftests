// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy, proc_macro_hygiene))]

// Verus copy of progs/test_sysctl_loop1.rs (docs/verus-feasibility.md):
// `make verus-test_sysctl_loop1` proves it and checks that its BPF build has
// the same instructions as bld/test_sysctl_loop1.bpf.o. Repair the
// translation in progs/ first, then carry the change over here.
//
// Direct translation of tools/testing/selftests/bpf/progs/test_sysctl_loop1.c.
//
// Consumed only by prog_tests/bpf_verif_scale.c's test_verif_scale_sysctl_loop1
// -> scale_test("test_sysctl_loop1.bpf.o", BPF_PROG_TYPE_CGROUP_SYSCTL, false),
// which just bpf_object__load()s the program and asserts success -- it never
// attaches or runs it. So correctness here is "the verifier accepts this
// not-unrolled loop", not any particular return value.

use core::ffi::c_void;

use bpf_rs_core::helpers::{bpf_strtoul, bpf_sysctl_get_current_value, bpf_sysctl_get_name};
use bpf_rs_core::bpf_object;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
include!("specs.rs");

// VERUS: proved = every array index is in bounds (name[i], tcp_mem_name[i],
// tcp_mem[i], tcp_mem[0..2]) and every bpf_strtoul() call reads its
// MAX_ULONG_STR_LEN bytes inside `value` (off + 7 <= 196), whatever the
// helpers return. Trusted = the VERUS_TRUSTED accessors below and specs.rs.

// tcp_mem sysctl has only 3 ints, but this test is doing TCP_MEM_LOOPS.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const TCP_MEM_LOOPS: usize = 28; // 30 doesn't fit into 512 bytes of stack
#[cfg_attr(verus_keep_ghost, verus_verify)]
const MAX_ULONG_STR_LEN: usize = 7;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const MAX_VALUE_STR_LEN: usize = TCP_MEM_LOOPS * MAX_ULONG_STR_LEN;

// Kernel matches ctx structs by BTF name for BPF_PROG_TYPE_CGROUP_SYSCTL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[repr(C)]
struct bpf_sysctl {
    write: u32,
    file_pos: u32,
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[no_mangle]
static tcp_mem_name: [u8; 59] =
    *b"net/ipv4/tcp_mem/very_very_very_very_long_pointless_string\0";

// Trusted accessors: Verus cannot dereference the ctx pointer or take the
// raw borrows behind vload!/vstore! and the strtoul result pointer.
// VERUS_TRUSTED: raw ctx field load (Verus has no raw-pointer deref)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn sysctl_write(ctx: *mut bpf_sysctl) -> u32 {
    unsafe { (*ctx).write }
}

// C's `volatile int ret`: one volatile store / load each. No `ensures`:
// Verus may not assume two loads return the same value.
// VERUS_TRUSTED: one volatile store (C's volatile int ret)
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn vset(r: &mut i64, v: i64) {
    unsafe { core::ptr::write_volatile(r as *mut i64, v) }
}

// VERUS_TRUSTED: one volatile load, result unconstrained
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn vget(r: &i64) -> i64 {
    unsafe { core::ptr::read_volatile(r as *const i64) }
}

// bpf_strtoul() on value[off..off + MAX_ULONG_STR_LEN].
// VERUS_TRUSTED: pointer arithmetic + helper call; the requires is the claim checked at each call
#[cfg_attr(verus_keep_ghost, verus_spec(requires off + MAX_ULONG_STR_LEN <= MAX_VALUE_STR_LEN))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn strtoul_at(value: &[u8; MAX_VALUE_STR_LEN], off: usize, res: &mut u64) -> i64 {
    bpf_strtoul(
        unsafe { value.as_ptr().add(off) } as *const c_void,
        MAX_ULONG_STR_LEN as u64,
        0,
        res as *mut u64 as *mut c_void,
    )
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
fn is_tcp_mem(ctx: *mut bpf_sysctl) -> i32 {
    let mut name = [0u8; 59]; // sizeof(tcp_mem_name)

    let ret = bpf_sysctl_get_name(ctx, name.as_mut_ptr() as *mut c_void, name.len() as u64, 0);
    if ret < 0 || ret != (name.len() as i64 - 1) {
        return 0;
    }

    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant i <= 59 decreases 59 - i))]
    while i < name.len() {
        if name[i] != tcp_mem_name[i] {
            return 0;
        }
        i += 1;
    }

    1
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[link_section = "cgroup/sysctl"]
#[no_mangle]
extern "C" fn sysctl_tcp_mem(ctx: *mut bpf_sysctl) -> i32 {
    let mut tcp_mem = [0u64; TCP_MEM_LOOPS];
    let mut value = [0u8; MAX_VALUE_STR_LEN];
    let mut off: usize = 0;
    // A workaround to prevent the compiler from generating code the
    // verifier cannot handle yet (mirrors the C original's `volatile int
    // ret`).
    let mut ret: i64 = 0;

    if sysctl_write(ctx) != 0 {
        return 0;
    }

    if is_tcp_mem(ctx) == 0 {
        return 0;
    }

    vset(
        &mut ret,
        bpf_sysctl_get_current_value(
            ctx,
            value.as_mut_ptr() as *mut c_void,
            MAX_VALUE_STR_LEN as u64,
        ),
    );
    if vget(&ret) < 0 || vget(&ret) >= MAX_VALUE_STR_LEN as i64 {
        return 0;
    }

    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        i <= TCP_MEM_LOOPS,
        off <= MAX_ULONG_STR_LEN * i,
        decreases TCP_MEM_LOOPS - i))]
    while i < TCP_MEM_LOOPS {
        let mut res: u64 = 0;
        vset(&mut ret, strtoul_at(&value, off, &mut res));
        tcp_mem[i] = res;
        if vget(&ret) <= 0 || vget(&ret) > MAX_ULONG_STR_LEN as i64 {
            return 0;
        }
        // Verus: masking with 7 keeps each step at most 7 (bit-vector fact).
        #[cfg(verus_keep_ghost)]
        proof! { assert(forall|x: usize| #[trigger] (x & MAX_ULONG_STR_LEN) <= MAX_ULONG_STR_LEN) by (bit_vector); }
        off = off.wrapping_add((vget(&ret) as usize) & MAX_ULONG_STR_LEN);
        i += 1;
    }

    i32::from(tcp_mem[0] < tcp_mem[1] && tcp_mem[1] < tcp_mem[2])
}

#[cfg(not(verus_keep_ghost))]
bpf_object!("GPL");
