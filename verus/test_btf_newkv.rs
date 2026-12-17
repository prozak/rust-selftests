// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy, proc_macro_hygiene))]

// Verus copy of progs/test_btf_newkv.rs (docs/verus-feasibility.md):
// `make verus-test_btf_newkv` proves it and checks that its BPF build has
// the same instructions as bld/test_btf_newkv.bpf.o. Repair the translation
// in progs/ first, then carry the change over here.
//
// Direct translation of tools/testing/selftests/bpf/progs/test_btf_newkv.c
// (bpf-rs-core idiom).
//
// prog_tests/btf.c's do_test_file() loads this object directly (not via a
// generated skeleton) and asserts: btf_map's BTF key/value type ids are
// both nonzero, and info.nr_func_info == 3 with func names
// {_dummy_tracepoint, test_long_fname_1, test_long_fname_2} (the latter two
// may appear in either order). That means test_long_fname_1/2 must stay
// distinct, non-inlined, named BPF subprograms exactly like C's
// __attribute__((noinline)) -- #[inline(never)] extern "C" fn, same idiom
// as test_btf_ext.rs's f0().
//
// Proof record (issue #123 item 3):
// - Property: the btf_map lookup result is read and written only after the
//   null check, and the `v6` counter increment is an intended wrapping add
//   (C's `counts->v6++` on an unsigned int wraps at 2^32).
// - Proved: every call of counts_v6()/set_counts_v6() is reached only with a
//   non-null pointer satisfying is_entry (their `requires`); is_entry is
//   uninterpreted, so only the `ensures` of lookup_counts() establishes it.
//   The new counter value is old.wrapping_add(1) under vstd's spec of
//   u32::wrapping_add, so no overflow obligation is hidden.
// - Trusted: the 4 VERUS_TRUSTED items below (map lookup with the static
//   map borrow, one field load, one field store, the bodiless is_entry) and
//   verus/specs.rs (unchanged). The lookup's `ensures` (null or an entry of
//   btf_map) is assumed, not proved; the bodies of the wrappers are not
//   checked.
// - Wrappers: 4 trusted; 3 items verified (the three program functions).
// - Verus run: 0.6-0.8 s total (verify-crate 0.06 s), 4 threads; minutes of
//   work: ~10.
// - Breaks tried by hand (not committed): null check removed -> "precondition
//   not satisfied" at both wrapper calls; `+ 1` for wrapping_add(1) ->
//   "possible arithmetic underflow/overflow"; a verified fn passing
//   set_counts_v6() a non-null pointer not from the lookup -> "precondition
//   not satisfied" (is_entry); `reveal(is_entry)` -> Verus internal error
//   (ill-typed AIR, no fuel for is_entry), the run fails.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::bpf_map_lookup_elem;
use bpf_rs_core::maps::{self, BpfMap};
use core::ffi::c_void;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
include!("specs.rs");

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[repr(C)]
struct ipv_counts {
    v4: u32,
    v6: u32,
}

#[link_section = ".maps"]
#[no_mangle]
static btf_map: BpfMap<i32, ipv_counts, { maps::ARRAY }, 4> = BpfMap::new();

// "p points to an entry of btf_map". Uninterpreted: it has no body, so only
// the `ensures` of lookup_counts() establishes it.
// VERUS_TRUSTED: uninterpreted spec predicate (body hidden from Verus)
#[cfg(verus_keep_ghost)]
#[verus_verify]
#[verifier::spec]
#[verifier::external_body]
fn is_entry(p: *mut ipv_counts) -> bool {
    unimplemented!()
}

// bpf_map_lookup_elem(&btf_map, key): null or an entry of btf_map.
// VERUS_TRUSTED: map lookup through the static map's borrow (Verus has no &STATIC)
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@.addr == 0 || is_entry(r)))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn lookup_counts(key: &i32) -> *mut ipv_counts {
    bpf_map_lookup_elem(&btf_map, key) as *mut ipv_counts
}

// VERUS_TRUSTED: raw pointer field load (Verus has no raw-pointer deref); requires a non-null map entry
#[cfg_attr(verus_keep_ghost, verus_spec(requires counts@.addr != 0, is_entry(counts)))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn counts_v6(counts: *mut ipv_counts) -> u32 {
    unsafe { (*counts).v6 }
}

// VERUS_TRUSTED: raw pointer field store (Verus has no raw-pointer deref); requires a non-null map entry
#[cfg_attr(verus_keep_ghost, verus_spec(requires counts@.addr != 0, is_entry(counts)))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn set_counts_v6(counts: *mut ipv_counts, v: u32) {
    unsafe {
        (*counts).v6 = v;
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[no_mangle]
#[inline(never)]
extern "C" fn test_long_fname_2() -> i32 {
    let key: i32 = 0;
    let counts = lookup_counts(&key);
    if counts.is_null() {
        return 0;
    }

    // C's counts->v6++: unsigned, wraps.
    set_counts_v6(counts, counts_v6(counts).wrapping_add(1));

    0
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[no_mangle]
#[inline(never)]
extern "C" fn test_long_fname_1() -> i32 {
    test_long_fname_2()
}

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[link_section = "dummy_tracepoint"]
#[no_mangle]
extern "C" fn _dummy_tracepoint(_arg: *const c_void) -> i32 {
    test_long_fname_1()
}

#[cfg(not(verus_keep_ghost))]
bpf_object!("GPL");
