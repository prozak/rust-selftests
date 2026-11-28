// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

use bpf_rs_core::bpf_object;
use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::sink;

// static in C; #[no_mangle] + #[inline(never)] keeps it a distinct global
// function (matching __noinline) instead of being folded into the caller.
#[no_mangle]
#[inline(never)]
extern "C" fn test_ctx_global_func(skb: *const __sk_buff) -> i32 {
    // The argument is not used. rustc's LLVM then hands callers `poison` for
    // it, and llc (LLVM 24) selects poison as 0: the verifier sees NULL where
    // this global subprogram wants its ctx. clang keeps the argument (its
    // noinline functions are noipa from the start). One `rX = rX` uses it.
    let mut used = skb as *mut __sk_buff;
    sink(&mut used);
    // C: volatile int retval = 1; return retval;
    let mut retval: i32 = 1;
    unsafe {
        core::ptr::write_volatile(&mut retval, 1);
        core::ptr::read_volatile(&retval)
    }
}

#[link_section = "freplace/test_pkt_access"]
#[no_mangle]
extern "C" fn new_test_pkt_access(skb: *const __sk_buff) -> i32 {
    test_ctx_global_func(skb)
}

bpf_object!("GPL");
