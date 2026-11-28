// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/test_global_func8.c,
// bpf-rs-core idiom. __success verifier test: a noinline global function
// call whose result gates a branch.

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::{bpf_get_prandom_u32, sink};
use bpf_rs_core::test_tags;

#[no_mangle]
#[inline(never)]
pub extern "C" fn foo(skb: *const __sk_buff) -> i32 {
    // The argument is not used. rustc's LLVM then hands callers `poison` for
    // it, and llc (LLVM 24) selects poison as 0: the verifier sees NULL where
    // this global subprogram wants its ctx. clang keeps the argument (its
    // noinline functions are noipa from the start). One `rX = rX` uses it.
    let mut used = skb as *mut __sk_buff;
    sink(&mut used);
    bpf_get_prandom_u32() as i32
}

test_tags! {
    global_func8: __success;
}

#[link_section = "cgroup_skb/ingress"]
#[no_mangle]
pub extern "C" fn global_func8(skb: *const __sk_buff) -> i32 {
    if foo(skb) == 0 {
        return 0;
    }

    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
