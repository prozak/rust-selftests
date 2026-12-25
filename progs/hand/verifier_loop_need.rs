// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_loop_need.c, translated
// by hand; include!d by the generated progs/verifier_loop_need.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_prandom_u32;

// HAND: call_in_a_long_loop -- translate the C below (see the file comment)
//   /* What a call returns is made anew in every iteration, like what is loaded */
//   OK("a long loop carries what a call returns")
//   int call_in_a_long_loop(void *ctx)
//   {
//       u64 sum = 0;
//       u32 x = 0;
//       int i;
//
//       for (i = 0; i < 20000; i++) {
//           sum += vals[x];
//           x = bpf_get_prandom_u32() & 7;
//       }
//       return sum;
//   }
#[link_section = "socket"]
#[no_mangle]
extern "C" fn call_in_a_long_loop(_ctx: *mut c_void) -> i32 {
    let mut sum: u64 = 0;
    let mut x: u32 = 0;
    for _ in 0..20000 {
        sum = sum.wrapping_add(unsafe { vals[x as usize] });
        x = bpf_get_prandom_u32() & 7;
    }
    sum as i32
}
