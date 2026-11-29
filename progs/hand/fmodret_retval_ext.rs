// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/fmodret_retval_ext.c, translated
// by hand; include!d by the generated progs/fmodret_retval_ext.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: plain_ctx -- translate the C below (see the file comment)
//   SEC("freplace")
//   int plain_ctx(unsigned long long *ctx)
//   {
//       return 7;
//   }
#[link_section = "freplace"]
#[no_mangle]
extern "C" fn plain_ctx(_ctx: *mut u64) -> i32 {
    7
}

// HAND: arg_ctx -- translate the C below (see the file comment)
//   SEC("freplace")
//   int arg_ctx(unsigned long long *ctx __arg_ctx)
//   {
//       return 7;
//   }
#[link_section = "freplace"]
#[no_mangle]
extern "C" fn arg_ctx(_ctx: *mut u64) -> i32 {
    7
}
