// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_data_ptrs_fail.c, translated
// by hand; include!d by the generated progs/arena_data_ptrs_fail.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: prog -- translate the C below (see the file comment)
//   SEC("syscall")
//   int prog(void *ctx)
//   {
//       return y;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn prog(_ctx: *mut c_void) -> i32 {
    unsafe { y }
}
