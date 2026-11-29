// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_noarena.c, translated
// by hand; include!d by the generated progs/arena_noarena.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: arena_arg_no_arena -- translate the C below (see the file comment)
//   SEC("syscall")
//   __arch_x86_64
//   __arch_arm64
//   __failure __msg("arena pointer requires a program with an associated arena")
//   int arena_arg_no_arena(void *ctx)
//   {
//       bpf_kfunc_arena_arg_test((u64 *)1);
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_arg_no_arena(_ctx: *mut c_void) -> i32 {
    // bpf_kfunc_arena_arg_test((u64 *)1);
    unsafe {
        bpf_kfunc_arena_arg_test(1usize as *mut c_void);
    }
    0
}
