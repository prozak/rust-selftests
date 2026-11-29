// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_arena_stack.c, translated
// by hand; include!d by the generated progs/verifier_arena_stack.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: __kfunc_btf_root -- translate the C below (see the file comment)
//   /* BTF FUNC records are not generated for kfuncs referenced from inline assembly */
//   void __kfunc_btf_root(void)
//   {
//       struct prog_test_pair_arg s = {};
//
//       bpf_kfunc_call_stack_arg(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
//       bpf_kfunc_call_test_pair_arg_nofit(0, 0, 0, 0, s);
//       bpf_throw(0);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    let s = prog_test_pair_arg { lo: 0, hi: 0 };
    unsafe {
        bpf_kfunc_call_stack_arg(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        bpf_kfunc_call_test_pair_arg_nofit(0, 0, 0, 0, s);
        bpf_throw(0);
    }
}
