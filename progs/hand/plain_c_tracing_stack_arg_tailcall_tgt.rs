// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tracing_stack_arg_tailcall_tgt.c, translated
// by hand; include!d by the generated progs/plain_c_tracing_stack_arg_tailcall_tgt.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_tail_call;

// HAND: callee_stack -- translate the C below (see the file comment)
//   /* g and h are on the stack, for the x86-64 kernel convention too. */
//   static __noinline __u64 callee_stack(__u64 a, __u64 b, __u64 c, __u64 d,
//                        __u64 e, __u64 f, __u64 g, __u64 h)
//   {
//       return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn callee_stack(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
    a.wrapping_add(b.wrapping_mul(2))
        .wrapping_add(c.wrapping_mul(3))
        .wrapping_add(d.wrapping_mul(4))
        .wrapping_add(e.wrapping_mul(5))
        .wrapping_add(f.wrapping_mul(6))
        .wrapping_add(g.wrapping_mul(7))
        .wrapping_add(h.wrapping_mul(8))
}

// HAND: call_stack -- translate the C below (see the file comment)
//   /* No stack args of its own, so it can share a program with a tail call. */
//   static __noinline __u64 call_stack(__u64 x)
//   {
//       return callee_stack(x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7,
//                   x + 8);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn call_stack(x: u64) -> u64 {
    callee_stack(
        x.wrapping_add(1),
        x.wrapping_add(2),
        x.wrapping_add(3),
        x.wrapping_add(4),
        x.wrapping_add(5),
        x.wrapping_add(6),
        x.wrapping_add(7),
        x.wrapping_add(8),
    )
}

// HAND: subprog_tail -- translate the C below (see the file comment)
//   /* Makes the program tail_call_reachable, though callee_stack() is not. */
//   static __noinline int subprog_tail(void *ctx)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(ctx, &jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail(ctx: *mut c_void) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(ctx, &jmp_table, 0);
    ret
}

// HAND: run -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0) __arch_x86_64 __arch_arm64
//   int run(void *ctx)
//   {
//   #if defined(__clang__) && defined(__BPF_FEATURE_STACK_ARGUMENT)
//       ret_stack = call_stack(base);
//   #endif
//       return subprog_tail(ctx);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn run(ctx: *mut c_void) -> i32 {
    unsafe {
        ret_stack = call_stack(base);
    }
    subprog_tail(ctx)
}
