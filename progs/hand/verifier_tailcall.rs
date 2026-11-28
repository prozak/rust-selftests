// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_tailcall.c, translated
// by hand; include!d by the generated progs/verifier_tailcall.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: exception_cb_tail_call -- translate the C below (see the file comment)
//   /* The exception callback has no ctx, so its tail call can only be dead code */
//   __used __noinline
//   int exception_cb_tail_call(__u64 cookie)
//   {
//       asm volatile ("            \
//       r0 = 0;                \
//       if r0 == 0 goto +4;        \
//       r2 = %[jmp_table] ll;        \
//       r3 = 0;                \
//       call %[bpf_tail_call];        \
//   "    :
//       : __imm(bpf_tail_call),
//         __imm_addr(jmp_table)
//       : __clobber_common);
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_tail_call(_cookie: u64) -> i32 {
    unsafe {
        core::arch::asm!(
            "r0 = 0",
            "if r0 == 0 goto +4",
            "r2 = {jmp_table} ll",
            "r3 = 0",
            "call 12", // bpf_tail_call
            jmp_table = sym jmp_table,
            out("r0") _, out("r1") _, out("r2") _, out("r3") _, out("r4") _, out("r5") _,
            options(nostack),
        );
    }
    0
}

// HAND: subprog_6args -- translate the C below (see the file comment)
//   __used __noinline
//   static long subprog_6args(long a, long b, long c, long d, long e, long f)
//   {
//       return f;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_6args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, f: i64) -> i64 {
    f
}

// HAND: tail_calls -- translate the C below (see the file comment)
//   static __noinline int tail_calls(struct __sk_buff *skb)
//   {
//       bpf_tail_call_static(skb, &jmp_table, 0);
//       return skb->len;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn tail_calls(skb: *mut c_void) -> i32 {
    // bpf_tail_call_static(skb, &jmp_table, 0)
    bpf_rs_core::helpers::bpf_tail_call(skb, &jmp_table, 0);
    unsafe { (*(skb as *mut __sk_buff)).len as i32 }
}

// HAND: calls_itself -- translate the C below (see the file comment)
//   static __noinline int calls_itself(struct __sk_buff *skb, int n)
//   {
//       int ret = 0;
//
//       if (n)
//           ret = calls_itself(skb, n - 1);
//       return ret + tail_calls(skb);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn calls_itself(skb: *mut c_void, n: i32) -> i32 {
    let mut ret = 0;
    if n != 0 {
        ret = calls_itself(skb, n - 1);
    }
    ret.wrapping_add(tail_calls(skb))
}

// HAND: tail_call_below_recursion -- translate the C below (see the file comment)
//   /* The frames of a subprog that calls itself stay on the stack too: up to a half of it. */
//   SEC("tc")
//   __description("tail call from subprog below a recursive subprog")
//   __arch_x86_64
//   __arch_arm64
//   __failure
//   __msg("tail_calls are not allowed when call stack of previous frames is {{[0-9]+}} bytes")
//   int tail_call_below_recursion(struct __sk_buff *skb)
//   {
//       return calls_itself(skb, 2);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tail_call_below_recursion(skb: *mut __sk_buff) -> i32 {
    calls_itself(skb as *mut c_void, 2)
}
