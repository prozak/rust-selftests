// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tailcall_bpf2bpf2.c, translated
// by hand; include!d by the generated progs/plain_c_tailcall_bpf2bpf2.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_tail_call;

/// bpf_legacy.h's `load_byte(skb, 0)`: the llvm.bpf.load.byte builtin, a
/// BPF_LD | BPF_ABS | BPF_B insn. It takes the skb in r6, leaves the byte in
/// r0 and clobbers r1-r5 like a call.
#[inline(always)]
unsafe fn load_byte_0(skb: *mut c_void) -> u64 {
    let v: u64;
    core::arch::asm!(
        "r0 = *(u8 *)skb[0]",
        in("r6") skb,
        lateout("r0") v,
        lateout("r1") _,
        lateout("r2") _,
        lateout("r3") _,
        lateout("r4") _,
        lateout("r5") _,
        options(nostack, preserves_flags),
    );
    v
}

// HAND: subprog_tail -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail(struct __sk_buff *skb)
//   {
//       int ret = 1;
//
//       if (load_byte(skb, 0))
//           bpf_tail_call_static(skb, &jmp_table, 1);
//       else
//           bpf_tail_call_static(skb, &jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail(skb: *mut c_void) -> i32 {
    let ret: i32 = 1;

    if unsafe { load_byte_0(skb) } != 0 {
        bpf_tail_call(skb, &jmp_table, 1);
    } else {
        bpf_tail_call(skb, &jmp_table, 0);
    }
    ret
}

// HAND: classifier_0 -- translate the C below (see the file comment)
//   SEC("tc")
//   __success __retval(1)
//   #ifndef __clang__
//   __skip("GCC does not keep the skb in R6 for LD_ABS")
//   #endif
//   int classifier_0(struct __sk_buff *skb)
//   {
//       count++;
//       return subprog_tail(skb);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn classifier_0(skb: *mut __sk_buff) -> i32 {
    unsafe {
        count += 1;
    }
    subprog_tail(skb as *mut c_void)
}
