// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tailcall_bpf2bpf_hierarchy2.c, translated
// by hand; include!d by the generated progs/plain_c_tailcall_bpf2bpf_hierarchy2.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_strtoul, bpf_tail_call};

// A fixed-size array-literal copy gets MemCpyOpt-recognized and rewritten
// to an unresolvable bpf_arena_memcpy kfunc call; a volatile-byte loop is
// the one pattern the optimizer cannot merge into a memcpy.
#[inline(always)]
unsafe fn vcopy(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        i += 1;
    }
}

// bpf_test_utils.h's clobber_regs_stack(): a helper call over a stack
// buffer, then __sink(tmp).
#[inline(always)]
fn clobber_regs_stack() {
    const SRC: [u8; 10] = *b"123456789\0";
    let mut tmp_str = [0u8; 10];
    unsafe { vcopy(tmp_str.as_mut_ptr(), SRC.as_ptr(), tmp_str.len()) };
    let mut tmp: u64 = 0;
    bpf_strtoul(
        tmp_str.as_ptr() as *const c_void,
        tmp_str.len() as u64,
        0,
        &mut tmp as *mut u64 as *mut c_void,
    );
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) tmp, options(nostack, preserves_flags));
    }
    let _ = tmp;
}

// bpf_misc.h's __sink(expr), `asm volatile("" : "+g"(expr))`. An empty asm
// block on a constant leaves a line_info record without an insn of its own
// ("Invalid line_info[..].insn_off" at load); the self-move is one real
// insn.
#[inline(always)]
fn sink_i32(v: i32) {
    let mut v = v;
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) v, options(nostack, preserves_flags));
    }
    let _ = v;
}

// HAND: subprog_tail0 -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail0(struct __sk_buff *skb)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(skb, &jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail0(skb: *mut c_void) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(skb, &jmp_table, 0);
    ret
}

// HAND: classifier_0 -- translate the C below (see the file comment)
//   SEC("tc")
//   __auxiliary
//   int classifier_0(struct __sk_buff *skb)
//   {
//       count0++;
//       subprog_tail0(skb);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn classifier_0(skb: *mut __sk_buff) -> i32 {
    unsafe { count0 += 1 };
    subprog_tail0(skb as *mut c_void);
    0
}

// HAND: subprog_tail1 -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail1(struct __sk_buff *skb)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(skb, &jmp_table, 1);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail1(skb: *mut __sk_buff) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(skb as *const c_void, &jmp_table, 1);
    ret
}

// HAND: classifier_1 -- translate the C below (see the file comment)
//   SEC("tc")
//   __auxiliary
//   int classifier_1(struct __sk_buff *skb)
//   {
//       int ret;
//
//       count1++;
//       ret = subprog_tail1(skb);
//       __sink(ret);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn classifier_1(skb: *mut __sk_buff) -> i32 {
    unsafe { count1 += 1 };
    let ret = subprog_tail1(skb);
    sink_i32(ret);
    0
}

// HAND: tailcall_bpf2bpf_hierarchy_2 -- translate the C below (see the file comment)
//   SEC("tc")
//   __success __retval(33)
//   int tailcall_bpf2bpf_hierarchy_2(struct __sk_buff *skb)
//   {
//       int ret = 0, ret1, ret2;
//
//       clobber_regs_stack();
//
//       ret1 = subprog_tail0(skb);
//       ret2 = subprog_tail1(skb);
//       __sink(ret1);
//       __sink(ret2);
//       __sink(ret);
//       return (count1 << 16) | count0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tailcall_bpf2bpf_hierarchy_2(skb: *mut __sk_buff) -> i32 {
    let ret: i32 = 0;

    clobber_regs_stack();

    let ret1 = subprog_tail0(skb as *mut c_void);
    let ret2 = subprog_tail1(skb);
    sink_i32(ret1);
    sink_i32(ret2);
    sink_i32(ret);
    unsafe { (count1 << 16) | count0 }
}
