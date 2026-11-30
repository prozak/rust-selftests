// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tailcall_bpf2bpf_hierarchy1.c, translated
// by hand; include!d by the generated progs/plain_c_tailcall_bpf2bpf_hierarchy1.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_strtoul, bpf_tail_call};

// A fixed-size array-literal copy gets MemCpyOpt-recognized and rewritten
// to an unresolvable bpf_arena_memcpy kfunc call; a volatile-byte loop is
// the one pattern the optimizer cannot merge into a memcpy
// (progs/tailcall_bpf2bpf_hierarchy1.rs).
#[inline(always)]
unsafe fn vcopy(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        i += 1;
    }
}

// bpf_misc.h's __sink(expr), `asm volatile("" : "+g"(expr))`. Both values
// are constants after inlining, so two empty asm blocks would leave two
// line_info records on one insn offset ("Invalid line_info[..].insn_off"
// at load); the self-move is one real insn each.
#[inline(always)]
fn sink_i32(v: i32) {
    let mut v = v;
    unsafe {
        core::arch::asm!("{0} = {0}", inout(reg) v, options(nostack, preserves_flags));
    }
    let _ = v;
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
}

// HAND: subprog_tail -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail(struct __sk_buff *skb)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(skb, &jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail(skb: *mut c_void) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(skb, &jmp_table, 0);
    ret
}

// HAND: entry -- translate the C below (see the file comment)
//   SEC("tc")
//   __success __retval(1)
//   int entry(struct __sk_buff *skb)
//   {
//       int ret = 1, ret1, ret2;
//
//       clobber_regs_stack();
//
//       count++;
//       ret1 = subprog_tail(skb);
//       ret2 = subprog_tail(skb);
//       __sink(ret1);
//       __sink(ret2);
//
//       return ret;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn entry(skb: *mut __sk_buff) -> i32 {
    let ret: i32 = 1;

    clobber_regs_stack();

    unsafe { count += 1 };
    let ret1 = subprog_tail(skb as *mut c_void);
    let ret2 = subprog_tail(skb as *mut c_void);
    sink_i32(ret1);
    sink_i32(ret2);

    ret
}
