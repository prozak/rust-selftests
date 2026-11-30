// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_tailcall_bpf2bpf_hierarchy3.c, translated
// by hand; include!d by the generated progs/plain_c_tailcall_bpf2bpf_hierarchy3.rs (scripts/naked_gen.py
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

// HAND: subprog_tail -- translate the C below (see the file comment)
//   static __noinline
//   int subprog_tail(struct __sk_buff *skb, void *jmp_table)
//   {
//       int ret = 0;
//
//       bpf_tail_call_static(skb, jmp_table, 0);
//       return ret;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn subprog_tail(skb: *mut c_void, jmp_table: *mut c_void) -> i32 {
    let ret: i32 = 0;

    bpf_tail_call(skb, jmp_table, 0);
    ret
}

// HAND: classifier_0 -- translate the C below (see the file comment)
//   SEC("tc")
//   __auxiliary
//   int classifier_0(struct __sk_buff *skb)
//   {
//       int ret1, ret2;
//
//       count++;
//       ret1 = subprog_tail(skb, &jmp_table0);
//       ret2 = subprog_tail(skb, &jmp_table1);
//       __sink(ret1);
//       __sink(ret2);
//       return count;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn classifier_0(skb: *mut __sk_buff) -> i32 {
    unsafe { count += 1 };
    let ret1 = subprog_tail(skb as *mut c_void, core::ptr::addr_of!(jmp_table0) as *mut c_void);
    let ret2 = subprog_tail(skb as *mut c_void, core::ptr::addr_of!(jmp_table1) as *mut c_void);
    sink_i32(ret1);
    sink_i32(ret2);
    unsafe { count }
}

// HAND: tailcall_bpf2bpf_hierarchy_3 -- translate the C below (see the file comment)
//   SEC("tc")
//   __success __retval(33)
//   #ifndef __clang__
//   __skip("GCC does not read 'count' again behind the tail calls")
//   #endif
//   int tailcall_bpf2bpf_hierarchy_3(struct __sk_buff *skb)
//   {
//       int ret = 0;
//
//       clobber_regs_stack();
//
//       bpf_tail_call_static(skb, &jmp_table0, 0);
//
//       __sink(ret);
//       return ret;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tailcall_bpf2bpf_hierarchy_3(skb: *mut __sk_buff) -> i32 {
    let ret: i32 = 0;

    clobber_regs_stack();

    bpf_tail_call(skb as *const c_void, &jmp_table0, 0);

    sink_i32(ret);
    ret
}
