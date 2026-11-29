// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/timed_may_goto_ext.c, translated
// by hand; include!d by the generated progs/timed_may_goto_ext.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_ktime_get_ns;

/// bpf_experimental.h's `can_loop`: a may_goto insn (BPF_JMP | BPF_JCOND,
/// opcode 0xe5) that falls through while the loop may go on and jumps when
/// its budget is spent. Returns true when the loop has to stop.
#[inline(always)]
unsafe fn should_break() -> bool {
    let mut r: u64 = 0;
    core::arch::asm!(
        "1:",
        ".byte 0xe5",
        ".byte 0",
        ".long ((2f - 1b - 8) / 8) & 0xffff",
        ".short 0",
        "goto 3f",
        "2:",
        "{r} = 1",
        "3:",
        r = inout(reg) r,
        options(nostack, preserves_flags),
    );
    r != 0
}

// HAND: spins -- translate the C below (see the file comment)
//   static __noinline int spins(void)
//   {
//       __u64 t0 = bpf_ktime_get_ns();
//
//       while (can_loop)
//           ;
//       return bpf_ktime_get_ns() - t0 > 100 * 1000 * 1000;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn spins() -> i32 {
    let t0 = bpf_ktime_get_ns();

    // while (can_loop) ;
    while !unsafe { should_break() } {}
    (bpf_ktime_get_ns().wrapping_sub(t0) > 100 * 1000 * 1000) as i32
}

// HAND: replacement -- translate the C below (see the file comment)
//   /* Each call of an extension prog is an invocation: one of its two calls spins. */
//   SEC("freplace")
//   int replacement(int i)
//   {
//       return spins() + spins() + i;
//   }
#[link_section = "freplace"]
#[no_mangle]
extern "C" fn replacement(i: i32) -> i32 {
    spins().wrapping_add(spins()).wrapping_add(i)
}
