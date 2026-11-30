// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_arena_race.c, translated
// by hand; include!d by the generated progs/plain_c_arena_race.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;

// static void wait_for_release(void)
// {
//     while (!*(volatile int *)&release)
//         ;
//     if (!*(volatile int *)&release)
//         timed_out = 1;
// }
unsafe fn wait_for_release() {
    while core::ptr::read_volatile(core::ptr::addr_of!(release)) == 0 {}
    if core::ptr::read_volatile(core::ptr::addr_of!(release)) == 0 {
        timed_out = 1;
    }
}

// HAND: trace_zap -- translate the C below (see the file comment)
//   /*
//    * Pause a free while it zaps user mappings: after it cleared the kernel PTEs
//    * and flushed the TLB, but before it releases the range. zap_vma_range() is
//    * generic MM code, so it is an fentry target even where
//    * flush_tlb_kernel_range() is inline (arm64).
//    */
//   SEC("?fentry/zap_vma_range")
//   __success
//   int BPF_PROG(trace_zap, struct vm_area_struct *vma, unsigned long address,
//            unsigned long size)
//   {
//       if ((__u32)bpf_get_current_pid_tgid() != target_tid)
//           return 0;
//       zap_entered = 1;
//       if (pause_on_zap)
//           wait_for_release();
//       return 0;
//   }
#[link_section = "?fentry/zap_vma_range"]
#[no_mangle]
extern "C" fn trace_zap(_ctx: *mut u64) -> i32 {
    unsafe {
        if bpf_get_current_pid_tgid() as u32 != target_tid as u32 {
            return 0;
        }
        zap_entered = 1;
        if pause_on_zap != 0 {
            wait_for_release();
        }
    }
    0
}
