// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_race.c, translated
// by hand; include!d by the generated progs/arena_race.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_pid_tgid, sink};
use bpf_rs_core::progs::fentry_arg;
use btf_macros::btf;

#[path = "../common/arena.rs"]
mod arena_cast;
use arena_cast::cast_kern;

const __PAGE_SIZE: i32 = 4096;
const NUMA_NO_NODE: i32 = -1;

#[btf]
struct bpf_arena {
    user_vm_start: u64,
}

/// `arena_base(&arena)`: `((struct bpf_arena *)map)->user_vm_start`, a CO-RE
/// read on the map pointer kept in a register.
#[inline(always)]
unsafe fn arena_base() -> u64 {
    let mut map = core::ptr::addr_of!(arena) as *mut bpf_arena;
    sink(&mut map);
    *(*map).user_vm_start().get().unwrap()
}

#[inline(always)]
fn arena_map() -> *mut c_void {
    core::ptr::addr_of!(arena) as *mut c_void
}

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

// static __always_inline void wait_for_release(void)
// {
//     while (!*(volatile int *)&release && can_loop)
//         ;
//     if (!*(volatile int *)&release)
//         timed_out = 1;
// }
#[inline(always)]
unsafe fn wait_for_release() {
    while core::ptr::read_volatile(core::ptr::addr_of!(release)) == 0 && !should_break() {}
    if core::ptr::read_volatile(core::ptr::addr_of!(release)) == 0 {
        timed_out = 1;
    }
}

// old_marker and new_marker are `const volatile`
#[inline(always)]
unsafe fn marker(m: *const u64) -> u64 {
    core::ptr::read_volatile(m)
}

// HAND: alloc_old -- translate the C below (see the file comment)
//   SEC("syscall")
//   int alloc_old(void *ctx)
//   {
//   #if defined(__BPF_FEATURE_ADDR_SPACE_CAST) || defined(BPF_ARENA_FORCE_ASM)
//       __u64 __arena *p;
//       char __arena *base = arena_base(&arena);
//
//       realloc_ptr = NULL;
//       ptr = bpf_arena_alloc_pages(&arena, base + (page_idx + 1) * __PAGE_SIZE, 1,
//                       NUMA_NO_NODE, 0);
//       if (!ptr)
//           return 1;
//       p = (__u64 __arena *)ptr;
//       *p = old_marker;
//       current_marker = old_marker;
//   #else
//       skip = true;
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn alloc_old(_ctx: *mut c_void) -> i32 {
    unsafe {
        let base = arena_base();

        realloc_ptr = core::ptr::null_mut();
        // base + (page_idx + 1) * __PAGE_SIZE: int arithmetic, then the pointer
        ptr = bpf_arena_alloc_pages(
            arena_map(),
            base.wrapping_add(page_idx.wrapping_add(1).wrapping_mul(__PAGE_SIZE) as i64 as u64) as *mut c_void,
            1,
            NUMA_NO_NODE,
            0,
        );
        if ptr.is_null() {
            return 1;
        }
        let p = cast_kern(ptr as *mut u64);
        *p = marker(core::ptr::addr_of!(old_marker));
        current_marker = marker(core::ptr::addr_of!(old_marker));
    }
    0
}

// HAND: free_page -- translate the C below (see the file comment)
//   SEC("syscall")
//   int free_page(void *ctx)
//   {
//   #if defined(__BPF_FEATURE_ADDR_SPACE_CAST) || defined(BPF_ARENA_FORCE_ASM)
//       __u64 __arena *p;
//       __u64 marker;
//
//       if (!ptr)
//           return 1;
//       bpf_arena_free_pages(&arena, ptr, 1);
//       if (!realloc_after_free)
//           return 0;
//
//       marker = new_marker + ++marker_seq;
//       realloc_ptr = bpf_arena_alloc_pages(&arena, ptr, 1, NUMA_NO_NODE, 0);
//       if (!realloc_ptr)
//           return 0;
//       ptr = realloc_ptr;
//       p = (__u64 __arena *)ptr;
//       *p = marker;
//       current_marker = marker;
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn free_page(_ctx: *mut c_void) -> i32 {
    unsafe {
        if ptr.is_null() {
            return 1;
        }
        bpf_arena_free_pages(arena_map(), ptr, 1);
        if !realloc_after_free {
            return 0;
        }

        marker_seq = marker_seq.wrapping_add(1);
        let m = marker(core::ptr::addr_of!(new_marker)).wrapping_add(marker_seq);
        realloc_ptr = bpf_arena_alloc_pages(arena_map(), ptr, 1, NUMA_NO_NODE, 0);
        if realloc_ptr.is_null() {
            return 0;
        }
        ptr = realloc_ptr;
        let p = cast_kern(ptr as *mut u64);
        *p = m;
        current_marker = m;
    }
    0
}

// HAND: try_realloc -- translate the C below (see the file comment)
//   SEC("syscall")
//   int try_realloc(void *ctx)
//   {
//   #if defined(__BPF_FEATURE_ADDR_SPACE_CAST) || defined(BPF_ARENA_FORCE_ASM)
//       __u64 __arena *p;
//
//       realloc_ptr = bpf_arena_alloc_pages(&arena, ptr, 1, NUMA_NO_NODE, 0);
//       if (realloc_ptr) {
//           ptr = realloc_ptr;
//           p = (__u64 __arena *)realloc_ptr;
//           *p = new_marker;
//           current_marker = new_marker;
//       }
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn try_realloc(_ctx: *mut c_void) -> i32 {
    unsafe {
        realloc_ptr = bpf_arena_alloc_pages(arena_map(), ptr, 1, NUMA_NO_NODE, 0);
        if !realloc_ptr.is_null() {
            ptr = realloc_ptr;
            let p = cast_kern(realloc_ptr as *mut u64);
            *p = marker(core::ptr::addr_of!(new_marker));
            current_marker = marker(core::ptr::addr_of!(new_marker));
        }
    }
    0
}

// HAND: deferred_free_prog -- translate the C below (see the file comment)
//   SEC("tp_btf/sys_enter")
//   int BPF_PROG(deferred_free_prog, struct pt_regs *regs, long id)
//   {
//   #if defined(__BPF_FEATURE_ADDR_SPACE_CAST) || defined(BPF_ARENA_FORCE_ASM)
//       if (!deferred_free || bpf_get_current_pid_tgid() != trigger_pid_tgid ||
//           id != trigger_syscall)
//           return 0;
//
//       deferred_free = 0;
//       /* The worker can run on another CPU before the kfunc returns. */
//       worker_armed = 1;
//       bpf_arena_free_pages(&arena, ptr, 1);
//   #endif
//       return 0;
//   }
#[link_section = "tp_btf/sys_enter"]
#[no_mangle]
extern "C" fn deferred_free_prog(ctx: *mut u64) -> i32 {
    // long id is the second argument
    let id = fentry_arg(ctx, 1) as i64;

    unsafe {
        if deferred_free == 0 || bpf_get_current_pid_tgid() != trigger_pid_tgid || id != trigger_syscall {
            return 0;
        }

        deferred_free = 0;
        // The worker can run on another CPU before the kfunc returns.
        worker_armed = 1;
        bpf_arena_free_pages(arena_map(), ptr, 1);
    }
    0
}

// HAND: trace_free_worker -- translate the C below (see the file comment)
//   SEC("fentry/arena_free_worker")
//   int BPF_PROG(trace_free_worker, struct work_struct *work)
//   {
//       if (worker_armed && !target_tid)
//           target_tid = (__u32)bpf_get_current_pid_tgid();
//       return 0;
//   }
#[link_section = "fentry/arena_free_worker"]
#[no_mangle]
extern "C" fn trace_free_worker(_ctx: *mut u64) -> i32 {
    unsafe {
        if worker_armed != 0 && target_tid == 0 {
            target_tid = bpf_get_current_pid_tgid() as u32 as i32;
        }
    }
    0
}

// HAND: trace_free_worker_ret -- translate the C below (see the file comment)
//   SEC("fexit/arena_free_worker")
//   int BPF_PROG(trace_free_worker_ret, struct work_struct *work)
//   {
//       if ((__u32)bpf_get_current_pid_tgid() == target_tid)
//           worker_exited = 1;
//       return 0;
//   }
#[link_section = "fexit/arena_free_worker"]
#[no_mangle]
extern "C" fn trace_free_worker_ret(_ctx: *mut u64) -> i32 {
    unsafe {
        if bpf_get_current_pid_tgid() as u32 == target_tid as u32 {
            worker_exited = 1;
        }
    }
    0
}

// HAND: trace_zap -- translate the C below (see the file comment)
//   /*
//    * Pause a free while it zaps user mappings: after it cleared the kernel PTEs
//    * and flushed the TLB, but before it releases the range. zap_vma_range() is
//    * generic MM code, so it is an fentry target even where
//    * flush_tlb_kernel_range() is inline (arm64).
//    */
//   SEC("?fentry/zap_vma_range")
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
