// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/rcu_reentry.c, translated
// by hand; include!d by the generated progs/rcu_reentry.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_task_btf, bpf_task_storage_delete, bpf_task_storage_get, sync_fetch_and_add_i32};
use btf_macros::btf;

const BPF_LOCAL_STORAGE_GET_F_CREATE: u64 = 1;

#[btf]
struct task_struct {
    pid: i32,
}

// HAND: reenter -- translate the C below (see the file comment)
//   SEC("fentry/rcu_segcblist_enqueue")
//   int BPF_PROG(reenter)
//   {
//       struct task_struct *cur;
//
//       if (done || !target_pid)
//           return 0;
//
//       cur = bpf_get_current_task_btf();
//       if (cur->pid != target_pid)
//           return 0;
//
//       /* Issue the nested call exactly once, so the test is deterministic. */
//       done = 1;
//       __sync_fetch_and_add(&hits, 1);
//
//       /* Re-enter via a task-storage delete, which calls call_rcu_tasks_trace(). */
//       if (!bpf_task_storage_get(&task_stg, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE))
//           __sync_fetch_and_add(&get_errs, 1);
//       else if (bpf_task_storage_delete(&task_stg, cur))
//           __sync_fetch_and_add(&del_errs, 1);
//
//       return 0;
//   }
#[link_section = "fentry/rcu_segcblist_enqueue"]
#[no_mangle]
extern "C" fn reenter(_ctx: *mut u64) -> i32 {
    unsafe {
        if done != 0 || target_pid == 0 {
            return 0;
        }

        let cur = bpf_get_current_task_btf::<task_struct>();
        if *(&*cur).pid().get().unwrap() != target_pid {
            return 0;
        }

        // Issue the nested call exactly once, so the test is deterministic.
        done = 1;
        sync_fetch_and_add_i32(core::ptr::addr_of_mut!(hits), 1);

        // Re-enter via a task-storage delete, which calls call_rcu_tasks_trace().
        if bpf_task_storage_get(&task_stg, cur, core::ptr::null(), BPF_LOCAL_STORAGE_GET_F_CREATE).is_null() {
            sync_fetch_and_add_i32(core::ptr::addr_of_mut!(get_errs), 1);
        } else if bpf_task_storage_delete(&task_stg, cur) != 0 {
            sync_fetch_and_add_i32(core::ptr::addr_of_mut!(del_errs), 1);
        }
    }
    0
}
