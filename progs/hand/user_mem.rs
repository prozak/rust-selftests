// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/user_mem.c, translated
// by hand; include!d by the generated progs/user_mem.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;

const USER_MEM_MMAP: i32 = 1;
const USER_MEM_UNMAP: i32 = 2;
const USER_MEM_COPY_INSNS: i32 = 3;
const USER_MEM_COPY: i32 = 4;

// HAND: user_mem_test -- translate the C below (see the file comment)
//   SEC("uprobe.s//proc/self/exe:user_mem_trigger")
//   int user_mem_test(struct pt_regs *ctx)
//   {
//       u32 size;
//
//       if ((bpf_get_current_pid_tgid() >> 32) != monitored_pid)
//           return 0;
//
//       switch (action) {
//       case USER_MEM_MMAP:
//           user_addr = bpf_user_anon_mmap(map_len, map_prot);
//           break;
//       case USER_MEM_UNMAP:
//           ret = bpf_user_munmap(user_addr, map_len);
//           break;
//       case USER_MEM_COPY_INSNS:
//           ret = bpf_copy_to_user((void *)user_addr, insns, sizeof(insns), 0);
//           break;
//       case USER_MEM_COPY:
//           /* Bound the kfunc length using a local copy of copy_size. */
//           size = copy_size;
//           if (size > sizeof(data)) {
//               ret = -22; /* -EINVAL */
//               break;
//           }
//           ret = bpf_copy_to_user((void *)user_addr, data, size, copy_flags);
//           break;
//       }
//
//       return 0;
//   }
#[link_section = "uprobe.s//proc/self/exe:user_mem_trigger"]
#[no_mangle]
extern "C" fn user_mem_test(_ctx: *mut pt_regs) -> i32 {
    unsafe {
        if (bpf_get_current_pid_tgid() >> 32) != monitored_pid as u64 {
            return 0;
        }

        match action {
            USER_MEM_MMAP => {
                user_addr = bpf_user_anon_mmap(map_len, map_prot);
            }
            USER_MEM_UNMAP => {
                ret = bpf_user_munmap(user_addr, map_len);
            }
            USER_MEM_COPY_INSNS => {
                ret = bpf_copy_to_user(
                    user_addr as *mut c_void,
                    core::ptr::addr_of!(insns) as *mut c_void,
                    core::mem::size_of_val(&insns) as u32,
                    0,
                );
            }
            USER_MEM_COPY => {
                // Bound the kfunc length using a local copy of copy_size.
                let size = copy_size;
                if size > core::mem::size_of_val(&data) as u32 {
                    ret = -22; // -EINVAL
                } else {
                    ret = bpf_copy_to_user(user_addr as *mut c_void, core::ptr::addr_of!(data) as *mut c_void, size, copy_flags);
                }
            }
            _ => {}
        }
    }
    0
}

// HAND: user_mem_nonsleepable -- translate the C below (see the file comment)
//   SEC("?uprobe//proc/self/exe:user_mem_trigger")
//   __failure
//   __msg("program must be sleepable to call sleepable kfunc bpf_user_anon_mmap")
//   __msg("cannot be used in non-sleepable program")
//   int user_mem_nonsleepable(struct pt_regs *ctx)
//   {
//       bpf_user_anon_mmap(4096, 1);
//       return 0;
//   }
#[link_section = "?uprobe//proc/self/exe:user_mem_trigger"]
#[no_mangle]
extern "C" fn user_mem_nonsleepable(_ctx: *mut pt_regs) -> i32 {
    unsafe {
        bpf_user_anon_mmap(4096, 1);
    }
    0
}

// HAND: user_mem_no_sysadmin -- translate the C below (see the file comment)
//   SEC("?uprobe.s//proc/self/exe:user_mem_trigger")
//   __failure_unpriv __caps_unpriv(CAP_BPF | CAP_PERFMON)
//   __msg_unpriv("calling kernel function bpf_user_anon_mmap is not allowed")
//   int user_mem_no_sysadmin(struct pt_regs *ctx)
//   {
//       bpf_user_anon_mmap(4096, 1);
//       return 0;
//   }
#[link_section = "?uprobe.s//proc/self/exe:user_mem_trigger"]
#[no_mangle]
extern "C" fn user_mem_no_sysadmin(_ctx: *mut pt_regs) -> i32 {
    unsafe {
        bpf_user_anon_mmap(4096, 1);
    }
    0
}
