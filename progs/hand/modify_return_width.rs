// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/modify_return_width.c, translated
// by hand; include!d by the generated progs/modify_return_width.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_pid_tgid, bpf_get_func_ret};

// bpf_get_current_pid_tgid() >> 32 == pid: the int is converted to u64
#[inline(always)]
fn from_pid() -> bool {
    bpf_get_current_pid_tgid() >> 32 == unsafe { pid } as u64
}

// HAND: mod_int -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_modify_return_test")
//   long BPF_PROG(mod_int, int a, int *b, int ret)
//   {
//       return bpf_get_current_pid_tgid() >> 32 == pid ? value : 0;
//   }
#[link_section = "fmod_ret/bpf_modify_return_test"]
#[no_mangle]
extern "C" fn mod_int(_ctx: *mut u64) -> i64 {
    if from_pid() {
        unsafe { value as i64 }
    } else {
        0
    }
}

// HAND: exit_int -- translate the C below (see the file comment)
//   SEC("fexit/bpf_modify_return_test")
//   int BPF_PROG(exit_int, int a, int *b, int ret)
//   {
//       if (bpf_get_current_pid_tgid() >> 32 == pid)
//           bpf_get_func_ret(ctx, &int_ret);
//       return 0;
//   }
#[link_section = "fexit/bpf_modify_return_test"]
#[no_mangle]
extern "C" fn exit_int(ctx: *mut u64) -> i32 {
    if from_pid() {
        bpf_get_func_ret(ctx as *const c_void, core::ptr::addr_of_mut!(int_ret));
    }
    0
}

// HAND: mod_bool -- translate the C below (see the file comment)
//   SEC("fmod_ret/bpf_testmod_modify_return_bool")
//   long BPF_PROG(mod_bool, bool ret)
//   {
//       return bpf_get_current_pid_tgid() >> 32 == pid ? value : 0;
//   }
#[link_section = "fmod_ret/bpf_testmod_modify_return_bool"]
#[no_mangle]
extern "C" fn mod_bool(_ctx: *mut u64) -> i64 {
    if from_pid() {
        unsafe { value as i64 }
    } else {
        0
    }
}

// HAND: exit_bool -- translate the C below (see the file comment)
//   SEC("fexit/bpf_testmod_modify_return_bool")
//   int BPF_PROG(exit_bool, bool ret)
//   {
//       if (bpf_get_current_pid_tgid() >> 32 == pid)
//           bpf_get_func_ret(ctx, &bool_ret);
//       return 0;
//   }
#[link_section = "fexit/bpf_testmod_modify_return_bool"]
#[no_mangle]
extern "C" fn exit_bool(ctx: *mut u64) -> i32 {
    if from_pid() {
        bpf_get_func_ret(ctx as *const c_void, core::ptr::addr_of_mut!(bool_ret));
    }
    0
}
