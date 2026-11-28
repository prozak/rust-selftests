// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/test_build_id.c,
// bpf-rs-core idiom.
//
// NOTE: exercises bpf_get_stack()/user-stack unwinding and uprobe.multi
// attach, both of which require the QEMU oracle (FLAVOR=qemu); see
// stacktrace_map.rs for precedent.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_get_stack, bpf_probe_read_kernel};
use bpf_rs_core::progs::fentry_arg as arg;
use btf_macros::btf;
use core::ffi::c_void;

const BPF_BUILD_ID_SIZE: usize = 20;
const BPF_F_USER_STACK: u64 = 1 << 8;
const BPF_F_USER_BUILD_ID: u64 = 1 << 11;

// build_id.h: the helper issues getpgid() with this (nonexistent) pid after
// paging out the build ID page.
const TARGET_SYSCALL_ARG: u64 = 0x7ffffffe;

// x86-64: the first syscall argument is regs->di
#[btf]
struct pt_regs {
    di: u64,
}

#[repr(C)]
struct bpf_stack_build_id {
    status: i32,
    build_id: [u8; BPF_BUILD_ID_SIZE],
    offset_or_ip: u64,
}

#[no_mangle]
static mut stack_sleepable: [bpf_stack_build_id; 128] = unsafe { core::mem::zeroed() };
#[no_mangle]
static mut res_sleepable: i32 = 0;

#[no_mangle]
static mut stack_nofault: [bpf_stack_build_id; 128] = unsafe { core::mem::zeroed() };
#[no_mangle]
static mut res_nofault: i32 = 0;

#[link_section = "uprobe.multi/./uprobe_multi:uprobe"]
#[no_mangle]
extern "C" fn uprobe_nofault(ctx: *const c_void) -> i32 {
    let buf = core::ptr::addr_of_mut!(stack_nofault) as *mut c_void;
    let size = core::mem::size_of::<[bpf_stack_build_id; 128]>() as u32;
    let ret = bpf_get_stack(ctx, buf, size, BPF_F_USER_STACK | BPF_F_USER_BUILD_ID) as i32;
    unsafe { res_nofault = ret };

    0
}

#[link_section = "uprobe.multi.s/./uprobe_multi:uprobe"]
#[no_mangle]
extern "C" fn uprobe_sleepable(ctx: *const c_void) -> i32 {
    let buf = core::ptr::addr_of_mut!(stack_sleepable) as *mut c_void;
    let size = core::mem::size_of::<[bpf_stack_build_id; 128]>() as u32;
    let ret = bpf_get_stack(ctx, buf, size, BPF_F_USER_STACK | BPF_F_USER_BUILD_ID) as i32;
    unsafe { res_sleepable = ret };

    0
}

#[no_mangle]
static mut stack_rawtp_sleepable: [bpf_stack_build_id; 128] = unsafe { core::mem::zeroed() };
#[no_mangle]
static mut res_rawtp_sleepable: i32 = 0;

#[no_mangle]
static mut stack_rawtp_nofault: [bpf_stack_build_id; 128] = unsafe { core::mem::zeroed() };
#[no_mangle]
static mut res_rawtp_nofault: i32 = 0;

#[no_mangle]
static mut target_syscall: i32 = 0;

#[inline(always)]
fn is_target_syscall(regs: *const pt_regs, id: i64) -> bool {
    if id != unsafe { target_syscall } as i64 {
        return false;
    }
    // PT_REGS_PARM1_CORE_SYSCALL(regs): BPF_CORE_READ(regs, di)
    let mut parm1: u64 = 0;
    bpf_probe_read_kernel(&mut parm1, 8, unsafe { (&*regs).di().as_ptr() } as *const c_void);
    parm1 == TARGET_SYSCALL_ARG
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn rawtp_nofault(ctx: *const u64) -> i32 {
    let regs = arg(ctx, 0) as *const pt_regs;
    let id = arg(ctx, 1) as i64;

    if !is_target_syscall(regs, id) {
        return 0;
    }

    // Record only the first hit, a later match must not overwrite it.
    if unsafe { res_rawtp_nofault } != 0 {
        return 0;
    }

    let buf = core::ptr::addr_of_mut!(stack_rawtp_nofault) as *mut c_void;
    let size = core::mem::size_of::<[bpf_stack_build_id; 128]>() as u32;
    let ret = bpf_get_stack(ctx as *const c_void, buf, size, BPF_F_USER_STACK | BPF_F_USER_BUILD_ID) as i32;
    unsafe { res_rawtp_nofault = ret };

    0
}

#[link_section = "raw_tp.s/sys_enter"]
#[no_mangle]
extern "C" fn rawtp_sleepable(ctx: *const u64) -> i32 {
    let regs = arg(ctx, 0) as *const pt_regs;
    let id = arg(ctx, 1) as i64;

    if !is_target_syscall(regs, id) {
        return 0;
    }

    // Record only the first hit, a later match must not overwrite it.
    if unsafe { res_rawtp_sleepable } != 0 {
        return 0;
    }

    let buf = core::ptr::addr_of_mut!(stack_rawtp_sleepable) as *mut c_void;
    let size = core::mem::size_of::<[bpf_stack_build_id; 128]>() as u32;
    let ret = bpf_get_stack(ctx as *const c_void, buf, size, BPF_F_USER_STACK | BPF_F_USER_BUILD_ID) as i32;
    unsafe { res_rawtp_sleepable = ret };

    0
}

bpf_object!("GPL");
