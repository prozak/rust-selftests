// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Direct translation of tools/testing/selftests/bpf/progs/iters_testmod.c
// (bpf-rs-core idiom): what the verifier makes of the pointers that the
// task_vma / task / num open-coded iterators and the bpf_testmod
// KF_RCU_PROTECTED kfuncs return, checked by passing them to the
// bpf_testmod bpf_kfunc_trusted_*_test / bpf_kfunc_rcu_task_test kfuncs.
// The test_loader decl tags are declared with test_tags! and appended to
// the object's BTF by scripts/btf_test_tags.py.

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::{bpf_get_current_task_btf, bpf_this_cpu_ptr};
use bpf_rs_core::test_tags;
use btf_macros::btf;
use core::ffi::c_void;
use core::mem::MaybeUninit;

#[btf]
struct task_struct {
    pid: i32,
}

#[btf]
struct file {
    f_mode: u32,
}

#[btf]
struct mm_struct {
    exe_file: *mut file,
}

#[btf]
struct vm_area_struct {
    vm_start: u64,
    vm_mm: *mut mm_struct,
    vm_file: *mut file,
}

// struct bpf_iter_testmod_current { u64 __opaque; };
#[repr(C)]
struct bpf_iter_testmod_current {
    __opaque: u64,
}

// struct bpf_dynptr { __u64 __opaque[2]; } __attribute__((aligned(8)));
#[repr(C, align(8))]
struct bpf_dynptr {
    __opaque: [u64; 2],
}

// struct bpf_iter_task_vma { __u64 __opaque[1]; } __attribute__((aligned(8)));
#[repr(C, align(8))]
struct bpf_iter_task_vma {
    __opaque: [u64; 1],
}

// struct bpf_iter_task { __u64 __opaque[3]; } __attribute__((aligned(8)));
#[repr(C, align(8))]
struct bpf_iter_task {
    __opaque: [u64; 3],
}

// struct bpf_iter_num { __u64 __opaque[1]; } __attribute__((aligned(8)));
#[repr(C, align(8))]
struct bpf_iter_num {
    __opaque: [u64; 1],
}

extern "C" {
    fn bpf_iter_task_vma_new(it: *mut bpf_iter_task_vma, task: *mut task_struct, addr: u64) -> i32;
    fn bpf_iter_task_vma_next(it: *mut bpf_iter_task_vma) -> *mut vm_area_struct;
    fn bpf_iter_task_vma_destroy(it: *mut bpf_iter_task_vma);
    fn bpf_iter_task_new(it: *mut bpf_iter_task, task: *mut task_struct, flags: u32) -> i32;
    fn bpf_iter_task_next(it: *mut bpf_iter_task) -> *mut task_struct;
    fn bpf_iter_task_destroy(it: *mut bpf_iter_task);
    fn bpf_iter_num_new(it: *mut bpf_iter_num, start: i32, end: i32) -> i32;
    fn bpf_iter_num_next(it: *mut bpf_iter_num) -> *mut i32;
    fn bpf_iter_num_destroy(it: *mut bpf_iter_num);
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
    // bpf_testmod kfuncs (../test_kmods/bpf_testmod_kfunc.h)
    fn bpf_kfunc_trusted_vma_test(ptr: *mut vm_area_struct);
    fn bpf_kfunc_trusted_task_test(ptr: *mut task_struct);
    fn bpf_kfunc_trusted_num_test(ptr: *mut i32);
    fn bpf_kfunc_rcu_task_test(ptr: *mut task_struct);
    fn bpf_kfunc_ret_rcu_test() -> *mut task_struct;
    fn bpf_kfunc_ret_rcu_test_nostruct(rdonly_buf_size: i32) -> *mut i32;
    fn bpf_iter_testmod_current_new(it: *mut bpf_iter_testmod_current) -> i32;
    fn bpf_iter_testmod_current_next(it: *mut bpf_iter_testmod_current) -> *mut task_struct;
    fn bpf_iter_testmod_current_destroy(it: *mut bpf_iter_testmod_current);
    fn bpf_kfunc_trusted_null_test() -> *mut task_struct;
    fn bpf_kfunc_trusted_nullable_test(ptr__nullable: *mut task_struct);
    fn bpf_dynptr_from_file(file: *mut file, flags: u32, ptr__uninit: *mut bpf_dynptr) -> i32;
    fn bpf_dynptr_file_discard(dynptr: *mut bpf_dynptr) -> i32;
}

test_tags! {
    iter_independent_lifetime_after_next: __success;
    iter_independent_lifetime_after_destroy: __success;
    iter_next_trusted: __success;
    iter_next_trusted_after_destroy: __failure, __msg("invalid mem access 'scalar'");
    iter_next_trusted_after_next: __failure, __msg("invalid mem access 'scalar'");
    iter_next_trusted_after_next_null: __failure, __msg("invalid mem access 'scalar'");
    iter_next_trusted_field_after_destroy: __failure, __msg("invalid mem access 'scalar'");
    iter_next_trusted_field_after_next: __failure, __msg("invalid mem access 'scalar'");
    iter_next_file_dynptr_after_next: __failure, __msg("Leaking reference id=");
    iter_next_file_dynptr_after_destroy: __failure, __msg("Leaking reference id=");
    iter_next_file_dynptr_discard_before_advance: __success;
    iter_next_trusted_current_after_next: __success;
    iter_next_trusted_rcu_field_after_destroy: __success;
    iter_next_trusted_rcu_field_after_next: __success;
    trusted_nullable_kfunc: __success;
    iter_next_rcu_after_destroy: __success;
    iter_next_rcu_after_next: __success;
    iter_next_trusted_or_null: __failure, __msg("Possibly NULL pointer passed to trusted R1");
    iter_next_rcu: __success;
    iter_next_rcu_or_null: __failure, __msg("Possibly NULL pointer passed to trusted R1");
    iter_next_rcu_not_trusted: __failure, __msg("R1 must be referenced or trusted");
    iter_next_ptr_mem_not_trusted: __failure, __msg("R1 type=rdonly_mem expected=fp");
    iter_ret_rcu_test_protected: __failure, __msg("kernel func bpf_kfunc_ret_rcu_test requires RCU critical section protection");
    iter_ret_rcu_test_type: __failure, __msg("Possibly NULL pointer passed to trusted R1");
    iter_ret_rcu_test_protected_nostruct: __failure, __msg("kernel func bpf_kfunc_ret_rcu_test_nostruct requires RCU critical section protection");
    iter_ret_rcu_test_type_nostruct: __failure, __msg("Possibly NULL pointer passed to trusted R1");
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();

    unsafe {
        bpf_iter_task_vma_new(vma_it.as_mut_ptr(), cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(vma_it.as_mut_ptr());
        if !vma_ptr.is_null() {
            bpf_kfunc_trusted_vma_test(vma_ptr);
        }
        bpf_iter_task_vma_destroy(vma_it.as_mut_ptr());
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_or_null(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();

    unsafe {
        bpf_iter_task_vma_new(vma_it.as_mut_ptr(), cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(vma_it.as_mut_ptr());

        bpf_kfunc_trusted_vma_test(vma_ptr);

        bpf_iter_task_vma_destroy(vma_it.as_mut_ptr());
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_rcu(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut task_it = MaybeUninit::<bpf_iter_task>::uninit();

    unsafe {
        bpf_iter_task_new(task_it.as_mut_ptr(), cur_task, 0);

        let task_ptr = bpf_iter_task_next(task_it.as_mut_ptr());
        if !task_ptr.is_null() {
            bpf_kfunc_rcu_task_test(task_ptr);
        }
        bpf_iter_task_destroy(task_it.as_mut_ptr());
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_rcu_or_null(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut task_it = MaybeUninit::<bpf_iter_task>::uninit();

    unsafe {
        bpf_iter_task_new(task_it.as_mut_ptr(), cur_task, 0);

        let task_ptr = bpf_iter_task_next(task_it.as_mut_ptr());

        bpf_kfunc_rcu_task_test(task_ptr);

        bpf_iter_task_destroy(task_it.as_mut_ptr());
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_rcu_not_trusted(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut task_it = MaybeUninit::<bpf_iter_task>::uninit();

    unsafe {
        bpf_iter_task_new(task_it.as_mut_ptr(), cur_task, 0);

        let task_ptr = bpf_iter_task_next(task_it.as_mut_ptr());
        if !task_ptr.is_null() {
            bpf_kfunc_trusted_task_test(task_ptr);
        }
        bpf_iter_task_destroy(task_it.as_mut_ptr());
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_ptr_mem_not_trusted(_ctx: *const c_void) -> i32 {
    let mut num_it = MaybeUninit::<bpf_iter_num>::uninit();

    unsafe {
        bpf_iter_num_new(num_it.as_mut_ptr(), 0, 10);

        let num_ptr = bpf_iter_num_next(num_it.as_mut_ptr());
        if !num_ptr.is_null() {
            bpf_kfunc_trusted_num_test(num_ptr);
        }
        bpf_iter_num_destroy(num_it.as_mut_ptr());
    }
    0
}

#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn iter_ret_rcu_test_protected(_ctx: *const c_void) -> i32 {
    let p = unsafe { bpf_kfunc_ret_rcu_test() };
    *unsafe { &*p }.pid().get().unwrap()
}

#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn iter_ret_rcu_test_type(_ctx: *const c_void) -> i32 {
    unsafe {
        bpf_rcu_read_lock();
        let p = bpf_kfunc_ret_rcu_test();
        bpf_this_cpu_ptr(p as *const c_void);
        bpf_rcu_read_unlock();
    }
    0
}

#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn iter_ret_rcu_test_protected_nostruct(_ctx: *const c_void) -> i32 {
    let p = unsafe { bpf_kfunc_ret_rcu_test_nostruct(4) };
    unsafe { *p }
}

#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn iter_ret_rcu_test_type_nostruct(_ctx: *const c_void) -> i32 {
    unsafe {
        bpf_rcu_read_lock();
        let p = bpf_kfunc_ret_rcu_test_nostruct(4);
        bpf_this_cpu_ptr(p as *const c_void);
        bpf_rcu_read_unlock();
    }
    0
}

#[repr(C)]
struct DynptrVmaFrame {
    dynptr: bpf_dynptr,
    vma_it: bpf_iter_task_vma,
}

/* Programs added at bpf-next 7bba28b3: what stays valid after the iterator advances or is destroyed. */
#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_independent_lifetime_after_next(_ctx: *const c_void) -> i32 {
    let mut cur_it = MaybeUninit::<bpf_iter_testmod_current>::uninit();
    let it = cur_it.as_mut_ptr();

    unsafe {
        bpf_iter_testmod_current_new(it);
        let task = bpf_iter_testmod_current_next(it);
        if !task.is_null() {
            bpf_iter_testmod_current_next(it);
            bpf_kfunc_trusted_task_test(task);
        }
        bpf_iter_testmod_current_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_independent_lifetime_after_destroy(_ctx: *const c_void) -> i32 {
    let mut cur_it = MaybeUninit::<bpf_iter_testmod_current>::uninit();
    let it = cur_it.as_mut_ptr();

    unsafe {
        bpf_iter_testmod_current_new(it);
        let task = bpf_iter_testmod_current_next(it);
        bpf_iter_testmod_current_destroy(it);
        if !task.is_null() {
            bpf_kfunc_trusted_task_test(task);
        }
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_after_destroy(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if !vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return *(&*vma_ptr).vm_start().as_ptr() as i32;
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if !vma_ptr.is_null() {
            let next_vma_ptr = bpf_iter_task_vma_next(it);
            if !next_vma_ptr.is_null() {
                let vm_start: u64 = *(&*vma_ptr).vm_start().as_ptr();
                bpf_iter_task_vma_destroy(it);
                return vm_start as i32;
            }
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_after_next_null(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if !vma_ptr.is_null() {
            let next_vma_ptr = bpf_iter_task_vma_next(it);
            if next_vma_ptr.is_null() {
                let vm_start: u64 = *(&*vma_ptr).vm_start().as_ptr();
                bpf_iter_task_vma_destroy(it);
                return vm_start as i32;
            }
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_field_after_destroy(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return 0;
        }

        let file_ptr: *mut file = *(&*vma_ptr).vm_file().as_ptr();
        bpf_iter_task_vma_destroy(it);
        if !file_ptr.is_null() {
            return *(&*file_ptr).f_mode().as_ptr() as i32;
        }
        0
    }
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_field_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return 0;
        }

        let file_ptr: *mut file = *(&*vma_ptr).vm_file().as_ptr();
        if !file_ptr.is_null() {
            let next_vma_ptr = bpf_iter_task_vma_next(it);
            if !next_vma_ptr.is_null() {
                let mode: u32 = *(&*file_ptr).f_mode().as_ptr();
                bpf_iter_task_vma_destroy(it);
                return mode as i32;
            }
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_file_dynptr_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    // one frame, in clang's order (dynptr below the iterator): the kfuncs
    // get stack addresses, and the prover compares them
    let mut frame = MaybeUninit::<DynptrVmaFrame>::uninit();
    let it = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).vma_it) };
    let dynptr = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).dynptr) };

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return 0;
        }

        let file_ptr: *mut file = *(&*vma_ptr).vm_file().as_ptr();
        if !file_ptr.is_null() {
            bpf_dynptr_from_file(file_ptr, 0, dynptr);
            bpf_iter_task_vma_next(it);
            bpf_dynptr_file_discard(dynptr);
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_file_dynptr_after_destroy(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    // one frame, in clang's order (dynptr below the iterator): the kfuncs
    // get stack addresses, and the prover compares them
    let mut frame = MaybeUninit::<DynptrVmaFrame>::uninit();
    let it = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).vma_it) };
    let dynptr = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).dynptr) };

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return 0;
        }

        let file_ptr: *mut file = *(&*vma_ptr).vm_file().as_ptr();
        if !file_ptr.is_null() {
            bpf_dynptr_from_file(file_ptr, 0, dynptr);
            bpf_iter_task_vma_destroy(it);
            bpf_dynptr_file_discard(dynptr);
            return 0;
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_file_dynptr_discard_before_advance(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    // one frame, in clang's order (dynptr below the iterator): the kfuncs
    // get stack addresses, and the prover compares them
    let mut frame = MaybeUninit::<DynptrVmaFrame>::uninit();
    let it = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).vma_it) };
    let dynptr = unsafe { core::ptr::addr_of_mut!((*frame.as_mut_ptr()).dynptr) };

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if vma_ptr.is_null() {
            bpf_iter_task_vma_destroy(it);
            return 0;
        }

        let file_ptr: *mut file = *(&*vma_ptr).vm_file().as_ptr();
        if !file_ptr.is_null() {
            bpf_dynptr_from_file(file_ptr, 0, dynptr);
            bpf_dynptr_file_discard(dynptr);
            bpf_iter_task_vma_next(it);
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_current_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        if !vma_ptr.is_null() {
            let vma_ptr = bpf_iter_task_vma_next(it);
            if !vma_ptr.is_null() {
                bpf_kfunc_trusted_vma_test(vma_ptr);
            }
        }
        bpf_iter_task_vma_destroy(it);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_rcu_field_after_destroy(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        let mut file_ptr: *mut file = core::ptr::null_mut();
        if !vma_ptr.is_null() {
            let mm_ptr: *mut mm_struct = *(&*vma_ptr).vm_mm().as_ptr();
            /* exe_file has RCU protection independent of the iterator. */
            if !mm_ptr.is_null() {
                file_ptr = *(&*mm_ptr).exe_file().as_ptr();
            }
        }

        bpf_iter_task_vma_destroy(it);
        if !file_ptr.is_null() {
            return *(&*file_ptr).f_mode().as_ptr() as i32;
        }
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_trusted_rcu_field_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut vma_it = MaybeUninit::<bpf_iter_task_vma>::uninit();
    let it = vma_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_vma_new(it, cur_task, 0);

        let vma_ptr = bpf_iter_task_vma_next(it);
        let mut file_ptr: *mut file = core::ptr::null_mut();
        if !vma_ptr.is_null() {
            let mm_ptr: *mut mm_struct = *(&*vma_ptr).vm_mm().as_ptr();
            /* exe_file has RCU protection independent of the iterator. */
            if !mm_ptr.is_null() {
                file_ptr = *(&*mm_ptr).exe_file().as_ptr();
            }
        }

        let mut mode: u32 = 0;
        bpf_iter_task_vma_next(it);
        if !file_ptr.is_null() {
            mode = *(&*file_ptr).f_mode().as_ptr();
        }
        bpf_iter_task_vma_destroy(it);
        mode as i32
    }
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn trusted_nullable_kfunc(_ctx: *const c_void) -> i32 {
    unsafe {
        let task = bpf_kfunc_trusted_null_test();
        bpf_kfunc_trusted_nullable_test(task);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_rcu_after_destroy(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut task_it = MaybeUninit::<bpf_iter_task>::uninit();
    let it = task_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_new(it, cur_task, 0);

        let task_ptr = bpf_iter_task_next(it);
        bpf_iter_task_destroy(it);
        if task_ptr.is_null() {
            return 0;
        }

        bpf_kfunc_rcu_task_test(task_ptr);
    }
    0
}

#[link_section = "raw_tp/sys_enter"]
#[no_mangle]
extern "C" fn iter_next_rcu_after_next(_ctx: *const c_void) -> i32 {
    let cur_task: *mut task_struct = bpf_get_current_task_btf();
    let mut task_it = MaybeUninit::<bpf_iter_task>::uninit();
    let it = task_it.as_mut_ptr();

    unsafe {
        bpf_iter_task_new(it, cur_task, 0);

        let task_ptr = bpf_iter_task_next(it);
        if !task_ptr.is_null() {
            bpf_iter_task_next(it);
            bpf_kfunc_rcu_task_test(task_ptr);
        }
        bpf_iter_task_destroy(it);
    }
    0
}

bpf_object!("GPL");
