// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_no_limits.c, translated
// by hand; include!d by the generated progs/verifier_no_limits.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_kptr_xchg, bpf_map_lookup_elem};

// bpf_obj_new(typeof(*p)) passes bpf_core_type_id_local() of the struct
// BTF_TYPE_ID: many_kptrs_id local struct many_kptrs
// BTF_TYPE_ID: obj_kptrs_id local struct obj_kptrs
extern "C" {
    fn many_kptrs_id() -> u64;
    fn obj_kptrs_id() -> u64;
}

// struct obj_kptrs {
//     struct task_struct __kptr *first;
//     struct one_kptr task[499];
// };
// 500 kptrs in an allocated object. The generator writes the kptr tag of
// `first` into the file's btf_type_tags! from the C object.
#[allow(non_camel_case_types)]
#[repr(C)]
struct obj_kptrs {
    first: *mut task_struct,
    task: [one_kptr; 499],
}

// HAND: kptrs_1000 -- translate the C below (see the file comment)
//   SEC("?tc")
//   __success __retval(0)
//   int kptrs_1000(void *ctx)
//   {
//       struct many_kptrs *v = bpf_map_lookup_elem(&kptr_map, &(int){ 0 });
//       struct task_struct *t;
//
//       if (!v)
//           return 1;
//       t = bpf_kptr_xchg(&v->task[999].p, NULL);
//       if (t)
//           bpf_task_release(t);
//       return v->x;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn kptrs_1000(_ctx: *mut c_void) -> i32 {
    let key: i32 = 0;
    let v = bpf_map_lookup_elem(&kptr_map, &key) as *mut many_kptrs;

    if v.is_null() {
        return 1;
    }
    unsafe {
        let t = bpf_kptr_xchg(core::ptr::addr_of_mut!((*v).task[999].p) as *mut c_void, core::ptr::null_mut());
        if !t.is_null() {
            bpf_task_release(t);
        }
        (*v).x as i32
    }
}

// HAND: kptrs_1000_bad -- translate the C below (see the file comment)
//   SEC("?tc")
//   __failure __msg("kptr access misaligned")
//   int kptrs_1000_bad(void *ctx)
//   {
//       struct many_kptrs *v = bpf_map_lookup_elem(&kptr_map, &(int){ 0 });
//
//       if (!v)
//           return 1;
//       *(volatile int *)((void *)&v->task[999].p + 4) = 1;
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn kptrs_1000_bad(_ctx: *mut c_void) -> i32 {
    let key: i32 = 0;
    let v = bpf_map_lookup_elem(&kptr_map, &key) as *mut many_kptrs;

    if v.is_null() {
        return 1;
    }
    unsafe {
        // *(volatile int *)((void *)&v->task[999].p + 4) = 1;
        core::ptr::write_volatile((core::ptr::addr_of_mut!((*v).task[999].p) as *mut u8).add(4) as *mut i32, 1);
    }
    0
}

// HAND: kptrs_1000_obj_new -- translate the C below (see the file comment)
//   SEC("?tc")
//   __success __retval(1)
//   int kptrs_1000_obj_new(void *ctx)
//   {
//       struct many_kptrs *p = bpf_obj_new(typeof(*p));
//
//       if (!p)
//           return 1;
//       bpf_obj_drop(p);
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn kptrs_1000_obj_new(_ctx: *mut c_void) -> i32 {
    let p = unsafe { bpf_obj_new(many_kptrs_id()) } as *mut many_kptrs;

    if p.is_null() {
        return 1;
    }
    unsafe {
        bpf_obj_drop(p as *mut c_void);
    }
    0
}

// HAND: kptrs_500_obj_bad -- translate the C below (see the file comment)
//   SEC("?tc")
//   __failure __msg("direct access to kptr is disallowed")
//   int kptrs_500_obj_bad(void *ctx)
//   {
//       struct obj_kptrs *p = bpf_obj_new(typeof(*p));
//
//       if (!p)
//           return 1;
//       *(volatile long *)&p->task[498].p = 1;
//       bpf_obj_drop(p);
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn kptrs_500_obj_bad(_ctx: *mut c_void) -> i32 {
    let p = unsafe { bpf_obj_new(obj_kptrs_id()) } as *mut obj_kptrs;

    if p.is_null() {
        return 1;
    }
    unsafe {
        // *(volatile long *)&p->task[498].p = 1;
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).task[498].p) as *mut i64, 1);
        bpf_obj_drop(p as *mut c_void);
    }
    0
}
