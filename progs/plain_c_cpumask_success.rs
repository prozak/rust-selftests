// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/plain_c_cpumask_success.c
// (bpf-rs-core idiom): test_populate of progs/cpumask_success.c with a plain
// counted loop in place of bpf_for() (progs/cpumask_success.rs has the
// bpf_iter_num one), plus what cpumask_common.h declares: `err`,
// `global_mask` and `__cpumask_map`.
//
// The __kptr member of the map value is a plain pointer here and gets its
// BTF_KIND_TYPE_TAG from the btf_type_tags! declaration at the bottom, which
// scripts/btf_type_tags.py applies to the built object.

#![allow(non_upper_case_globals, non_camel_case_types)]

use core::ffi::c_void;
use core::ptr::{addr_of_mut, write_bytes};

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;
use bpf_rs_core::maps::{self, BpfMap};
use bpf_rs_core::{bpf_object, btf_type_tags, test_tags};

test_tags! {
    test_populate: __success;
}

struct bpf_cpumask;
struct cpumask;

extern "C" {
    fn bpf_cpumask_create() -> *mut bpf_cpumask;
    fn bpf_cpumask_release(cpumask: *mut bpf_cpumask);
    fn bpf_cpumask_test_cpu(cpu: u32, cpumask: *const cpumask) -> u8;
    fn bpf_cpumask_populate(cpumask: *mut bpf_cpumask, src: *mut c_void, src_sz: usize) -> i32;
}

// C (cpumask_common.h): private(MASK) static struct bpf_cpumask __kptr * global_mask;
// Nothing in plain_c_cpumask_success.c uses it, so the C object carries a
// .bss.MASK map holding only this pointer. rustc drops an unreferenced
// private static (as linked_list.rs's glock2), so the Rust object has no
// .bss.MASK and no `global_mask: kptr` type tag; no program or test touches
// it.
// translint: allow(private-layout)
#[allow(dead_code)]
#[link_section = ".bss.MASK"]
static mut global_mask: *mut bpf_cpumask = core::ptr::null_mut();

#[repr(C)]
struct __cpumask_map_value {
    cpumask: *mut bpf_cpumask,
}

#[link_section = ".maps"]
#[no_mangle]
static __cpumask_map: BpfMap<i32, __cpumask_map_value, { maps::ARRAY }, 1> = BpfMap::new();

#[no_mangle]
static mut err: i32 = 0;
#[no_mangle]
static mut pid: i32 = 0;
#[no_mangle]
static mut nr_cpus: i32 = 0;

#[inline(always)]
fn cast(m: *mut bpf_cpumask) -> *const cpumask {
    m as *const cpumask
}

fn is_test_task() -> bool {
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as i32;
    unsafe { pid == cur_pid }
}

/* Mask is guaranteed to be large enough for bpf_cpumask_t. */
const CPUMASK_TEST_MASKLEN: usize = 16; // sizeof(cpumask_t) with the pinned config's NR_CPUS=128

/* Add an extra word for the test_populate_reject_unaligned test. */
#[no_mangle]
static mut bits: [u64; CPUMASK_TEST_MASKLEN / 8 + 1] = [0; CPUMASK_TEST_MASKLEN / 8 + 1];

#[link_section = "tp_btf/task_newtask"]
#[no_mangle]
extern "C" fn test_populate(_ctx: *const u64) -> i32 {
    if !is_test_task() {
        return 0;
    }

    unsafe {
        /* Set only odd bits. */
        write_bytes(addr_of_mut!(bits) as *mut u8, 0xaa, CPUMASK_TEST_MASKLEN);

        let mask = bpf_cpumask_create();
        if mask.is_null() {
            err = 1;
            return 0;
        }

        'out: {
            /* Pass the entire bits array, the kfunc will only copy the valid bits. */
            let ret = bpf_cpumask_populate(mask, addr_of_mut!(bits) as *mut c_void, CPUMASK_TEST_MASKLEN);
            if ret != 0 {
                err = 2;
                break 'out;
            }

            /*
             * Test is there to appease the verifier. We cannot directly
             * access NR_CPUS, the upper bound for nr_cpus, so we infer
             * it from the size of cpumask_t.
             */
            if nr_cpus < 0 || (nr_cpus as usize) > CPUMASK_TEST_MASKLEN * 8 {
                err = 3;
                break 'out;
            }

            // C: for (i = 0; i < nr_cpus; i++), `nr_cpus` read from .bss on
            // every iteration
            let mut i: i32 = 0;
            while i < nr_cpus {
                /* Odd-numbered bits should be set, even ones unset. */
                let bit = bpf_cpumask_test_cpu(i as u32, cast(mask)) & 1 != 0;
                if bit != (i % 2 != 0) {
                    err = 4;
                    break;
                }
                i += 1;
            }
        }

        bpf_cpumask_release(mask);
    }

    0
}

btf_type_tags! {
    __cpumask_map_value.cpumask: kptr;
}

bpf_object!("GPL");
