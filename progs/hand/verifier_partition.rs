// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_partition.c, translated
// by hand; include!d by the generated progs/verifier_partition.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// #define SUM_BY_BPF_FOR(off)
//   char *volatile p[20];
//   int i, sum = 0;
//
//   for (i = 0; i < 20; i++)
//       p[i] = i & 1 ? small : large;
//   bpf_for(i, 0, 20)
//       sum += p[i][off];
//   return sum
macro_rules! sum_by_bpf_for {
    ($off:expr) => {{
        let mut p = core::mem::MaybeUninit::<[*const i8; 20]>::uninit();
        let pp = p.as_mut_ptr() as *mut *const i8;
        let mut sum: i32 = 0;
        // struct bpf_iter_num: __u64 __opaque[1]
        let mut it = core::mem::MaybeUninit::<u64>::uninit();
        let itp = it.as_mut_ptr() as *mut c_void;

        unsafe {
            let mut i = 0;
            while i < 20 {
                core::ptr::write_volatile(
                    pp.add(i),
                    if i & 1 != 0 { core::ptr::addr_of!(small) as *const i8 } else { core::ptr::addr_of!(large) as *const i8 },
                );
                i += 1;
            }
            // bpf_for(i, 0, 20)
            bpf_iter_num_new(itp, 0, 20);
            loop {
                let t = bpf_iter_num_next(itp) as *mut i32;
                if t.is_null() {
                    break;
                }
                let i = *t;
                if i < 0 || i >= 20 {
                    break;
                }
                sum = sum.wrapping_add(*core::ptr::read_volatile(pp.add(i as usize)).add($off) as i32);
            }
            bpf_iter_num_destroy(itp);
        }
        sum
    }};
}

// HAND: global_no_error -- translate the C below (see the file comment)
//   __noinline __used int global_no_error(int x)
//   {
//       return x;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn global_no_error(x: i32) -> i32 {
    x
}

// HAND: read_u64 -- translate the C below (see the file comment)
//   __noinline int read_u64(__u64 *p)
//   {
//       return p ? 1 : 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn read_u64(p: *mut u64) -> i32 {
    if !p.is_null() {
        1
    } else {
        0
    }
}

// HAND: part_of_dynptr -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("fill: a part of a dynptr")
//   __failure __msg("invalid read from stack")
//   int part_of_dynptr(struct __sk_buff *skb)
//   {
//       struct bpf_dynptr ptr;
//
//       bpf_dynptr_from_skb(skb, 0, &ptr);
//       return *(volatile __u32 *)&ptr;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn part_of_dynptr(skb: *mut __sk_buff) -> i32 {
    // struct bpf_dynptr ptr: __u64 __opaque[2]
    let mut ptr = core::mem::MaybeUninit::<[u64; 2]>::uninit();

    unsafe {
        bpf_dynptr_from_skb(skb as *mut c_void, 0, ptr.as_mut_ptr() as *mut c_void);
        core::ptr::read_volatile(ptr.as_ptr() as *const u32) as i32
    }
}

// HAND: index_from_bpf_for -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("fork: the index is from bpf_for")
//   __success __retval(0)
//   int index_from_bpf_for(void *ctx)
//   {
//       SUM_BY_BPF_FOR(13);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn index_from_bpf_for(_ctx: *mut c_void) -> i32 {
    sum_by_bpf_for!(13)
}

// HAND: index_from_bpf_for_bad -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("fork: the index is from bpf_for, some objects are too small")
//   __failure __msg("invalid access to map value, value_size=14 off=14 size=1")
//   int index_from_bpf_for_bad(void *ctx)
//   {
//       SUM_BY_BPF_FOR(14);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn index_from_bpf_for_bad(_ctx: *mut c_void) -> i32 {
    sum_by_bpf_for!(14)
}
