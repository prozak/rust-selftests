// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_dynptr_success.c, translated
// by hand; include!d by the generated progs/plain_c_dynptr_success.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The four programs of dynptr_success.c whose loops were `bpf_for()`; here
// every loop is the plain C counter loop (`int i`, compared as the C compares
// it, stepped by one). prog_tests/plain_c.c runs each program on a packet and
// expects `err == 0`.

use core::mem::MaybeUninit;
use core::ptr::{addr_of_mut, write_bytes};

use bpf_rs_core::helpers::{bpf_dynptr_read, bpf_dynptr_write};

// The C object is built at -O2. At the default opt-level 3 the 32-byte
// bpf_memcmp() loop of test_dynptr_memset_xdp_chunks comes out as 32
// compares in a row against the constant 42; at 2 it stays the loop the C
// object has, reading both buffers.
// RUSTC_OPT_LEVEL: 2

const XDP_DROP: i32 = 1;
const PAGE_SIZE_64K: u32 = 65536;
const DYNPTR_MEMSET_VAL: u8 = 42;

#[allow(non_camel_case_types)]
#[repr(C, align(8))]
struct bpf_dynptr {
    __opaque: [u64; 2],
}

#[inline(always)]
fn dp(p: &MaybeUninit<bpf_dynptr>) -> *mut c_void {
    p.as_ptr() as *mut c_void
}

/* static inline int bpf_memcmp(const char *a, const char *b, u32 size)
 * {
 *     int i;
 *
 *     for (i = 0; i < size; i++) {
 *         if (a[i] != b[i])
 *             return a[i] < b[i] ? -1 : 1;
 *     }
 *     return 0;
 * }
 * BPF char is signed; `i < size` is an unsigned comparison. */
#[inline]
fn bpf_memcmp(a: *const u8, b: *const u8, size: u32) -> i32 {
    let mut i: i32 = 0;
    while (i as u32) < size {
        let x = unsafe { *a.add(i as usize) };
        let y = unsafe { *b.add(i as usize) };
        if x != y {
            return if (x as i8) < (y as i8) { -1 } else { 1 };
        }
        i += 1;
    }
    0
}

/* static int fill_xdp(struct bpf_dynptr *ptr, __u32 start, __u32 n)
 * {
 *     __u8 b;
 *     int i;
 *
 *     for (i = 0; i < n; i++) {
 *         b = (start + i) % 251;
 *         if (bpf_dynptr_write(ptr, start + i, &b, 1, 0))
 *             return 1;
 *     }
 *     return 0;
 * } */
fn fill_xdp(ptr: *mut c_void, start: u32, n: u32) -> i32 {
    let mut b: u8;
    let mut i: i32 = 0;

    while (i as u32) < n {
        b = (start.wrapping_add(i as u32) % 251) as u8;
        if bpf_dynptr_write(ptr, start.wrapping_add(i as u32) as u64, addr_of_mut!(b) as *mut c_void, 1, 0) != 0 {
            return 1;
        }
        i += 1;
    }
    0
}

/* static int check_xdp(struct bpf_dynptr *ptr, __u32 at, __u32 n, __u32 from)
 * {
 *     __u8 b;
 *     int i;
 *
 *     for (i = 0; i < n; i++) {
 *         if (bpf_dynptr_read(&b, 1, ptr, at + i, 0))
 *             return 1;
 *         if (b != (__u8)((from + i) % 251))
 *             return 1;
 *     }
 *     return 0;
 * } */
fn check_xdp(ptr: *mut c_void, at: u32, n: u32, from: u32) -> i32 {
    let mut b = MaybeUninit::<u8>::uninit();
    let mut i: i32 = 0;

    while (i as u32) < n {
        if bpf_dynptr_read(b.as_mut_ptr() as *mut c_void, 1, ptr, at.wrapping_add(i as u32) as u64, 0) != 0 {
            return 1;
        }
        /* both sides of the C comparison are promoted to int */
        if unsafe { b.assume_init() } as i32 != (from.wrapping_add(i as u32) % 251) as u8 as i32 {
            return 1;
        }
        i += 1;
    }
    0
}

// HAND: test_dynptr_copy_xdp_overlap -- translate the C below (see the file comment)
//   SEC("?xdp")
//   __success
//   int test_dynptr_copy_xdp_overlap(struct xdp_md *xdp)
//   {
//       void *data_end = (void *)(long)xdp->data_end;
//       void *data = (void *)(long)xdp->data;
//       __u32 off = data_end - data - 1000;
//       struct bpf_dynptr ptr;
//
//       bpf_dynptr_from_xdp(xdp, 0, &ptr);
//       if (fill_xdp(&ptr, off, 1300)) {
//           err = 1;
//           return XDP_DROP;
//       }
//       err = bpf_dynptr_copy(&ptr, off + 100, &ptr, off, 1200);
//       if (err)
//           return XDP_DROP;
//       if (check_xdp(&ptr, off + 100, 1200, off))
//           err = 2;
//       return XDP_DROP;
//   }
#[link_section = "?xdp"]
#[no_mangle]
extern "C" fn test_dynptr_copy_xdp_overlap(xdp: *mut xdp_md) -> i32 {
    let data_end = unsafe { (*xdp).data_end } as u64;
    let data = unsafe { (*xdp).data } as u64;
    let off = data_end.wrapping_sub(data).wrapping_sub(1000) as u32;
    let ptr = MaybeUninit::<bpf_dynptr>::uninit();

    unsafe {
        bpf_dynptr_from_xdp(xdp as *mut c_void, 0, dp(&ptr));
    }
    if fill_xdp(dp(&ptr), off, 1300) != 0 {
        unsafe { err = 1 };
        return XDP_DROP;
    }
    unsafe {
        err = bpf_dynptr_copy(dp(&ptr), off.wrapping_add(100) as u64, dp(&ptr), off as u64, 1200);
        if err != 0 {
            return XDP_DROP;
        }
    }
    if check_xdp(dp(&ptr), off.wrapping_add(100), 1200, off) != 0 {
        unsafe { err = 2 };
    }
    XDP_DROP
}

// HAND: test_dynptr_copy_xdp_overlap_src_linear -- translate the C below (see the file comment)
//   SEC("?xdp")
//   __success
//   int test_dynptr_copy_xdp_overlap_src_linear(struct xdp_md *xdp)
//   {
//       void *data_end = (void *)(long)xdp->data_end;
//       void *data = (void *)(long)xdp->data;
//       __u32 lin = data_end - data;
//       struct bpf_dynptr ptr;
//
//       bpf_dynptr_from_xdp(xdp, 0, &ptr);
//       if (fill_xdp(&ptr, lin - 64, 118)) {
//           err = 1;
//           return XDP_DROP;
//       }
//       err = bpf_dynptr_copy(&ptr, lin - 10, &ptr, lin - 64, 64);
//       if (err)
//           return XDP_DROP;
//       if (check_xdp(&ptr, lin - 10, 64, lin - 64))
//           err = 2;
//       return XDP_DROP;
//   }
#[link_section = "?xdp"]
#[no_mangle]
extern "C" fn test_dynptr_copy_xdp_overlap_src_linear(xdp: *mut xdp_md) -> i32 {
    let data_end = unsafe { (*xdp).data_end } as u64;
    let data = unsafe { (*xdp).data } as u64;
    let lin = data_end.wrapping_sub(data) as u32;
    let ptr = MaybeUninit::<bpf_dynptr>::uninit();

    unsafe {
        bpf_dynptr_from_xdp(xdp as *mut c_void, 0, dp(&ptr));
    }
    if fill_xdp(dp(&ptr), lin.wrapping_sub(64), 118) != 0 {
        unsafe { err = 1 };
        return XDP_DROP;
    }
    unsafe {
        err = bpf_dynptr_copy(dp(&ptr), lin.wrapping_sub(10) as u64, dp(&ptr), lin.wrapping_sub(64) as u64, 64);
        if err != 0 {
            return XDP_DROP;
        }
    }
    if check_xdp(dp(&ptr), lin.wrapping_sub(10), 64, lin.wrapping_sub(64)) != 0 {
        unsafe { err = 2 };
    }
    XDP_DROP
}

// HAND: test_dynptr_copy_xdp_overlap_dst_frag -- translate the C below (see the file comment)
//   SEC("?xdp")
//   __success
//   int test_dynptr_copy_xdp_overlap_dst_frag(struct xdp_md *xdp)
//   {
//       void *data_end = (void *)(long)xdp->data_end;
//       void *data = (void *)(long)xdp->data;
//       __u32 lin = data_end - data;
//       struct bpf_dynptr ptr;
//
//       bpf_dynptr_from_xdp(xdp, 0, &ptr);
//       if (fill_xdp(&ptr, lin - 10, 84)) {
//           err = 1;
//           return XDP_DROP;
//       }
//       err = bpf_dynptr_copy(&ptr, lin + 10, &ptr, lin - 10, 64);
//       if (err)
//           return XDP_DROP;
//       if (check_xdp(&ptr, lin + 10, 64, lin - 10))
//           err = 2;
//       return XDP_DROP;
//   }
#[link_section = "?xdp"]
#[no_mangle]
extern "C" fn test_dynptr_copy_xdp_overlap_dst_frag(xdp: *mut xdp_md) -> i32 {
    let data_end = unsafe { (*xdp).data_end } as u64;
    let data = unsafe { (*xdp).data } as u64;
    let lin = data_end.wrapping_sub(data) as u32;
    let ptr = MaybeUninit::<bpf_dynptr>::uninit();

    unsafe {
        bpf_dynptr_from_xdp(xdp as *mut c_void, 0, dp(&ptr));
    }
    if fill_xdp(dp(&ptr), lin.wrapping_sub(10), 84) != 0 {
        unsafe { err = 1 };
        return XDP_DROP;
    }
    unsafe {
        err = bpf_dynptr_copy(dp(&ptr), lin.wrapping_add(10) as u64, dp(&ptr), lin.wrapping_sub(10) as u64, 64);
        if err != 0 {
            return XDP_DROP;
        }
    }
    if check_xdp(dp(&ptr), lin.wrapping_add(10), 64, lin.wrapping_sub(10)) != 0 {
        unsafe { err = 2 };
    }
    XDP_DROP
}

// HAND: test_dynptr_memset_xdp_chunks -- translate the C below (see the file comment)
//   SEC("xdp")
//   __success
//   int test_dynptr_memset_xdp_chunks(struct xdp_md *xdp)
//   {
//       u32 data_sz, chunk_sz, offset = 0;
//       const int max_chunks = 200;
//       struct bpf_dynptr ptr_xdp;
//       char expected_buf[32];
//       char buf[32];
//       int i;
//
//       __builtin_memset(expected_buf, DYNPTR_MEMSET_VAL, sizeof(expected_buf));
//
//       /* ptr_xdp is backed by non-contiguous memory */
//       bpf_dynptr_from_xdp(xdp, 0, &ptr_xdp);
//       data_sz = bpf_dynptr_size(&ptr_xdp);
//
//       err = bpf_dynptr_memset(&ptr_xdp, 0, data_sz, DYNPTR_MEMSET_VAL);
//       if (err) {
//           /*
//            * bpf_dynptr_memset() eventually called bpf_xdp_pointer()
//            * where if data_sz is greater than 0xffff, -EFAULT will be
//            * returned. For 64K page size, data_sz is greater than
//            * 64K, so error is expected and let us zero out error and
//            * return success.
//            */
//           if (data_sz >= PAGE_SIZE_64K)
//               err = 0;
//           goto out;
//       }
//
//       for (i = 0; i < max_chunks; i++) {
//           offset = i * sizeof(buf);
//           if (offset >= data_sz)
//               goto out;
//           chunk_sz = min_t(u32, sizeof(buf), data_sz - offset);
//           err = bpf_dynptr_read(&buf, chunk_sz, &ptr_xdp, offset, 0);
//           if (err)
//               goto out;
//           err = bpf_memcmp(buf, expected_buf, sizeof(buf));
//           if (err)
//               goto out;
//       }
//   out:
//       return XDP_DROP;
//   }
#[link_section = "xdp"]
#[no_mangle]
extern "C" fn test_dynptr_memset_xdp_chunks(xdp: *mut xdp_md) -> i32 {
    let max_chunks: i32 = 200;
    let ptr_xdp = MaybeUninit::<bpf_dynptr>::uninit();
    let mut expected_buf = MaybeUninit::<[u8; 32]>::uninit();
    let mut buf = MaybeUninit::<[u8; 32]>::uninit();

    unsafe { write_bytes(expected_buf.as_mut_ptr() as *mut u8, DYNPTR_MEMSET_VAL, 32) };

    /* ptr_xdp is backed by non-contiguous memory */
    unsafe {
        bpf_dynptr_from_xdp(xdp as *mut c_void, 0, dp(&ptr_xdp));
    }
    let data_sz = unsafe { bpf_dynptr_size(dp(&ptr_xdp)) } as u32;

    'out: {
        unsafe {
            err = bpf_dynptr_memset(dp(&ptr_xdp), 0, data_sz as u64, DYNPTR_MEMSET_VAL);
            if err != 0 {
                /*
                 * bpf_dynptr_memset() eventually called bpf_xdp_pointer()
                 * where if data_sz is greater than 0xffff, -EFAULT will be
                 * returned. For 64K page size, data_sz is greater than
                 * 64K, so error is expected and let us zero out error and
                 * return success.
                 */
                if data_sz >= PAGE_SIZE_64K {
                    err = 0;
                }
                break 'out;
            }
        }

        let mut i: i32 = 0;
        while i < max_chunks {
            /* i * sizeof(buf): the int is converted to unsigned long */
            let offset: u32 = (i as u64).wrapping_mul(32) as u32;
            if offset >= data_sz {
                break 'out;
            }
            let chunk_sz: u32 = if 32 < data_sz - offset { 32 } else { data_sz - offset };
            unsafe {
                err = bpf_dynptr_read(buf.as_mut_ptr() as *mut c_void, chunk_sz as u64, dp(&ptr_xdp), offset as u64, 0) as i32;
                if err != 0 {
                    break 'out;
                }
                err = bpf_memcmp(buf.as_ptr() as *const u8, expected_buf.as_ptr() as *const u8, 32);
                if err != 0 {
                    break 'out;
                }
            }
            i += 1;
        }
    }
    XDP_DROP
}
