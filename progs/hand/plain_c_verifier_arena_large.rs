// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_verifier_arena_large.c, translated
// by hand; include!d by the generated progs/plain_c_verifier_arena_large.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// Arena pointers: rustc cannot spell an address-space-qualified pointer, so
// an arena pointer is a plain `*mut u8` holding the arena's user address (what
// the kfuncs return and what an `.addr_space.1` global's ld_imm64 yields), and
// every access goes through `cast_kern` (the hand-encoded
// `addr_space_cast(r, 0, 1)` that clang inserts before each `__arena`
// dereference), as in the twin progs/hand/verifier_arena_large.rs. The loops
// are the plain C's: an `int` counter, no cond_break.

const PAGE_SIZE: u64 = 4096;
const NUMA_NO_NODE: i32 = -1;

/// `bpf_addr_space_cast(ptr, 0, 1)`: in-place single-register encoding.
#[inline(always)]
unsafe fn cast_kern(p: *mut u8) -> *mut u8 {
    let mut p = p;
    core::arch::asm!(
        ".byte 0xBF",
        ".ifc {0}, r0", ".byte 0x00", ".endif",
        ".ifc {0}, r1", ".byte 0x11", ".endif",
        ".ifc {0}, r2", ".byte 0x22", ".endif",
        ".ifc {0}, r3", ".byte 0x33", ".endif",
        ".ifc {0}, r4", ".byte 0x44", ".endif",
        ".ifc {0}, r5", ".byte 0x55", ".endif",
        ".ifc {0}, r6", ".byte 0x66", ".endif",
        ".ifc {0}, r7", ".byte 0x77", ".endif",
        ".ifc {0}, r8", ".byte 0x88", ".endif",
        ".ifc {0}, r9", ".byte 0x99", ".endif",
        ".short 1",
        ".long 1",
        inout(reg) p,
        options(nostack, preserves_flags),
    );
    p
}

#[inline(always)]
unsafe fn arena_map() -> *mut c_void {
    core::ptr::addr_of!(arena) as *mut c_void
}

const PAGE_CNT: i32 = 100;

#[inline(always)]
unsafe fn alloc(addr: *mut u8, cnt: u32) -> *mut u8 {
    bpf_arena_alloc_pages(arena_map(), addr as *mut c_void, cnt, NUMA_NO_NODE, 0) as *mut u8
}

#[inline(always)]
unsafe fn free(ptr: *mut u8, cnt: u32) {
    bpf_arena_free_pages(arena_map(), ptr as *mut c_void, cnt)
}

/// `&page[i]`, the arena global array of arena pointers, as a kernel pointer.
#[inline(always)]
unsafe fn page_slot(i: i32) -> *mut *mut u8 {
    (cast_kern(core::ptr::addr_of_mut!(page) as *mut u8) as *mut *mut u8).add(i as usize)
}

// HAND: alloc_pages -- translate the C below (see the file comment)
//   /*
//    * Check that arena's range_tree algorithm allocates pages sequentially
//    * on the first pass and then fills in all gaps on the second pass.
//    */
//   __noinline int alloc_pages(int page_cnt, int pages_atonce, bool first_pass,
//           int max_idx, int step)
//   {
//       __u8 __arena *pg;
//       int i, pg_idx;
//
//       for (i = 0; i < page_cnt; i++) {
//           pg = bpf_arena_alloc_pages(&arena, NULL, pages_atonce,
//                          NUMA_NO_NODE, 0);
//           if (!pg)
//               return step;
//           pg_idx = (unsigned long) (pg - base) / PAGE_SIZE;
//           if (first_pass) {
//               /* Pages must be allocated sequentially */
//               if (pg_idx != i)
//                   return step + 100;
//           } else {
//               /* Allocator must fill into gaps */
//               if (pg_idx >= max_idx || (pg_idx & 1))
//                   return step + 200;
//           }
//           *pg = pg_idx;
//           page[pg_idx] = pg;
//       }
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn alloc_pages(page_cnt: i32, pages_atonce: i32, first_pass: bool, max_idx: i32, step: i32) -> i32 {
    let mut i: i32 = 0;
    while i < page_cnt {
        let pg = unsafe { alloc(core::ptr::null_mut(), pages_atonce as u32) };
        if pg.is_null() {
            return step;
        }
        let pg_idx = ((pg as u64).wrapping_sub(unsafe { base } as u64) / PAGE_SIZE) as i32;
        if first_pass {
            // Pages must be allocated sequentially
            if pg_idx != i {
                return step.wrapping_add(100);
            }
        } else {
            // Allocator must fill into gaps
            if pg_idx >= max_idx || (pg_idx & 1) != 0 {
                return step.wrapping_add(200);
            }
        }
        unsafe {
            *cast_kern(pg) = pg_idx as u8;
            *(cast_kern(core::ptr::addr_of_mut!(page) as *mut u8) as *mut *mut u8).add(pg_idx as usize) = pg;
        }
        i += 1;
    }
    0
}

// HAND: big_alloc2 -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0) __skip_without_arena
//   int big_alloc2(void *ctx)
//   {
//       __u8 __arena *pg;
//       int i, err;
//
//       base = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
//       if (!base)
//           return 1;
//       bpf_arena_free_pages(&arena, (void __arena *)base, 1);
//
//       err = alloc_pages(PAGE_CNT, 1, true, PAGE_CNT, 2);
//       if (err)
//           return err;
//
//       /* Clear all even pages */
//       for (i = 0; i < PAGE_CNT; i += 2) {
//           pg = page[i];
//           if (*pg != i)
//               return 3;
//           bpf_arena_free_pages(&arena, (void __arena *)pg, 1);
//           page[i] = NULL;
//       }
//
//       /* Allocate into freed gaps */
//       err = alloc_pages(PAGE_CNT / 2, 1, false, PAGE_CNT, 4);
//       if (err)
//           return err;
//
//       /* Free pairs of pages */
//       for (i = 0; i < PAGE_CNT; i += 4) {
//           pg = page[i];
//           if (*pg != i)
//               return 5;
//           bpf_arena_free_pages(&arena, (void __arena *)pg, 2);
//           page[i] = NULL;
//           barrier();
//           page[i + 1] = NULL;
//       }
//
//       /* Allocate 2 pages at a time into freed gaps */
//       err = alloc_pages(PAGE_CNT / 4, 2, false, PAGE_CNT, 6);
//       if (err)
//           return err;
//
//       /* Check pages without freeing */
//       for (i = 0; i < PAGE_CNT; i += 2) {
//           pg = page[i];
//           if (*pg != i)
//               return 7;
//       }
//
//       pg = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
//
//       if (!pg)
//           return 8;
//       /*
//        * The first PAGE_CNT pages are occupied. The new page
//        * must be above.
//        */
//       if ((pg - base) / PAGE_SIZE < PAGE_CNT)
//           return 9;
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn big_alloc2(_ctx: *mut c_void) -> i32 {
    unsafe { base = alloc(core::ptr::null_mut(), 1) };
    if unsafe { base }.is_null() {
        return 1;
    }
    unsafe { free(base, 1) };

    let err = alloc_pages(PAGE_CNT, 1, true, PAGE_CNT, 2);
    if err != 0 {
        return err;
    }

    // Clear all even pages
    let mut i: i32 = 0;
    while i < PAGE_CNT {
        let pg = unsafe { *page_slot(i) };
        if unsafe { *cast_kern(pg) } as i32 != i {
            return 3;
        }
        unsafe {
            free(pg, 1);
            *page_slot(i) = core::ptr::null_mut();
        }
        i += 2;
    }

    // Allocate into freed gaps
    let err = alloc_pages(PAGE_CNT / 2, 1, false, PAGE_CNT, 4);
    if err != 0 {
        return err;
    }

    // Free pairs of pages
    let mut i: i32 = 0;
    while i < PAGE_CNT {
        let pg = unsafe { *page_slot(i) };
        if unsafe { *cast_kern(pg) } as i32 != i {
            return 5;
        }
        unsafe {
            free(pg, 2);
            *page_slot(i) = core::ptr::null_mut();
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst); // barrier()
            *page_slot(i + 1) = core::ptr::null_mut();
        }
        i += 4;
    }

    // Allocate 2 pages at a time into freed gaps
    let err = alloc_pages(PAGE_CNT / 4, 2, false, PAGE_CNT, 6);
    if err != 0 {
        return err;
    }

    // Check pages without freeing
    let mut i: i32 = 0;
    while i < PAGE_CNT {
        let pg = unsafe { *page_slot(i) };
        if unsafe { *cast_kern(pg) } as i32 != i {
            return 7;
        }
        i += 2;
    }

    let pg = unsafe { alloc(core::ptr::null_mut(), 1) };

    if pg.is_null() {
        return 8;
    }
    // The first PAGE_CNT pages are occupied. The new page
    // must be above. (`pg - base` is a ptrdiff_t and PAGE_SIZE an int enum
    // value: a signed division and a signed compare in the C.)
    if (pg as i64).wrapping_sub(unsafe { base } as i64) / (PAGE_SIZE as i64) < PAGE_CNT as i64 {
        return 9;
    }
    0
}
