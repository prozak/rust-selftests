// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

// Direct translation of tools/testing/selftests/bpf/progs/jit_insns_arena.c
// (bpf-rs-core idiom). The two programs are the arena cases of
// prog_tests/jit_insns.c (RUN_TESTS(jit_insns_arena)): each allocates one
// arena page and runs its instruction sequence as inline assembly, with the
// C's register choices and clobbers, and returns whether the accumulated
// XOR of the results and the expected values is non-zero. The "i" operands
// are the little-endian constants of the C (this build is little-endian).

use core::ffi::c_void;

use bpf_rs_core::{bpf_map, bpf_object, test_tags};

bpf_map! {
    arena {
        r#type: *const [i32; 33],       // BPF_MAP_TYPE_ARENA
        map_flags: *const [i32; 1024],  // BPF_F_MMAPABLE
        max_entries: *const [i32; 2],
    }
}

const NUMA_NO_NODE: i32 = -1;

extern "C" {
    fn bpf_arena_alloc_pages(
        map: *mut c_void,
        addr: *mut c_void,
        page_cnt: u32,
        node_id: i32,
        flags: u64,
    ) -> *mut c_void;
}

test_tags! {
    arena_zero_off: __success, __retval(0);
    cast_to_user: __success, __retval(0);
    arena_offsets: __success, __retval(0);
    arena_offsets_ldsx: __success, __retval(0);
    arena_offsets_atomics: __success, __retval(0);
    arena_acq_rel: __success, __retval(0);
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_zero_off(_ctx: *mut c_void) -> i32 {
    let page = unsafe {
        bpf_arena_alloc_pages(
            &arena as *const arena as *mut c_void,
            core::ptr::null_mut(),
            1,
            NUMA_NO_NODE,
            0,
        )
    };
    if page.is_null() {
        return 1;
    }
    let mut res: u64 = page as u64 as u32 as u64;
    /* Accesses through two base registers */
    unsafe {
        core::arch::asm!(
            "r7 = {res}",
            "r7 = addr_space_cast(r7, 0, 1)",
            "r1 = r7",
            "r8 = 0x1122334455667788 ll",
            "*(u64 *)(r7 + 0) = r8",
            "r9 = *(u64 *)(r7 + 0)",
            "r9 ^= r8",
            "*(u64 *)(r1 + 0) = r8",
            "r2 = *(u64 *)(r1 + 0)",
            "r2 ^= r8",
            "r9 |= r2",
            "r3 = *(u8 *)(r1 + 0)",
            "r3 ^= 0x88",
            "r9 |= r3",
            "r4 = *(u16 *)(r1 + 0)",
            "r4 ^= 0x7788",
            "r9 |= r4",
            "r5 = *(u32 *)(r1 + 0)",
            "r5 ^= 0x55667788",
            "r9 |= r5",
            "*(u32 *)(r1 + 0) = 0x1234",
            "lock *(u64 *)(r7 + 0) += r8",
            "r2 = *(u64 *)(r1 + 0)",
            "r8 = 0x22446688556689bc ll",
            "r2 ^= r8",
            "r9 |= r2",
            "{res} = r9",
            res = inout(reg) res,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            out("r7") _,
            out("r8") _,
            out("r9") _,
            options(nostack, preserves_flags),
        );
    }
    (res != 0) as i32
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn cast_to_user(_ctx: *mut c_void) -> i32 {
    let page = unsafe {
        bpf_arena_alloc_pages(
            &arena as *const arena as *mut c_void,
            core::ptr::null_mut(),
            1,
            NUMA_NO_NODE,
            0,
        )
    };
    if page.is_null() {
        return 1;
    }
    let res: u64;
    /* The user address comes back from the kernel one, NULL stays NULL */
    unsafe {
        core::arch::asm!(
            "r7 = {page}",
            "r1 = addr_space_cast(r7, 0, 1)",
            "r1 = addr_space_cast(r1, 1, 0)",
            "r9 = r1",
            "r9 ^= r7",
            "r2 = 0",
            "r2 = addr_space_cast(r2, 1, 0)",
            "r9 |= r2",
            "{res} = r9",
            page = in(reg) page,
            res = out(reg) res,
            out("r1") _,
            out("r2") _,
            out("r7") _,
            out("r9") _,
            options(nostack, preserves_flags),
        );
    }
    (res != 0) as i32
}

/*
 * The four asm programs of the C, as scripts/naked_gen.py writes them
 * (`naked_gen.py --with-c-bodies --stdout jit_insns_arena`, BPF_NAKED copies):
 * every form of the arena address computation, the sign-extending loads, the
 * atomics, and load-acquire / store-release.
 */
#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arena_offsets
extern "C" fn arena_offsets() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r2 = 0;",
            "r3 = 2;",
            "r4 = -1;",
            "r5 = 0;",
            "call bpf_arena_alloc_pages;",
            "r7 = r0;",
            "r0 = 1;",
            "if r7 == 0 goto 9f;",
            "r7 = addr_space_cast(r7, 0, 1);",
            "r6 = r7;",
            "r6 += 0x1000;",
            "r9 = 0;",
            "r8 = 0x1122334455667788 ll;",
            "r5 = 0x0123456789abcdef ll;",
            "r2 = r7;",
            "r2 += 8;",
            "*(u64 *)(r7 + 8) = r8;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = r5;",
            "r1 = *(u64 *)(r7 + 8);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0xff8;",
            "*(u64 *)(r6 - 8) = r8;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = r5;",
            "r1 = *(u64 *)(r6 - 8);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0x1000;",
            "*(u64 *)(r7 + 0x1000) = r8;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = r5;",
            "r1 = *(u64 *)(r7 + 0x1000);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0x1238;",
            "*(u64 *)(r7 + 0x1238) = r8;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = r5;",
            "r1 = *(u64 *)(r7 + 0x1238);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0x1ff8;",
            "*(u64 *)(r7 + 0x1ff8) = r8;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = r5;",
            "r1 = *(u64 *)(r7 + 0x1ff8);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0xfff;",
            "*(u8 *)(r7 + 0xfff) = r8;",
            "r1 = *(u8 *)(r2 + 0);",
            "r1 ^= 0x88;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = r5;",
            "r1 = *(u8 *)(r7 + 0xfff);",
            "r1 ^= 0xef;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 0x1001;",
            "*(u8 *)(r7 + 0x1001) = r8;",
            "r1 = *(u8 *)(r2 + 0);",
            "r1 ^= 0x88;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = r5;",
            "r1 = *(u8 *)(r7 + 0x1001);",
            "r1 ^= 0xef;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = 0;",
            "*(u64 *)(r6 - 0x1000) = r8;",
            "r1 = *(u64 *)(r7 + 0);",
            "r1 ^= r8;",
            "r9 |= r1;",
            "*(u64 *)(r7 + 0) = r5;",
            "r1 = *(u64 *)(r6 - 0x1000);",
            "r1 ^= r5;",
            "r9 |= r1;",
            "*(u64 *)(r7 + 0) = 0;",
            "r2 = r7;",
            "r2 += 1;",
            "*(u8 *)(r6 - 0xfff) = r8;",
            "r1 = *(u8 *)(r2 + 0);",
            "r1 ^= 0x88;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = r5;",
            "r1 = *(u8 *)(r6 - 0xfff);",
            "r1 ^= 0xef;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = 0;",
            "r6 += 8;",
            "r2 = r7;",
            "r2 += 7;",
            "*(u8 *)(r6 - 0x1001) = r8;",
            "r1 = *(u8 *)(r2 + 0);",
            "r1 ^= 0x88;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = r5;",
            "r1 = *(u8 *)(r6 - 0x1001);",
            "r1 ^= 0xef;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = 0;",
            "r6 += -8;",
            "r2 = r7;",
            "r2 += 20;",
            "*(u32 *)(r7 + 20) = r8;",
            "r1 = *(u32 *)(r2 + 0);",
            "w1 ^= w8;",
            "r9 |= r1;",
            "*(u32 *)(r2 + 0) = r5;",
            "r1 = *(u32 *)(r7 + 20);",
            "w1 ^= w5;",
            "r9 |= r1;",
            "*(u32 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 26;",
            "*(u16 *)(r7 + 26) = r8;",
            "r1 = *(u16 *)(r2 + 0);",
            "r1 ^= 0x7788;",
            "r9 |= r1;",
            "*(u16 *)(r2 + 0) = r5;",
            "r1 = *(u16 *)(r7 + 26);",
            "r1 ^= 0xcdef;",
            "r9 |= r1;",
            "*(u16 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 29;",
            "*(u8 *)(r7 + 29) = r8;",
            "r1 = *(u8 *)(r2 + 0);",
            "r1 ^= 0x88;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = r5;",
            "r1 = *(u8 *)(r7 + 29);",
            "r1 ^= 0xef;",
            "r9 |= r1;",
            "*(u8 *)(r2 + 0) = 0;",
            "r2 = r7;",
            "r2 += 8;",
            "*(u64 *)(r2 + 0) = r5;",
            "*(u64 *)(r7 + 8) = 0;",
            "r1 = *(u64 *)(r2 + 0);",
            "r9 |= r1;",
            "*(u64 *)(r7 + 8) = 0x12345;",
            "r1 = *(u64 *)(r2 + 0);",
            "r1 ^= 0x12345;",
            "r9 |= r1;",
            "*(u32 *)(r7 + 8) = -1;",
            "r1 = *(u32 *)(r2 + 0);",
            "w1 ^= -1;",
            "r9 |= r1;",
            "r1 = *(u64 *)(r7 + 0x2000);",
            "r9 |= r1;",
            "r0 = 0;",
            "if r9 == 0 goto 9f;",
            "r0 = 1;",
            "9:",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arena_offsets_ldsx
extern "C" fn arena_offsets_ldsx() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r2 = 0;",
            "r3 = 2;",
            "r4 = -1;",
            "r5 = 0;",
            "call bpf_arena_alloc_pages;",
            "r7 = r0;",
            "r0 = 1;",
            "if r7 == 0 goto 9f;",
            "r7 = addr_space_cast(r7, 0, 1);",
            "r9 = 0;",
            "r2 = r7;",
            "r2 += 40;",
            "*(u8 *)(r2 + 0) = -16;",
            "r2 = r7;",
            "r2 += 42;",
            "*(u16 *)(r2 + 0) = -0x1234;",
            "r2 = r7;",
            "r2 += 44;",
            "*(u32 *)(r2 + 0) = -0x12345678;",
            "r1 = *(s8 *)(r7 + 40);",
            "r1 += 16;",
            "r9 |= r1;",
            "r1 = *(s16 *)(r7 + 42);",
            "r1 += 0x1234;",
            "r9 |= r1;",
            "r1 = *(s32 *)(r7 + 44);",
            "r1 += 0x12345678;",
            "r9 |= r1;",
            "r0 = 0;",
            "if r9 == 0 goto 9f;",
            "r0 = 1;",
            "9:",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arena_offsets_atomics
extern "C" fn arena_offsets_atomics() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r2 = 0;",
            "r3 = 2;",
            "r4 = -1;",
            "r5 = 0;",
            "call bpf_arena_alloc_pages;",
            "r7 = r0;",
            "r0 = 1;",
            "if r7 == 0 goto 9f;",
            "r7 = addr_space_cast(r7, 0, 1);",
            "r6 = r7;",
            "r6 += 0x1008;",
            "r9 = 0;",
            "r1 = 0x10;",
            "*(u64 *)(r7 + 0x1008) = r1;",
            "r8 = 1;",
            "lock *(u64 *)(r7 + 0x1008) += r8;",
            "r2 = 1;",
            "r2 = atomic_fetch_add((u64 *)(r7 + 0x1008), r2);",
            "r2 ^= 0x11;",
            "r9 |= r2;",
            "r3 = 0x77;",
            "r3 = xchg_64(r7 + 0x1008, r3);",
            "r3 ^= 0x12;",
            "r9 |= r3;",
            "r0 = 0x77;",
            "r4 = 0x99;",
            "r0 = cmpxchg_64(r7 + 0x1008, r0, r4);",
            "r0 ^= 0x77;",
            "r9 |= r0;",
            "r1 = *(u64 *)(r6 + 0);",
            "r1 ^= 0x99;",
            "r9 |= r1;",
            "*(u64 *)(r7 + 8) = r8;",
            "lock *(u64 *)(r7 + 8) += r8;",
            "r1 = *(u64 *)(r7 + 8);",
            "r1 ^= 2;",
            "r9 |= r1;",
            "r6 += 8;",
            "lock *(u64 *)(r6 - 8) += r8;",
            "r1 = *(u64 *)(r7 + 0x1008);",
            "r1 ^= 0x9a;",
            "r9 |= r1;",
            "lock *(u64 *)(r7 + 0x1000) += r8;",
            "r1 = *(u64 *)(r7 + 0x1000);",
            "r1 ^= 1;",
            "r9 |= r1;",
            "w1 = 0x10;",
            "*(u32 *)(r7 + 0) = w1;",
            "w8 = 1;",
            "lock *(u32 *)(r7 + 0) += w8;",
            "w2 = 1;",
            "w2 = atomic_fetch_add((u32 *)(r7 + 0), w2);",
            "w2 ^= 0x11;",
            "r9 |= r2;",
            "w3 = 0x77;",
            "w3 = xchg32_32(r7 + 0, w3);",
            "w3 ^= 0x12;",
            "r9 |= r3;",
            "w0 = 0x77;",
            "w4 = 0x99;",
            "w0 = cmpxchg32_32(r7 + 0, w0, w4);",
            "w0 ^= 0x77;",
            "r9 |= r0;",
            "r1 = *(u32 *)(r7 + 0);",
            "w1 ^= 0x99;",
            "r9 |= r1;",
            "r0 = 0;",
            "if r9 == 0 goto 9f;",
            "r0 = 1;",
            "9:",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arena_acq_rel
extern "C" fn arena_acq_rel() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r2 = 0;",
            "r3 = 2;",
            "r4 = -1;",
            "r5 = 0;",
            "call bpf_arena_alloc_pages;",
            "r7 = r0;",
            "r0 = 1;",
            "if r7 == 0 goto 9f;",
            "r7 = addr_space_cast(r7, 0, 1);",
            "r3 = r7;",
            "r3 += 8;",
            "r9 = 0;",
            "r1 = 0x1234;",
            ".8byte 1168231634907;",
            "r2 = *(u64 *)(r3 + 0);",
            "r2 ^= 0x1234;",
            "r9 |= r2;",
            "r1 = 0x5678;",
            "*(u64 *)(r3 + 0) = r1;",
            ".8byte 1099512181467;",
            "r2 ^= 0x5678;",
            "r9 |= r2;",
            "w1 = 0x12abcdef;",
            ".8byte 1168231110595;",
            ".8byte 1099511657171;",
            "r2 ^= 239;",
            "r9 |= r2;",
            "r1 = *(u32 *)(r7 + 0);",
            "w1 ^= 0x12abcdef;",
            "r9 |= r1;",
            "r3 = r7;",
            "r3 += 0x1008;",
            "r1 = 0x9abc;",
            ".8byte 1168499546075;",
            "r2 = *(u64 *)(r3 - 8);",
            "r2 ^= 0x9abc;",
            "r9 |= r2;",
            "r1 = 0xdef0;",
            "*(u64 *)(r3 - 8) = r1;",
            ".8byte 1103806083803;",
            "r2 ^= 0xdef0;",
            "r9 |= r2;",
            "r0 = 0;",
            "if r9 == 0 goto 9f;",
            "r0 = 1;",
            "9:",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
