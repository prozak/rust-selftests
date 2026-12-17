// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Idiomatic variant of progs/test_rdonly_maps.rs (TRANSLATING.md
// "Idiomatic variants"), same C program:
// tools/testing/selftests/bpf/progs/test_rdonly_maps.c.
//
// What replaced what:
// - The C's walking `unsigned * volatile p` (and the first version's raw
//   `*mut u32` stepped with `p.add(1)`) is a `&[u32; 4]` borrowed once from
//   `rdonly_values.a` by `values()`; every loop is an iterator over it.
// - skip_loop `while (*p & 1)` -> `iter().take_while(|v| v & 1 != 0)`,
//   part_loop `while (*p < 5)` -> `iter().take_while(|v| v < 5)`,
//   full_loop `while (i > 0) { ...; i-- }` -> plain `iter()`; the
//   iters/sum counters are one `fold` into a `(iters, sum)` pair (`tally`).
// - The three stores into `res` are one struct assignment (`record`).
//
// What stayed C-shaped, and why:
// - `values()` still launders the address through `helpers::sink()` (the
//   C's `volatile` pointer): without it rustc folds every loop over the
//   known initializer to a constant and the object no longer reads the
//   rodata map, which is what the consumer's verifier-side termination
//   checks are about. Turning that opaque pointer back into a reference is
//   the one `unsafe` on the read side.
// - `res` is a `static mut` because the consumer reads it as the `.bss`
//   map; writing it is the other `unsafe`.
//
// Semantic difference from the C: skip_loop and part_loop are unbounded
// `while` loops in the C (termination comes only from the rodata values,
// which the verifier must derive); here `take_while` runs over a 4-element
// array, so the slice length bounds them too. Results are identical for
// the C's initializer {2, 3, 4, 5} (iters/sum 0/0, 3/9, 4/14).

use bpf_rs_core::bpf_object;
use bpf_rs_core::helpers::sink;
use core::ffi::c_void;

// Not 16-byte-aligned in size (a[4] + _y), as in the C (.rodata.cst16).
// The C's anonymous struct has the same 3 unnamed tail bytes after `_y`
// (BTF: size=20, 2 members `a` at bit 0 and `_y` at bit 128); a `_pad`
// member would add one the C type lacks. The static's 20 bytes in the
// built object's .rodata are 2,3,4,5 then 00 00 00 00, as in the C's.
// translint: allow(padding)
#[repr(C)]
struct RdonlyValues {
    a: [u32; 4],
    _y: i8,
}

#[link_section = ".rodata"]
#[no_mangle]
static rdonly_values: RdonlyValues = RdonlyValues {
    a: [2, 3, 4, 5],
    _y: 0,
};

#[repr(C)]
struct Res {
    did_run: u32,
    iters: u32,
    sum: u32,
}

#[no_mangle]
static mut res: Res = Res {
    did_run: 0,
    iters: 0,
    sum: 0,
};

/// `rdonly_values.a` behind an address the compiler cannot see through.
#[inline(always)]
fn values() -> &'static [u32; 4] {
    let mut p = &rdonly_values.a as *const [u32; 4] as *mut [u32; 4];
    sink(&mut p);
    // SAFETY: `p` is still the address of the immutable static.
    unsafe { &*p }
}

/// Count and sum what the iterator yields: (iters, sum).
#[inline(always)]
fn tally<'a>(it: impl Iterator<Item = &'a u32>) -> (u32, u32) {
    it.fold((0, 0), |(iters, sum), &v| (iters + 1, sum.wrapping_add(v)))
}

#[inline(always)]
fn record((iters, sum): (u32, u32)) {
    // SAFETY: single-threaded program writing its own .bss result.
    unsafe {
        res = Res { did_run: 1, iters, sum };
    }
}

#[link_section = "raw_tracepoint/sys_enter:skip_loop"]
#[no_mangle]
extern "C" fn skip_loop(_ctx: *const c_void) -> i32 {
    // we should never enter this loop
    record(tally(values().iter().take_while(|&&v| v & 1 != 0)));
    0
}

#[link_section = "raw_tracepoint/sys_enter:part_loop"]
#[no_mangle]
extern "C" fn part_loop(_ctx: *const c_void) -> i32 {
    // validate verifier can derive loop termination
    record(tally(values().iter().take_while(|&&v| v < 5)));
    0
}

#[link_section = "raw_tracepoint/sys_enter:full_loop"]
#[no_mangle]
extern "C" fn full_loop(_ctx: *const c_void) -> i32 {
    // validate verifier can allow full loop as well
    record(tally(values().iter()));
    0
}

bpf_object!("GPL");
