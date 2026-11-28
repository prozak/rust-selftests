// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/test_global_func_deep_stack.c, translated
// by hand; include!d by the generated progs/test_global_func_deep_stack.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// f0..f32 keep one volatile 8-byte local (a 16-byte frame after the
// verifier's rounding), f33..f37 add a 480-byte volatile buffer; two
// __failure messages count the frames, so the chain depth is exactly the C's.

use bpf_rs_core::helpers::sink;
use core::mem::MaybeUninit;
use core::ptr::{read_volatile, write_volatile};

// HAND: f0 -- translate the C below (see the file comment)
//   (definition of f0 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f0(a: u64) -> i32 {
    // int f0(unsigned long a) { volatile long b = a + 16; if (a == 0) return 0; return b; }
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), (a as i64).wrapping_add(16)) };
    if a == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()) as i32 }
}

// HAND: f1 -- translate the C below (see the file comment)
//   (definition of f1 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f1(a: u64) -> i32 {
    // FN(1, 0): volatile long b = f0(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f0(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f2 -- translate the C below (see the file comment)
//   (definition of f2 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f2(a: u64) -> i32 {
    // FN(2, 1): volatile long b = f1(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f1(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f3 -- translate the C below (see the file comment)
//   (definition of f3 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f3(a: u64) -> i32 {
    // FN(3, 2): volatile long b = f2(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f2(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f4 -- translate the C below (see the file comment)
//   (definition of f4 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f4(a: u64) -> i32 {
    // FN(4, 3): volatile long b = f3(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f3(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f5 -- translate the C below (see the file comment)
//   (definition of f5 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f5(a: u64) -> i32 {
    // FN(5, 4): volatile long b = f4(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f4(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f6 -- translate the C below (see the file comment)
//   (definition of f6 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f6(a: u64) -> i32 {
    // FN(6, 5): volatile long b = f5(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f5(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f7 -- translate the C below (see the file comment)
//   (definition of f7 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f7(a: u64) -> i32 {
    // FN(7, 6): volatile long b = f6(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f6(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f8 -- translate the C below (see the file comment)
//   (definition of f8 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f8(a: u64) -> i32 {
    // FN(8, 7): volatile long b = f7(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f7(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f9 -- translate the C below (see the file comment)
//   (definition of f9 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f9(a: u64) -> i32 {
    // FN(9, 8): volatile long b = f8(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f8(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f10 -- translate the C below (see the file comment)
//   (definition of f10 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f10(a: u64) -> i32 {
    // FN(10, 9): volatile long b = f9(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f9(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f11 -- translate the C below (see the file comment)
//   (definition of f11 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f11(a: u64) -> i32 {
    // FN(11, 10): volatile long b = f10(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f10(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f12 -- translate the C below (see the file comment)
//   (definition of f12 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f12(a: u64) -> i32 {
    // FN(12, 11): volatile long b = f11(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f11(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f13 -- translate the C below (see the file comment)
//   (definition of f13 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f13(a: u64) -> i32 {
    // FN(13, 12): volatile long b = f12(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f12(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f14 -- translate the C below (see the file comment)
//   (definition of f14 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f14(a: u64) -> i32 {
    // FN(14, 13): volatile long b = f13(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f13(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f15 -- translate the C below (see the file comment)
//   (definition of f15 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f15(a: u64) -> i32 {
    // FN(15, 14): volatile long b = f14(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f14(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f16 -- translate the C below (see the file comment)
//   (definition of f16 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f16(a: u64) -> i32 {
    // FN(16, 15): volatile long b = f15(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f15(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f17 -- translate the C below (see the file comment)
//   (definition of f17 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f17(a: u64) -> i32 {
    // FN(17, 16): volatile long b = f16(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f16(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f18 -- translate the C below (see the file comment)
//   (definition of f18 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f18(a: u64) -> i32 {
    // FN(18, 17): volatile long b = f17(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f17(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f19 -- translate the C below (see the file comment)
//   (definition of f19 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f19(a: u64) -> i32 {
    // FN(19, 18): volatile long b = f18(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f18(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f20 -- translate the C below (see the file comment)
//   (definition of f20 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f20(a: u64) -> i32 {
    // FN(20, 19): volatile long b = f19(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f19(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f21 -- translate the C below (see the file comment)
//   (definition of f21 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f21(a: u64) -> i32 {
    // FN(21, 20): volatile long b = f20(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f20(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f22 -- translate the C below (see the file comment)
//   (definition of f22 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f22(a: u64) -> i32 {
    // FN(22, 21): volatile long b = f21(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f21(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f23 -- translate the C below (see the file comment)
//   (definition of f23 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f23(a: u64) -> i32 {
    // FN(23, 22): volatile long b = f22(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f22(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f24 -- translate the C below (see the file comment)
//   (definition of f24 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f24(a: u64) -> i32 {
    // FN(24, 23): volatile long b = f23(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f23(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f25 -- translate the C below (see the file comment)
//   (definition of f25 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f25(a: u64) -> i32 {
    // FN(25, 24): volatile long b = f24(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f24(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f26 -- translate the C below (see the file comment)
//   (definition of f26 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f26(a: u64) -> i32 {
    // FN(26, 25): volatile long b = f25(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f25(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f27 -- translate the C below (see the file comment)
//   (definition of f27 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f27(a: u64) -> i32 {
    // FN(27, 26): volatile long b = f26(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f26(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f28 -- translate the C below (see the file comment)
//   (definition of f28 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f28(a: u64) -> i32 {
    // FN(28, 27): volatile long b = f27(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f27(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f29 -- translate the C below (see the file comment)
//   (definition of f29 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f29(a: u64) -> i32 {
    // FN(29, 28): volatile long b = f28(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f28(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f30 -- translate the C below (see the file comment)
//   (definition of f30 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f30(a: u64) -> i32 {
    // FN(30, 29): volatile long b = f29(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f29(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f31 -- translate the C below (see the file comment)
//   (definition of f31 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f31(a: u64) -> i32 {
    // FN(31, 30): volatile long b = f30(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f30(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f32 -- translate the C below (see the file comment)
//   (definition of f32 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f32(a: u64) -> i32 {
    // FN(32, 31): volatile long b = f31(a - 1); if (!b) return 0; return b + 1;
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f31(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe { read_volatile(b.as_ptr()).wrapping_add(1) as i32 }
}

// HAND: f33 -- translate the C below (see the file comment)
//   (definition of f33 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f33(a: u64) -> i32 {
    // FNB(33, 32): the same with `volatile char buf[480] = {};` and
    // `return b + buf[479] + 1;`. The buffer's address escapes through
    // sink(), so the alloca cannot be split or dropped.
    let mut buf = [0u8; 480];
    let mut p = buf.as_mut_ptr();
    sink(&mut p);
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f32(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe {
        read_volatile(b.as_ptr())
            .wrapping_add(read_volatile(p.add(479)) as i64)
            .wrapping_add(1) as i32
    }
}

// HAND: f34 -- translate the C below (see the file comment)
//   (definition of f34 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f34(a: u64) -> i32 {
    // FNB(34, 33): the same with `volatile char buf[480] = {};` and
    // `return b + buf[479] + 1;`. The buffer's address escapes through
    // sink(), so the alloca cannot be split or dropped.
    let mut buf = [0u8; 480];
    let mut p = buf.as_mut_ptr();
    sink(&mut p);
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f33(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe {
        read_volatile(b.as_ptr())
            .wrapping_add(read_volatile(p.add(479)) as i64)
            .wrapping_add(1) as i32
    }
}

// HAND: f35 -- translate the C below (see the file comment)
//   (definition of f35 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f35(a: u64) -> i32 {
    // FNB(35, 34): the same with `volatile char buf[480] = {};` and
    // `return b + buf[479] + 1;`. The buffer's address escapes through
    // sink(), so the alloca cannot be split or dropped.
    let mut buf = [0u8; 480];
    let mut p = buf.as_mut_ptr();
    sink(&mut p);
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f34(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe {
        read_volatile(b.as_ptr())
            .wrapping_add(read_volatile(p.add(479)) as i64)
            .wrapping_add(1) as i32
    }
}

// HAND: f36 -- translate the C below (see the file comment)
//   (definition of f36 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f36(a: u64) -> i32 {
    // FNB(36, 35): the same with `volatile char buf[480] = {};` and
    // `return b + buf[479] + 1;`. The buffer's address escapes through
    // sink(), so the alloca cannot be split or dropped.
    let mut buf = [0u8; 480];
    let mut p = buf.as_mut_ptr();
    sink(&mut p);
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f35(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe {
        read_volatile(b.as_ptr())
            .wrapping_add(read_volatile(p.add(479)) as i64)
            .wrapping_add(1) as i32
    }
}

// HAND: f37 -- translate the C below (see the file comment)
//   (definition of f37 not found in the source)
#[no_mangle]
#[inline(never)]
extern "C" fn f37(a: u64) -> i32 {
    // FNB(37, 36): the same with `volatile char buf[480] = {};` and
    // `return b + buf[479] + 1;`. The buffer's address escapes through
    // sink(), so the alloca cannot be split or dropped.
    let mut buf = [0u8; 480];
    let mut p = buf.as_mut_ptr();
    sink(&mut p);
    let mut b = MaybeUninit::<i64>::uninit();
    unsafe { write_volatile(b.as_mut_ptr(), f36(a.wrapping_sub(1)) as i64) };
    if unsafe { read_volatile(b.as_ptr()) } == 0 {
        return 0;
    }
    unsafe {
        read_volatile(b.as_ptr())
            .wrapping_add(read_volatile(p.add(479)) as i64)
            .wrapping_add(1) as i32
    }
}

// HAND: global_func_many_chains -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success
//   __load_if_JITed()
//   int global_func_many_chains(void *ctx)
//   {
//       return either32();
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn global_func_many_chains(_ctx: *mut c_void) -> i32 {
    either32()
}

// HAND: global_func_deep_stack_success -- translate the C below (see the file comment)
//   /* Ensure that even 32 levels deep, the function verifies. */
//   SEC("syscall")
//   __success
//   int global_func_deep_stack_success(struct __sk_buff *skb)
//   {
//       return f31(55);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn global_func_deep_stack_success(_skb: *mut __sk_buff) -> i32 {
    f31(55)
}

// HAND: global_func_deep_stack_fail -- translate the C below (see the file comment)
//   /*
//    * Check we actually honor stack limits (33 * 16 = 528 > 512 = MAX_STACK_DEPTH).
//    * The stack depth is 16 because the verifier calls round_up_stack_depth() on
//    * the size.
//    */
//   SEC("syscall")
//   __load_if_no_large_stack()
//   __failure __msg("combined stack size of 34 calls")
//   int global_func_deep_stack_fail(struct __sk_buff *skb)
//   {
//       return f32(123);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn global_func_deep_stack_fail(_skb: *mut __sk_buff) -> i32 {
    f32(123)
}

// HAND: global_func_deep_stack_fail_large -- translate the C below (see the file comment)
//   /*
//    * Five 480-byte frames on top of the chain: 5 * 480 + 33 * 16 = 2928 bytes,
//    * more than the 2 KiB budget of JITs with large stacks, and more than 512
//    * bytes after the second frame everywhere else.
//    */
//   SEC("syscall")
//   __failure __msg("combined stack size of {{[0-9]+}} calls")
//   int global_func_deep_stack_fail_large(struct __sk_buff *skb)
//   {
//       return f37(123);
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn global_func_deep_stack_fail_large(_skb: *mut __sk_buff) -> i32 {
    f37(123)
}
