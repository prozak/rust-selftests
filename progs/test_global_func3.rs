// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

// Translation of tools/testing/selftests/bpf/progs/test_global_func3.c,
// bpf-rs-core idiom.
//
// Verifier tests of the call stack depth (32 frames pass, 33 do not) and of
// recursion: static noinline subprograms chained under each program. Left to
// itself LLVM folds f1 away: it promotes f1's skb
// argument to the loaded `len`, after which f1 returns its argument and
// the call disappears. f1 therefore passes skb through a one-instruction
// asm (`r1 = r1`, like helpers::sink) that keeps the pointer opaque; the
// verifier counts frames, not instructions. Like the other
// test_global_func*.c files the C object has no license section.

use bpf_rs_core::ctx::__sk_buff;
use bpf_rs_core::helpers::bpf_clone_redirect;
use bpf_rs_core::test_tags;
use core::ffi::c_void;


#[inline(never)]
fn f1(mut skb: *const __sk_buff) -> i32 {
    unsafe { core::arch::asm!("{0} = {0}", inout(reg) skb, options(nostack, preserves_flags)) };
    unsafe { (*skb).len as i32 }
}

#[inline(never)]
fn f2(val: i32, skb: *const __sk_buff) -> i32 {
    f1(skb).wrapping_add(val)
}

#[inline(never)]
fn f3(val: i32, skb: *const __sk_buff, var: i32) -> i32 {
    f2(var, skb).wrapping_add(val)
}

#[inline(never)]
fn f4(skb: *const __sk_buff) -> i32 {
    f3(1, skb, 2)
}

#[inline(never)]
fn f5(skb: *const __sk_buff) -> i32 {
    f4(skb)
}

#[inline(never)]
fn f6(skb: *const __sk_buff) -> i32 {
    f5(skb)
}

#[inline(never)]
fn f7(skb: *const __sk_buff) -> i32 {
    f6(skb)
}

#[inline(never)]
fn f8(skb: *const __sk_buff) -> i32 {
    f7(skb)
}

#[inline(never)]
fn f9(skb: *const __sk_buff) -> i32 {
    f8(skb)
}

#[inline(never)]
fn f10(skb: *const __sk_buff) -> i32 {
    f9(skb)
}

#[inline(never)]
fn f11(skb: *const __sk_buff) -> i32 {
    f10(skb)
}

#[inline(never)]
fn f12(skb: *const __sk_buff) -> i32 {
    f11(skb)
}

#[inline(never)]
fn f13(skb: *const __sk_buff) -> i32 {
    f12(skb)
}

#[inline(never)]
fn f14(skb: *const __sk_buff) -> i32 {
    f13(skb)
}

#[inline(never)]
fn f15(skb: *const __sk_buff) -> i32 {
    f14(skb)
}

#[inline(never)]
fn f16(skb: *const __sk_buff) -> i32 {
    f15(skb)
}

#[inline(never)]
fn f17(skb: *const __sk_buff) -> i32 {
    f16(skb)
}

#[inline(never)]
fn f18(skb: *const __sk_buff) -> i32 {
    f17(skb)
}

#[inline(never)]
fn f19(skb: *const __sk_buff) -> i32 {
    f18(skb)
}

#[inline(never)]
fn f20(skb: *const __sk_buff) -> i32 {
    f19(skb)
}

#[inline(never)]
fn f21(skb: *const __sk_buff) -> i32 {
    f20(skb)
}

#[inline(never)]
fn f22(skb: *const __sk_buff) -> i32 {
    f21(skb)
}

#[inline(never)]
fn f23(skb: *const __sk_buff) -> i32 {
    f22(skb)
}

#[inline(never)]
fn f24(skb: *const __sk_buff) -> i32 {
    f23(skb)
}

#[inline(never)]
fn f25(skb: *const __sk_buff) -> i32 {
    f24(skb)
}

#[inline(never)]
fn f26(skb: *const __sk_buff) -> i32 {
    f25(skb)
}

#[inline(never)]
fn f27(skb: *const __sk_buff) -> i32 {
    f26(skb)
}

#[inline(never)]
fn f28(skb: *const __sk_buff) -> i32 {
    f27(skb)
}

#[inline(never)]
fn f29(skb: *const __sk_buff) -> i32 {
    f28(skb)
}

#[inline(never)]
fn f30(skb: *const __sk_buff) -> i32 {
    f29(skb)
}

#[inline(never)]
fn f31(skb: *const __sk_buff) -> i32 {
    f30(skb)
}

#[inline(never)]
fn f32(skb: *const __sk_buff) -> i32 {
    f31(skb)
}

#[no_mangle]
static mut again: i32 = 0;

#[inline(always)]
fn again_now() -> i32 {
    // volatile int again
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(again)) }
}

#[no_mangle]
#[inline(never)]
extern "C" fn calls_itself(skb: *const __sk_buff) -> i32 {
    if again_now() != 0 {
        return (calls_itself(skb) >> 1) ^ 1;
    }
    f16(skb)
}

/// The C's FRAME(name, next).
macro_rules! frame {
    ($name:ident, $next:ident) => {
        #[inline(never)]
        fn $name(skb: *const __sk_buff) -> i32 {
            $next(skb)
        }
    };
}

frame!(g1, calls_itself);
frame!(g2, g1);
frame!(g3, g2);
frame!(g4, g3);
frame!(g5, g4);
frame!(g6, g5);
frame!(g7, g6);
frame!(g8, g7);
frame!(g9, g8);
frame!(g10, g9);
frame!(g11, g10);
frame!(g12, g11);
frame!(g13, g12);
frame!(g14, g13);
frame!(g15, g14);
frame!(g16, g15);

// The subprograms a verifier message names keep their C names: #[no_mangle],
// made static again by the build (they are not global symbols of the C
// object).
#[no_mangle]
#[inline(never)]
extern "C" fn depth(n: i32) -> i32 {
    if n > 0 { depth(n - 1).wrapping_add(1) & 255 } else { 0 }
}

#[no_mangle]
#[inline(never)]
extern "C" fn redirects(skb: *const __sk_buff, n: i32) -> i32 {
    let ret = if n > 0 { redirects(skb, n - 1) } else { 0 };

    ret.wrapping_add(bpf_clone_redirect(skb as *const c_void, 1, 0) as i32)
}

#[no_mangle]
#[inline(never)]
extern "C" fn depth_to(n: i32, out: *mut i64) -> i32 {
    unsafe { *out = depth(n) as i64 };
    0
}

/* It writes to the stack of its caller, or a compiler hands down the value and no pointer */
#[no_mangle]
#[inline(never)]
extern "C" fn hands_down_its_stack(up: *mut i64, n: i32) -> i64 {
    let mut mine: i64 = n as i64;

    unsafe { *up = (*up).wrapping_add(1) };
    if n <= 0 {
        return mine;
    }
    let r = hands_down_its_stack(&mut mine, n - 1);
    r.wrapping_add(mine)
}

#[no_mangle]
#[inline(never)]
extern "C" fn p31(p: *mut i64) -> i64 {
    /* volatile: the compiler must not pass the value in place of the pointer */
    unsafe { core::ptr::read_volatile(p) }
}

/// The C's PTR_FRAME(name, next).
macro_rules! ptr_frame {
    ($name:ident, $next:ident) => {
        #[no_mangle]
        #[inline(never)]
        extern "C" fn $name(p: *mut i64) -> i64 {
            unsafe { *p = (*p).wrapping_add(1) };
            $next(p).wrapping_add(1)
        }
    };
}

ptr_frame!(p30, p31);
ptr_frame!(p29, p30);
ptr_frame!(p28, p29);
ptr_frame!(p27, p28);
ptr_frame!(p26, p27);
ptr_frame!(p25, p26);
ptr_frame!(p24, p25);
ptr_frame!(p23, p24);
ptr_frame!(p22, p23);
ptr_frame!(p21, p22);
ptr_frame!(p20, p21);
ptr_frame!(p19, p20);
ptr_frame!(p18, p19);
ptr_frame!(p17, p18);
ptr_frame!(p16, p17);
ptr_frame!(p15, p16);
ptr_frame!(p14, p15);
ptr_frame!(p13, p14);
ptr_frame!(p12, p13);
ptr_frame!(p11, p12);
ptr_frame!(p10, p11);
ptr_frame!(p9, p10);
ptr_frame!(p8, p9);
ptr_frame!(p7, p8);
ptr_frame!(p6, p7);
ptr_frame!(p5, p6);
ptr_frame!(p4, p5);
ptr_frame!(p3, p4);
ptr_frame!(p2, p3);
ptr_frame!(p1, p2);
ptr_frame!(p0, p1);

test_tags! {
    global_func3_32_frames: __success, __load_if_JITed;
    global_func3_frames_around_recursion: __arch_x86_64, __arch_arm64, __failure, __msg("the call stack of {{[0-9]+}} frames is too deep");
    global_func3_recursion_in_tracing_prog: __arch_x86_64, __arch_arm64, __failure, __msg("recursive depth() in a tracing program");
    global_func3_recursion_redirects: __arch_x86_64, __arch_arm64, __failure, __msg("recursive redirects() in a program that calls bpf_clone_redirect()");
    global_func3_recursion_stale_stack_pointer: __arch_x86_64, __arch_arm64, __success, __retval("7");
    global_func3_recursion_stack_pointer: __arch_x86_64, __arch_arm64, __failure, __msg("recursive hands_down_its_stack() passes a pointer to the stack to hands_down_its_stack()");
    global_func3_32_frames_stack_pointer: __success, __retval("60"), __load_if_JITed;
    global_func3_33_frames_stack_pointer: __failure, __msg("p30() passes a pointer to the stack to p31()"), __msg("the call stack of 33 frames is too deep");
    global_func3: __failure, __msg("the call stack of {{3[23]}} frames");
}

#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_32_frames(skb: *const __sk_buff) -> i32 {
    f31(skb)
}

/*
 * 16 frames above the subprog that calls itself and 16 below it. The call of it
 * with nothing above it comes first.
 */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_frames_around_recursion(skb: *const __sk_buff) -> i32 {
    let a = calls_itself(skb);
    a.wrapping_add(g16(skb))
}

#[link_section = "kprobe"]
#[no_mangle]
pub extern "C" fn global_func3_recursion_in_tracing_prog(_ctx: *const c_void) -> i32 {
    depth(again_now().wrapping_add(7))
}

/* The prog would run again on top of the frames of its recursion */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_recursion_redirects(skb: *const __sk_buff) -> i32 {
    redirects(skb, again_now().wrapping_add(7))
}

/* The pointer to the stack is left over in r2 at the call of depth(), which doesn't read r2 */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_recursion_stale_stack_pointer(_skb: *const __sk_buff) -> i32 {
    let mut x: i64 = 0;

    depth_to(again_now().wrapping_add(7), &mut x);
    x as i32
}

/* What a subprog does with the stack of its callers is not found for chains without an end */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_recursion_stack_pointer(skb: *const __sk_buff) -> i32 {
    let mut x: i64 = unsafe { (*skb).len } as i64;

    hands_down_its_stack(&mut x, (unsafe { (*skb).mark } & 7) as i32) as i32
}

/*
 * What a subprog does with the stack of its callers is found for every chain of calls that
 * hands a pointer to the stack down. The function that does it calls itself for every frame.
 */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_32_frames_stack_pointer(_skb: *const __sk_buff) -> i32 {
    let mut x: i64 = 0;

    p1(&mut x) as i32
}

/* That function sees the chain before the main pass does. */
#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3_33_frames_stack_pointer(_skb: *const __sk_buff) -> i32 {
    let mut x: i64 = 0;

    p0(&mut x) as i32
}

#[link_section = "tc"]
#[no_mangle]
pub extern "C" fn global_func3(skb: *const __sk_buff) -> i32 {
    f32(skb)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
