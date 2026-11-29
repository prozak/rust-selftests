// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/freplace_args_tgt.c, translated
// by hand; include!d by the generated progs/freplace_args_tgt.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_get_current_task_btf;

// HAND: mem -- translate the C below (see the file comment)
//   __weak int mem(int a, struct buf *p)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn mem(_a: i32, _p: *mut buf) -> i32 {
    0
}

// HAND: mem_nonnull -- translate the C below (see the file comment)
//   __weak int mem_nonnull(int a, struct buf *p __arg_nonnull)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn mem_nonnull(_a: i32, _p: *mut buf) -> i32 {
    0
}

// HAND: mem_larger -- translate the C below (see the file comment)
//   __weak int mem_larger(struct larger *p)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn mem_larger(_p: *mut larger) -> i32 {
    0
}

// HAND: mem_smaller -- translate the C below (see the file comment)
//   __weak int mem_smaller(struct smaller *p)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn mem_smaller(_p: *mut smaller) -> i32 {
    0
}

// HAND: task_mem -- translate the C below (see the file comment)
//   /* No tag: memory of the size of the struct. */
//   __weak int task_mem(struct task_struct *t)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn task_mem(_t: *mut task_struct) -> i32 {
    0
}

// HAND: task_trusted -- translate the C below (see the file comment)
//   __weak int task_trusted(struct task_struct *t __arg_trusted)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn task_trusted(_t: *mut task_struct) -> i32 {
    0
}

// HAND: skb_ctx -- translate the C below (see the file comment)
//   __weak int skb_ctx(struct __sk_buff *skb)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn skb_ctx(_skb: *mut __sk_buff) -> i32 {
    0
}

// HAND: tc_prog -- translate the C below (see the file comment)
//   SEC("tc")
//   int tc_prog(struct __sk_buff *skb)
//   {
//       struct smaller smaller = {};
//       struct larger larger = {};
//       struct buf buf = {};
//
//       return mem(0, &buf) + mem_nonnull(0, &buf) + mem_larger(&larger) + mem_smaller(&smaller) +
//              task_mem(NULL) + task_trusted(bpf_get_current_task_btf()) + skb_ctx(skb);
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn tc_prog(skb: *mut __sk_buff) -> i32 {
    unsafe {
        // = {}
        let mut smaller: smaller = core::mem::zeroed();
        let mut larger: larger = core::mem::zeroed();
        let mut buf: buf = core::mem::zeroed();

        mem(0, &mut buf)
            .wrapping_add(mem_nonnull(0, &mut buf))
            .wrapping_add(mem_larger(&mut larger))
            .wrapping_add(mem_smaller(&mut smaller))
            .wrapping_add(task_mem(core::ptr::null_mut()))
            .wrapping_add(task_trusted(bpf_get_current_task_btf::<task_struct>()))
            .wrapping_add(skb_ctx(skb))
    }
}

// HAND: tagged_ctx -- translate the C below (see the file comment)
//   /* In a tracepoint prog the tag makes a context of any struct. */
//   __weak int tagged_ctx(struct tp_ctx *ctx __arg_ctx)
//   {
//       return 0;
//   }
#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
extern "C" fn tagged_ctx(_ctx: *mut tp_ctx) -> i32 {
    0
}

// HAND: tp_prog -- translate the C below (see the file comment)
//   SEC("tracepoint")
//   int tp_prog(void *ctx)
//   {
//       return tagged_ctx(ctx);
//   }
#[link_section = "tracepoint"]
#[no_mangle]
extern "C" fn tp_prog(ctx: *mut c_void) -> i32 {
    tagged_ctx(ctx as *mut tp_ctx)
}
