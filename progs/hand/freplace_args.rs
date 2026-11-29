// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/freplace_args.c, translated
// by hand; include!d by the generated progs/freplace_args.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: ext_mem -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_mem(int a, struct buf *p)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_mem(_a: i32, _p: *mut buf) -> i32 {
    0
}

// HAND: ext_mem_nonnull -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_mem_nonnull(int a, struct buf *p __arg_nonnull)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_mem_nonnull(_a: i32, _p: *mut buf) -> i32 {
    0
}

// HAND: ext_mem_larger -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_mem_larger(struct larger *p)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_mem_larger(_p: *mut larger) -> i32 {
    0
}

// HAND: ext_mem_smaller -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_mem_smaller(struct smaller *p)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_mem_smaller(_p: *mut smaller) -> i32 {
    0
}

// HAND: ext_task_trusted -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_task_trusted(struct task_struct *t __arg_trusted)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_task_trusted(_t: *mut task_struct) -> i32 {
    0
}

// HAND: ext_skb_ctx -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_skb_ctx(struct __sk_buff *skb __arg_ctx)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_skb_ctx(_skb: *mut __sk_buff) -> i32 {
    0
}

// HAND: ext_tp_mem -- translate the C below (see the file comment)
//   SEC("?freplace")
//   int ext_tp_mem(struct tp_ctx *p)
//   {
//       return 0;
//   }
#[link_section = "?freplace"]
#[no_mangle]
extern "C" fn ext_tp_mem(_p: *mut tp_ctx) -> i32 {
    0
}
