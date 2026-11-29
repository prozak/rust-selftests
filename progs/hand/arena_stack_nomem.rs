// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_stack_nomem.c, translated
// by hand; include!d by the generated progs/arena_stack_nomem.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: take_page -- translate the C below (see the file comment)
//   SEC("syscall")
//   int take_page(void *ctx)
//   {
//       return bpf_arena_alloc_pages(&arena, NULL, 1, -1 /* NUMA_NO_NODE */, 0) ? 0 : 1;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn take_page(_ctx: *mut c_void) -> i32 {
    let page = unsafe { bpf_arena_alloc_pages(&arena as *const _ as *mut c_void, core::ptr::null_mut(), 1, -1 /* NUMA_NO_NODE */, 0) };
    if !page.is_null() { 0 } else { 1 }
}
