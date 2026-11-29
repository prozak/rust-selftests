// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/arena_default_size.c, translated
// by hand; include!d by the generated progs/arena_default_size.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: alloc -- translate the C below (see the file comment)
//   SEC("syscall")
//   int alloc(void *ctx)
//   {
//       return bpf_arena_alloc_pages(&arena, NULL, 2, NUMA_NO_NODE, 0) ? 0 : 1;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn alloc(_ctx: *mut c_void) -> i32 {
    // NUMA_NO_NODE is -1
    if unsafe { bpf_arena_alloc_pages(core::ptr::addr_of!(arena) as *mut c_void, core::ptr::null_mut(), 2, -1, 0) }.is_null() {
        1
    } else {
        0
    }
}
