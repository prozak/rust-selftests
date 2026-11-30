// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/arena_list.c with
// bpf_arena_alloc.h and bpf_arena_list.h, bpf-rs-core idiom.
//
// The C object is built with __BPF_FEATURE_ADDR_SPACE_CAST, so it runs the
// real branch (prog_tests/arena_list.c compares the sums and skips the test
// only when the program sets `skip`), and so does this file. rustc has no
// address-space pointer type: every place where clang casts an `__arena`
// pointer (where it is dereferenced) and every cast_kern()/cast_user() of
// the two headers is the hand-encoded addr_space_cast insn of
// progs/common/arena.rs. The places arena_list.c itself needs one: the
// addresses of the arena globals (test_val, arena_sum, page_frag_cur_page,
// page_frag_cur_offset), `list_head`, and bpf_alloc()'s result (which the C
// dereferences without a NULL check). The allocator and list code are the
// ones of progs/plain_c_arena_list.rs; this C has `can_loop` in both loops
// and starts the counter from the `zero` global.
//
// `btf_type_tags!` has no `arena_list_node.next` / `.pprev` lines: nothing
// but a struct member points at that struct, so LLVM leaves it a FWD in the
// Rust object and scripts/btf_type_tags.py has no struct to tag (in the C
// object the `arena_list_node_t` typedef pulls the definition in).
// `arena_sum` is C `long`: `isize`, so that scripts/btf_rename.py does not
// render it "long long" in the regenerated skeleton.

// BPF_PROGRAM_ORDER: arena_list_add arena_list_del

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, btf_type_tags};
use core::ffi::c_void;
use bpf_rs_core::helpers::bpf_get_smp_processor_id;
use bpf_rs_core::vstore;
use core::mem::{offset_of, size_of};
use core::ptr::{addr_of, addr_of_mut, null_mut, read_volatile};
use arena_cast::{cast_kern, cast_user};

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    arena_list_head.first: arena;
    list_head: arena;
}

#[allow(non_camel_case_types)]
#[repr(u64)]
enum arena__map_extra {
    __unique_value = 0x100000000000,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct arena_list_node {
    next: *mut arena_list_node,
    pprev: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct arena_list_head {
    first: *mut arena_list_node,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct arena {
    r#type: *const [i32; 33],
    map_flags: *const [i32; 1024],
    max_entries: *const [i32; 100],
    map_extra: arena__map_extra,
}
unsafe impl Sync for arena {}

#[link_section = ".maps"]
#[no_mangle]
static arena: arena = arena {
    r#type: core::ptr::null(),
    map_flags: core::ptr::null(),
    max_entries: core::ptr::null(),
    map_extra: arena__map_extra::__unique_value,
};

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut test_val: i32 = 1;

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut global_head: arena_list_head = arena_list_head { first: core::ptr::null_mut() };

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut arena_sum: isize = 0;

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut page_frag_cur_page: [*mut c_void; 128] = [core::ptr::null_mut(); 128];

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut page_frag_cur_offset: [i32; 128] = [0; 128];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut skip: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut list_head: *mut arena_list_head = core::ptr::null_mut();

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut cnt: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut list_sum: i32 = 0;

// const volatile bool: prog_tests writes `skel->rodata->nonsleepable`
// before the load.
#[link_section = ".rodata"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static nonsleepable: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut zero: i32 = 0;

extern "C" {
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
    fn bpf_arena_free_pages(a0: *mut c_void, a1: *mut c_void, a2: u32);
}

#[path = "common/arena.rs"]
mod arena_cast;

const PAGE_SIZE: i32 = 4096;
const NUMA_NO_NODE: i32 = -1;
const LIST_POISON1: usize = 0x100;
const LIST_POISON2: usize = 0x122;

// struct elem is not in the C object's BTF (only the program bodies name it).
#[repr(C)]
struct Elem {
    node: arena_list_node,
    value: u64,
}

/// bpf_may_goto.h's `can_loop`: a hand-encoded may_goto.
#[inline(always)]
unsafe fn can_loop() -> bool {
    let mut ret = true;
    core::arch::asm!(
        "1:",
        ".byte 0xe5",
        ".byte 0",
        ".long (({0} - 1b - 8) / 8) & 0xffff",
        ".short 0",
        label {
            ret = false;
        },
    );
    ret
}

#[inline(always)]
fn round_up(x: u32, y: u32) -> u32 {
    ((x - 1) | (y - 1)) + 1
}

// bpf_arena_alloc.h: simple page_frag allocator. C's `goto refill` is the
// `continue` with a NULL page; the refilled page's offset is the constant
// that was just stored, not a second load of *cur_offset (rustc has no
// type-based aliasing to forward that store over `*obj_cnt = 0`, and a load
// would make the retry a loop).
#[inline(always)]
unsafe fn bpf_alloc(size: u32) -> *mut u8 {
    let cpu = bpf_get_smp_processor_id() as usize;
    let cur_page: *mut *mut u8 =
        cast_kern((addr_of_mut!(page_frag_cur_page) as *mut *mut u8).add(cpu));
    let cur_offset: *mut i32 =
        cast_kern((addr_of_mut!(page_frag_cur_offset) as *mut i32).add(cpu));
    let mut page: *mut u8 = *cur_page;

    let size = round_up(size, 8);
    if size >= (PAGE_SIZE - 8) as u32 {
        return null_mut();
    }

    let mut obj_cnt: *mut u64;
    let mut offset: i32;

    loop {
        if page.is_null() {
            let p = bpf_arena_alloc_pages(addr_of!(arena) as *mut c_void, null_mut(), 1, NUMA_NO_NODE, 0)
                as *mut u8;
            if p.is_null() {
                return null_mut();
            }
            page = cast_kern(p);
            *cur_page = page;
            *cur_offset = PAGE_SIZE - 8;
            obj_cnt = page.add((PAGE_SIZE - 8) as usize) as *mut u64;
            *obj_cnt = 0;
            offset = PAGE_SIZE - 8;
        } else {
            page = cast_kern(page);
            obj_cnt = page.add((PAGE_SIZE - 8) as usize) as *mut u64;
            offset = *cur_offset;
        }

        offset -= size as i32;
        if offset < 0 {
            page = null_mut();
            continue;
        }
        break;
    }

    *obj_cnt += 1;
    *cur_offset = offset;
    page.add(offset as usize)
}

#[inline(always)]
unsafe fn bpf_free(addr: *mut u8) {
    let addr = ((addr as usize) & !((PAGE_SIZE as usize) - 1)) as *mut u8;
    let obj_cnt = addr.add((PAGE_SIZE - 8) as usize) as *mut u64;
    *obj_cnt -= 1;
    if *obj_cnt == 0 {
        bpf_arena_free_pages(addr_of!(arena) as *mut c_void, addr as *mut c_void, 1);
    }
}

// bpf_arena_list.h
#[inline(always)]
unsafe fn list_entry_safe(ptr: *mut arena_list_node) -> *mut Elem {
    if ptr.is_null() {
        return null_mut();
    }
    let p = cast_kern(ptr);
    (p as *mut u8).sub(offset_of!(Elem, node)) as *mut Elem
}

#[inline(always)]
unsafe fn list_add_head(mut n: *mut arena_list_node, h: *mut arena_list_head) {
    let mut first: *mut arena_list_node = (*h).first;

    first = cast_user(first);
    n = cast_kern(n);
    vstore!((*n).next, first);
    first = cast_kern(first);
    if !first.is_null() {
        let mut tmp: *mut *mut arena_list_node = addr_of_mut!((*n).next);
        tmp = cast_user(tmp);
        vstore!((*first).pprev, tmp as *mut c_void);
    }
    n = cast_user(n);
    vstore!((*h).first, n);

    let mut tmp: *mut *mut arena_list_node = addr_of_mut!((*h).first);
    tmp = cast_user(tmp);
    n = cast_kern(n);
    vstore!((*n).pprev, tmp as *mut c_void);
}

#[inline(always)]
unsafe fn __list_del(n: *mut arena_list_node) {
    let mut next: *mut arena_list_node = (*n).next;
    let mut pprev: *mut *mut arena_list_node = (*n).pprev as *mut *mut arena_list_node;

    next = cast_user(next);
    pprev = cast_kern(pprev);
    vstore!(*pprev, next);
    if !next.is_null() {
        pprev = cast_user(pprev);
        next = cast_kern(next);
        vstore!((*next).pprev, pprev as *mut c_void);
    }
}

#[inline(always)]
unsafe fn list_del(n: *mut arena_list_node) {
    __list_del(n);
    (*n).next = LIST_POISON1 as *mut arena_list_node;
    (*n).pprev = LIST_POISON2 as *mut c_void;
}

//   SEC("syscall")
//   int arena_list_add(void *ctx)
//   {
//   #ifdef __BPF_FEATURE_ADDR_SPACE_CAST
//       __u64 i;
//
//       list_head = &global_head;
//
//       for (i = zero; i < cnt && can_loop; i++) {
//           struct elem __arena *n = bpf_alloc(sizeof(*n));
//
//           test_val++;
//           n->value = i;
//           arena_sum += i;
//           list_add_head(&n->node, list_head);
//       }
//   #else
//       skip = true;
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_list_add(_ctx: *mut c_void) -> i32 {
    unsafe {
        let mut i: u64;

        list_head = addr_of_mut!(global_head);

        i = zero as u64;
        while i < cnt as u64 && can_loop() {
            let n = cast_kern(bpf_alloc(size_of::<Elem>() as u32) as *mut Elem);

            let tv = cast_kern(addr_of_mut!(test_val));
            *tv = (*tv).wrapping_add(1);
            (*n).value = i;
            let asum = cast_kern(addr_of_mut!(arena_sum));
            *asum = (*asum).wrapping_add(i as isize);
            list_add_head(addr_of_mut!((*n).node), cast_kern(list_head));
            i += 1;
        }
    }
    0
}

//   SEC("syscall")
//   int arena_list_del(void *ctx)
//   {
//   #ifdef __BPF_FEATURE_ADDR_SPACE_CAST
//       struct elem __arena *n;
//       int sum = 0;
//
//       /* Take rcu_read_lock to test non-sleepable context */
//       if (nonsleepable)
//           bpf_rcu_read_lock();
//
//       arena_sum = 0;
//       list_for_each_entry(n, list_head, node) {
//           sum += n->value;
//           arena_sum += n->value;
//           list_del(&n->node);
//           bpf_free(n);
//       }
//       list_sum = sum;
//
//       if (nonsleepable)
//           bpf_rcu_read_unlock();
//   #else
//       skip = true;
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_list_del(_ctx: *mut c_void) -> i32 {
    unsafe {
        let mut n: *mut Elem;
        let mut sum: i32 = 0;

        /* Take rcu_read_lock to test non-sleepable context */
        if read_volatile(addr_of!(nonsleepable)) {
            bpf_rcu_read_lock();
        }

        *cast_kern(addr_of_mut!(arena_sum)) = 0;
        // list_for_each_entry(n, list_head, node): see bpf_arena_list.h,
        //     for (void * ___tmp = (pos = list_entry_safe((head)->first, typeof(*(pos)), member), (void *)0);
        //          pos && ({ ___tmp = (void *)pos->member.next; 1; }) && can_loop;
        //          pos = list_entry_safe((void __arena *)___tmp, typeof(*(pos)), member))
        n = list_entry_safe((*cast_kern(list_head)).first);
        while !n.is_null() {
            let tmp = (*n).node.next;
            if !can_loop() {
                break;
            }

            sum = sum.wrapping_add((*n).value as i32);
            let asum = cast_kern(addr_of_mut!(arena_sum));
            *asum = (*asum).wrapping_add((*n).value as isize);
            list_del(addr_of_mut!((*n).node));
            bpf_free(n as *mut u8);
            n = list_entry_safe(tmp);
        }
        list_sum = sum;

        if read_volatile(addr_of!(nonsleepable)) {
            bpf_rcu_read_unlock();
        }
    }
    0
}

bpf_object!("GPL");
