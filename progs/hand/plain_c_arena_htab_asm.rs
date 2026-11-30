// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_arena_htab_asm.c, translated
// by hand; include!d by the generated progs/plain_c_arena_htab_asm.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// plain_c_arena_htab_asm.c is `#define BPF_ARENA_FORCE_ASM`, `#define
// arena_htab_llvm arena_htab_asm` and `#include "plain_c_arena_htab.c"`, and
// this file is progs/hand/plain_c_arena_htab.rs with the same two changes, the
// way progs/arena_htab_asm.rs is progs/arena_htab.rs's algorithm under the
// other program name. With BPF_ARENA_FORCE_ASM `__arena` is only a BTF type
// tag: cast_kern()/cast_user() are addr_space_cast insns placed by hand (the
// hand-encoded ones of progs/common/arena.rs here, at the C source's macro
// calls), and the object's `__arena` globals (arr1, page_frag_cur_page,
// page_frag_cur_offset) are ordinary .bss variables, so nothing casts their
// addresses. The loops are the plain C's: no can_loop, no `i = zero`.

use bpf_rs_core::helpers::bpf_get_smp_processor_id;
use bpf_rs_core::vstore;
use core::mem::{offset_of, size_of};
use core::ptr::{addr_of, addr_of_mut, null_mut};

#[path = "../common/arena.rs"]
mod arena_cast;
use arena_cast::{cast_kern, cast_user};

const PAGE_SIZE: i32 = 4096;
const NUMA_NO_NODE: i32 = -1;
const ENOMEM: i32 = 12;
const LIST_POISON1: usize = 0x100;
const LIST_POISON2: usize = 0x122;

// struct arena_list_node, arena_list_head, htab_bucket and hashtab_elem are
// not in the C object's BTF (nothing with a BTF record names them), only their
// layout matters.
#[repr(C)]
struct ArenaListNode {
    next: *mut ArenaListNode,
    pprev: *mut *mut ArenaListNode,
}

#[repr(C)]
struct ArenaListHead {
    first: *mut ArenaListNode,
}

#[repr(C)]
struct HtabBucket {
    head: ArenaListHead,
}

#[repr(C)]
struct HashtabElem {
    hash: i32,
    key: i32,
    value: i32,
    hash_node: ArenaListNode,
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
    let cur_page: *mut *mut u8 = (addr_of_mut!(page_frag_cur_page) as *mut *mut u8).add(cpu);
    let cur_offset: *mut i32 = (addr_of_mut!(page_frag_cur_offset) as *mut i32).add(cpu);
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
unsafe fn list_entry_safe(ptr: *mut ArenaListNode) -> *mut HashtabElem {
    if ptr.is_null() {
        return null_mut();
    }
    let p = cast_kern(ptr);
    (p as *mut u8).sub(offset_of!(HashtabElem, hash_node)) as *mut HashtabElem
}

#[inline(always)]
unsafe fn list_add_head(mut n: *mut ArenaListNode, h: *mut ArenaListHead) {
    let mut first: *mut ArenaListNode = (*h).first;

    first = cast_user(first);
    n = cast_kern(n);
    vstore!((*n).next, first);
    first = cast_kern(first);
    if !first.is_null() {
        let mut tmp: *mut *mut ArenaListNode = addr_of_mut!((*n).next);
        tmp = cast_user(tmp);
        vstore!((*first).pprev, tmp);
    }
    n = cast_user(n);
    vstore!((*h).first, n);

    let mut tmp: *mut *mut ArenaListNode = addr_of_mut!((*h).first);
    tmp = cast_user(tmp);
    n = cast_kern(n);
    vstore!((*n).pprev, tmp);
}

#[inline(always)]
unsafe fn __list_del(n: *mut ArenaListNode) {
    let mut next: *mut ArenaListNode = (*n).next;
    let mut pprev: *mut *mut ArenaListNode = (*n).pprev;

    next = cast_user(next);
    pprev = cast_kern(pprev);
    vstore!(*pprev, next);
    if !next.is_null() {
        pprev = cast_user(pprev);
        next = cast_kern(next);
        vstore!((*next).pprev, pprev);
    }
}

#[inline(always)]
unsafe fn list_del(n: *mut ArenaListNode) {
    __list_del(n);
    (*n).next = LIST_POISON1 as *mut ArenaListNode;
    (*n).pprev = LIST_POISON2 as *mut *mut ArenaListNode;
}

// bpf_arena_htab.h
#[inline(always)]
unsafe fn select_bucket(htab: *mut htab, hash: u32) -> *mut ArenaListHead {
    let b: *mut HtabBucket = cast_kern((*htab).buckets as *mut HtabBucket);
    let idx = (hash & ((*htab).n_buckets as u32).wrapping_sub(1)) as usize;
    addr_of_mut!((*b.add(idx)).head)
}

// static hashtab_elem_t *lookup_elem_raw(arena_list_head_t *head, __u32 hash, int key)
// {
//     hashtab_elem_t *l;
//
//     list_for_each_entry(l, head, hash_node)
//         if (l->hash == hash && l->key == key)
//             return l;
//
//     return NULL;
// }
//
// list_for_each_entry(pos, head, member) is
//     for (void * ___tmp = (pos = list_entry_safe((head)->first, typeof(*(pos)), member), (void *)0);
//          pos && ({ ___tmp = (void *)pos->member.next; 1; });
//          pos = list_entry_safe((void __arena *)___tmp, typeof(*(pos)), member))
#[inline(always)]
unsafe fn lookup_elem_raw(head: *mut ArenaListHead, hash: u32, key: i32) -> *mut HashtabElem {
    let mut l = list_entry_safe((*head).first);
    while !l.is_null() {
        let tmp = (*l).hash_node.next;
        if (*l).hash as u32 == hash && (*l).key == key {
            return l;
        }
        l = list_entry_safe(tmp);
    }
    null_mut()
}

#[inline(always)]
fn htab_hash(key: i32) -> i32 {
    key
}

// HAND: arena_htab_asm -- translate the C below (from plain_c_arena_htab.c) (see the file comment)
//   (the generator does not see through `#define arena_htab_llvm arena_htab_asm`;
//   this is arena_htab_llvm of plain_c_arena_htab.c)
//   SEC("syscall")
//   __success __retval(0)
//   #if !defined(__clang__) && defined(BPF_ARENA_FORCE_ASM)
//   __skip("GCC calls htab_init(): a global function gets an arena pointer as a scalar")
//   #endif
//   int arena_htab_llvm(void *ctx)
//   {
//   #if defined(__BPF_FEATURE_ADDR_SPACE_CAST) || defined(BPF_ARENA_FORCE_ASM)
//       struct htab __arena *htab;
//       char __arena *arr = arr1;
//       __u64 i;
//
//       htab = bpf_alloc(sizeof(*htab));
//       cast_kern(htab);
//       htab_init(htab);
//
//       /* first run. No old elems in the table */
//       for (i = 0; i < 100000; i++) {
//           htab_update_elem(htab, i, i);
//           arr[i] = i;
//       }
//
//       /* should replace some elems with new ones */
//       for (i = 0; i < 1000; i++) {
//           htab_update_elem(htab, i, i);
//           /* Access mem to make the verifier use bounded loop logic */
//           arr2[i] = i;
//       }
//       cast_user(htab);
//       htab_for_user = htab;
//   #else
//       skip = true;
//   #endif
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_htab_asm(_ctx: *mut c_void) -> i32 {
    unsafe {
        let mut htab = bpf_alloc(size_of::<htab>() as u32) as *mut htab;
        let arr = addr_of_mut!(arr1) as *mut i8;
        let mut i: u64;

        htab = cast_kern(htab);
        htab_init(htab);

        /* first run. No old elems in the table */
        i = 0;
        while i < 100000 {
            htab_update_elem(htab, i as i32, i as i32);
            *arr.add(i as usize) = i as i8;
            i += 1;
        }

        /* should replace some elems with new ones */
        i = 0;
        while i < 1000 {
            htab_update_elem(htab, i as i32, i as i32);
            /* Access mem to make the verifier use bounded loop logic */
            *(addr_of_mut!(arr2) as *mut i8).add(i as usize) = i as i8;
            i += 1;
        }
        htab = cast_user(htab);
        htab_for_user = htab as *mut c_void;
    }
    0
}

// HAND: htab_init -- translate the C below (from plain_c_arena_htab.c) (see the file comment)
//   void htab_init(struct htab __arena *htab)
//   {
//       void __arena *buckets = bpf_arena_alloc_pages(&arena, NULL, 2, NUMA_NO_NODE, 0);
//
//       cast_user(buckets);
//       htab->buckets = buckets;
//       htab->n_buckets = 2 * PAGE_SIZE / sizeof(struct htab_bucket);
//   }
// Not `#[inline(never)]`: the C's htab_init() is an ordinary global function
// and clang inlines its one call (the C object's program has no call to it,
// and neither has progs/arena_htab_asm.rs). `htab` is the caller's
// cast_kern()ed pointer: as a called global function this would get a scalar
// and dereference it, which is what the C's __skip for GCC is about.
#[no_mangle]
extern "C" fn htab_init(htab: *mut htab) {
    unsafe {
        let mut buckets = bpf_arena_alloc_pages(addr_of!(arena) as *mut c_void, null_mut(), 2, NUMA_NO_NODE, 0);

        buckets = cast_user(buckets);
        (*htab).buckets = buckets;
        (*htab).n_buckets = (2 * PAGE_SIZE as usize / size_of::<HtabBucket>()) as i32;
    }
}

// HAND: htab_update_elem -- translate the C below (from plain_c_arena_htab.c) (see the file comment)
//   __weak int htab_update_elem(struct htab __arena *htab, int key, int value)
//   {
//       hashtab_elem_t *l_new = NULL, *l_old;
//       arena_list_head_t *head;
//
//       cast_kern(htab);
//       head = select_bucket(htab, key);
//       l_old = lookup_elem_raw(head, htab_hash(key), key);
//
//       l_new = bpf_alloc(sizeof(*l_new));
//       if (!l_new)
//           return -ENOMEM;
//       l_new->key = key;
//       l_new->hash = htab_hash(key);
//       l_new->value = value;
//
//       list_add_head(&l_new->hash_node, head);
//       if (l_old) {
//           list_del(&l_old->hash_node);
//           bpf_free(l_old);
//       }
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn htab_update_elem(htab: *mut htab, key: i32, value: i32) -> i32 {
    unsafe {
        let htab = cast_kern(htab);
        let head = select_bucket(htab, key as u32);
        let l_old = lookup_elem_raw(head, htab_hash(key) as u32, key);

        let l_new = bpf_alloc(size_of::<HashtabElem>() as u32) as *mut HashtabElem;
        if l_new.is_null() {
            return -ENOMEM;
        }
        (*l_new).key = key;
        (*l_new).hash = htab_hash(key);
        (*l_new).value = value;

        list_add_head(addr_of_mut!((*l_new).hash_node), head);
        if !l_old.is_null() {
            list_del(addr_of_mut!((*l_old).hash_node));
            bpf_free(l_old as *mut u8);
        }
        0
    }
}
