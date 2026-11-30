// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_rbtree_search.c, translated
// by hand; include!d by the generated progs/plain_c_rbtree_search.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The bodies are the twin's (progs/rbtree_search.rs) with the plain C's loops:
// `i` starts at a literal 0 and neither loop has a can_loop. rbtree_search
// returns __LINE__ to say which check failed; the constants below are the
// plain C file's line numbers, so the objects agree.

use bpf_rs_core::helpers::{bpf_spin_lock, bpf_spin_unlock};

// vmlinux.h's, for struct node_data
#[allow(non_camel_case_types)]
#[repr(C, align(4))]
struct bpf_refcount {
    __opaque: [u32; 1],
}

// struct node_data {
//     struct bpf_refcount ref;
//     struct bpf_rb_node r0;
//     struct bpf_rb_node r1;
//     int key0;
//     int key1;
// };
#[allow(non_camel_case_types)]
#[repr(C)]
struct node_data {
    r#ref: bpf_refcount,
    r0: bpf_rb_node,
    r1: bpf_rb_node,
    key0: i32,
    key1: i32,
}

// bpf_obj_new(typeof(*n)) passes bpf_core_type_id_local() of the struct
// BTF_TYPE_ID: node_data_id local struct node_data
extern "C" {
    fn node_data_id() -> u64;
}

const NR_NODES: i32 = 16;

// rb_entry(ptr, struct node_data, r0) / r1
#[inline(always)]
unsafe fn entry_r0(n: *mut bpf_rb_node) -> *mut node_data {
    (n as *mut u8).sub(core::mem::offset_of!(node_data, r0)) as *mut node_data
}

#[inline(always)]
unsafe fn entry_r1(n: *mut bpf_rb_node) -> *mut node_data {
    (n as *mut u8).sub(core::mem::offset_of!(node_data, r1)) as *mut node_data
}

// HAND: less0 -- translate the C below (see the file comment)
//   static bool less0(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct node_data *node_a;
//       struct node_data *node_b;
//
//       node_a = rb_entry(a, struct node_data, r0);
//       node_b = rb_entry(b, struct node_data, r0);
//
//       return node_a->key0 < node_b->key0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less0(a: *mut bpf_rb_node, b: *mut bpf_rb_node) -> bool {
    unsafe {
        let node_a = entry_r0(a);
        let node_b = entry_r0(b);
        (*node_a).key0 < (*node_b).key0
    }
}

// HAND: less1 -- translate the C below (see the file comment)
//   static bool less1(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct node_data *node_a;
//       struct node_data *node_b;
//
//       node_a = rb_entry(a, struct node_data, r1);
//       node_b = rb_entry(b, struct node_data, r1);
//
//       return node_a->key1 < node_b->key1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less1(a: *mut bpf_rb_node, b: *mut bpf_rb_node) -> bool {
    unsafe {
        let node_a = entry_r1(a);
        let node_b = entry_r1(b);
        (*node_a).key1 < (*node_b).key1
    }
}

// HAND: rbtree_search -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0)
//   #ifndef __clang__
//   __skip("GCC walks the array on the stack with a pointer")
//   #endif
//   long rbtree_search(void *ctx)
//   {
//       struct bpf_rb_node *rb_n, *rb_m, *gc_ns[NR_NODES];
//       long lookup_key = NR_NODES / 2;
//       struct node_data *n, *m;
//       int i, nr_gc = 0;
//
//       for (i = 0; i < NR_NODES; i++) {
//           n = bpf_obj_new(typeof(*n));
//           if (!n)
//               return __LINE__;
//
//           m = bpf_refcount_acquire(n);
//
//           n->key0 = i;
//           m->key1 = i;
//
//           bpf_spin_lock(&glock0);
//           bpf_rbtree_add(&groot0, &n->r0, less0);
//           bpf_spin_unlock(&glock0);
//
//           bpf_spin_lock(&glock1);
//           bpf_rbtree_add(&groot1, &m->r1, less1);
//           bpf_spin_unlock(&glock1);
//       }
//
//       n = NULL;
//       bpf_spin_lock(&glock0);
//       rb_n = bpf_rbtree_root(&groot0);
//       while (1) {
//           if (!rb_n) {
//               bpf_spin_unlock(&glock0);
//               return __LINE__;
//           }
//
//           n = rb_entry(rb_n, struct node_data, r0);
//           if (lookup_key == n->key0)
//               break;
//           if (nr_gc < NR_NODES)
//               gc_ns[nr_gc++] = rb_n;
//           if (lookup_key < n->key0)
//               rb_n = bpf_rbtree_left(&groot0, rb_n);
//           else
//               rb_n = bpf_rbtree_right(&groot0, rb_n);
//       }
//
//       if (!n || lookup_key != n->key0) {
//           bpf_spin_unlock(&glock0);
//           return __LINE__;
//       }
//
//       for (i = 0; i < nr_gc; i++) {
//           rb_n = gc_ns[i];
//           gc_ns[i] = bpf_rbtree_remove(&groot0, rb_n);
//       }
//
//       m = bpf_refcount_acquire(n);
//       bpf_spin_unlock(&glock0);
//
//       for (i = 0; i < nr_gc; i++) {
//           rb_n = gc_ns[i];
//           if (rb_n) {
//               n = rb_entry(rb_n, struct node_data, r0);
//               bpf_obj_drop(n);
//           }
//       }
//
//       if (!m)
//           return __LINE__;
//
//       bpf_spin_lock(&glock1);
//       rb_m = bpf_rbtree_remove(&groot1, &m->r1);
//       bpf_spin_unlock(&glock1);
//       bpf_obj_drop(m);
//       if (!rb_m)
//           return __LINE__;
//       bpf_obj_drop(rb_entry(rb_m, struct node_data, r1));
//
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn rbtree_search(_ctx: *mut c_void) -> i64 {
    let mut gc_ns: [*mut bpf_rb_node; NR_NODES as usize] = [core::ptr::null_mut(); NR_NODES as usize];
    let lookup_key: i64 = (NR_NODES / 2) as i64;
    let mut nr_gc: i32 = 0;

    unsafe {
        let root0 = core::ptr::addr_of_mut!(groot0) as *mut c_void;
        let root1 = core::ptr::addr_of_mut!(groot1) as *mut c_void;

        let mut i: i32 = 0;
        while i < NR_NODES {
            let n = bpf_obj_new(node_data_id()) as *mut node_data;
            if n.is_null() {
                return 65;
            }

            let m = bpf_refcount_acquire(n.cast()) as *mut node_data;

            (*n).key0 = i;
            (*m).key1 = i;

            bpf_spin_lock(core::ptr::addr_of_mut!(glock0));
            bpf_rbtree_add(root0, core::ptr::addr_of_mut!((*n).r0) as *mut c_void, less0 as *mut c_void);
            bpf_spin_unlock(core::ptr::addr_of_mut!(glock0));

            bpf_spin_lock(core::ptr::addr_of_mut!(glock1));
            bpf_rbtree_add(root1, core::ptr::addr_of_mut!((*m).r1) as *mut c_void, less1 as *mut c_void);
            bpf_spin_unlock(core::ptr::addr_of_mut!(glock1));
            i += 1;
        }

        // the C's `n = NULL` is a dead store: the `while (1)` assigns n
        // before every use
        let mut n: *mut node_data;
        bpf_spin_lock(core::ptr::addr_of_mut!(glock0));
        let mut rb_n = bpf_rbtree_root(root0) as *mut bpf_rb_node;
        loop {
            if rb_n.is_null() {
                bpf_spin_unlock(core::ptr::addr_of_mut!(glock0));
                return 87;
            }

            n = entry_r0(rb_n);
            if lookup_key == (*n).key0 as i64 {
                break;
            }
            if nr_gc < NR_NODES {
                *gc_ns.get_unchecked_mut(nr_gc as usize) = rb_n;
                nr_gc += 1;
            }
            if lookup_key < (*n).key0 as i64 {
                rb_n = bpf_rbtree_left(root0, rb_n.cast()) as *mut bpf_rb_node;
            } else {
                rb_n = bpf_rbtree_right(root0, rb_n.cast()) as *mut bpf_rb_node;
            }
        }

        if n.is_null() || lookup_key != (*n).key0 as i64 {
            bpf_spin_unlock(core::ptr::addr_of_mut!(glock0));
            return 103;
        }

        let mut i: i32 = 0;
        while i < nr_gc {
            let rb_n = *gc_ns.get_unchecked(i as usize);
            *gc_ns.get_unchecked_mut(i as usize) = bpf_rbtree_remove(root0, rb_n.cast()) as *mut bpf_rb_node;
            i += 1;
        }

        let m = bpf_refcount_acquire(n.cast()) as *mut node_data;
        bpf_spin_unlock(core::ptr::addr_of_mut!(glock0));

        let mut i: i32 = 0;
        while i < nr_gc {
            let rb_n = *gc_ns.get_unchecked(i as usize);
            if !rb_n.is_null() {
                let n = entry_r0(rb_n);
                bpf_obj_drop(n.cast());
            }
            i += 1;
        }

        if m.is_null() {
            return 123;
        }

        bpf_spin_lock(core::ptr::addr_of_mut!(glock1));
        let rb_m = bpf_rbtree_remove(root1, core::ptr::addr_of_mut!((*m).r1) as *mut c_void) as *mut bpf_rb_node;
        bpf_spin_unlock(core::ptr::addr_of_mut!(glock1));
        bpf_obj_drop(m.cast());
        if rb_m.is_null() {
            return 130;
        }
        bpf_obj_drop(entry_r1(rb_m).cast());
    }

    0
}
