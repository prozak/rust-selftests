// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_rbtree_search_kptr.c, translated
// by hand; include!d by the generated progs/plain_c_rbtree_search_kptr.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The bodies are the twin's (progs/rbtree_search_kptr.rs) with the plain C's
// loops: no can_loop in any of the three loops of each program. The programs
// return __LINE__ to say which check failed; the constants below are the
// plain C file's line numbers, so the objects agree. The generator writes the
// kptr tags of tree_node.node_data and tree_node_ref.node_data into the
// file's btf_type_tags! from the C object.

use bpf_rs_core::helpers::{bpf_kptr_xchg, bpf_spin_lock, bpf_spin_unlock};
use core::ptr::addr_of_mut;

const NR_NODES: i32 = 16;

// vmlinux.h's, for struct tree_node_ref
#[allow(non_camel_case_types)]
#[repr(C, align(4))]
struct bpf_refcount {
    __opaque: [u32; 1],
}

// struct node_data {
//     int data;
// };
#[allow(non_camel_case_types)]
#[repr(C)]
struct node_data {
    data: i32,
}

// struct tree_node {
//     struct bpf_rb_node node;
//     u64 key;
//     struct node_data __kptr * node_data;
// };
#[allow(non_camel_case_types)]
#[repr(C)]
struct tree_node {
    node: bpf_rb_node,
    key: u64,
    node_data: *mut node_data,
}

// struct tree_node_ref {
//     struct bpf_refcount ref;
//     struct bpf_rb_node node;
//     u64 key;
//     struct node_data __kptr * node_data;
// };
#[allow(non_camel_case_types)]
#[repr(C)]
struct tree_node_ref {
    r#ref: bpf_refcount,
    node: bpf_rb_node,
    key: u64,
    node_data: *mut node_data,
}

// bpf_obj_new(typeof(*p)) passes bpf_core_type_id_local() of the struct
// BTF_TYPE_ID: node_data_id local struct node_data
// BTF_TYPE_ID: tree_node_id local struct tree_node
// BTF_TYPE_ID: tree_node_ref_id local struct tree_node_ref
extern "C" {
    fn node_data_id() -> u64;
    fn tree_node_id() -> u64;
    fn tree_node_ref_id() -> u64;
}

// container_of(ptr, struct tree_node, node) / tree_node_ref
#[inline(always)]
unsafe fn tn_of(n: *mut bpf_rb_node) -> *mut tree_node {
    (n as *mut u8).sub(core::mem::offset_of!(tree_node, node)) as *mut tree_node
}

#[inline(always)]
unsafe fn tnr_of(n: *mut bpf_rb_node) -> *mut tree_node_ref {
    (n as *mut u8).sub(core::mem::offset_of!(tree_node_ref, node)) as *mut tree_node_ref
}

// HAND: less -- translate the C below (see the file comment)
//   static bool less(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct tree_node *node_a, *node_b;
//
//       node_a = container_of(a, struct tree_node, node);
//       node_b = container_of(b, struct tree_node, node);
//
//       return node_a->key < node_b->key;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less(a: *mut bpf_rb_node, b: *mut bpf_rb_node) -> bool {
    unsafe {
        let node_a = tn_of(a);
        let node_b = tn_of(b);

        (*node_a).key < (*node_b).key
    }
}

// HAND: rbtree_search_kptr -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0)
//   #ifndef __clang__
//   __skip("GCC's layout: the may_goto that the verifier adds leaves the loop with a reference")
//   #endif
//   long rbtree_search_kptr(void *ctx)
//   {
//       struct tree_node *tnode;
//       struct bpf_rb_node *rb_n;
//       struct node_data __kptr * node_data;
//       int lookup_key  = NR_NODES / 2;
//       int lookup_data = NR_NODES / 2;
//       int i, data, ret = 0;
//
//       for (i = 0; i < NR_NODES; i++) {
//           tnode = bpf_obj_new(typeof(*tnode));
//           if (!tnode)
//               return __LINE__;
//
//           node_data = bpf_obj_new(typeof(*node_data));
//           if (!node_data) {
//               bpf_obj_drop(tnode);
//               return __LINE__;
//           }
//
//           tnode->key = i;
//           node_data->data = i;
//
//           node_data = bpf_kptr_xchg(&tnode->node_data, node_data);
//           if (node_data)
//               bpf_obj_drop(node_data);
//
//           bpf_spin_lock(&lock);
//           bpf_rbtree_add(&root, &tnode->node, less);
//           bpf_spin_unlock(&lock);
//       }
//
//       bpf_spin_lock(&lock);
//       rb_n = bpf_rbtree_root(&root);
//       while (rb_n) {
//           tnode = container_of(rb_n, struct tree_node, node);
//           node_data = bpf_kptr_xchg(&tnode->node_data, NULL);
//           if (!node_data) {
//               ret = __LINE__;
//               goto fail;
//           }
//
//           data = node_data->data;
//           node_data = bpf_kptr_xchg(&tnode->node_data, node_data);
//           if (node_data) {
//               bpf_spin_unlock(&lock);
//               bpf_obj_drop(node_data);
//               return __LINE__;
//           }
//
//           if (lookup_key == tnode->key) {
//               if (data == lookup_data)
//                   break;
//
//               ret = __LINE__;
//               goto fail;
//           }
//
//           if (lookup_key < tnode->key)
//               rb_n = bpf_rbtree_left(&root, rb_n);
//           else
//               rb_n = bpf_rbtree_right(&root, rb_n);
//       }
//       bpf_spin_unlock(&lock);
//
//       while (1) {
//           bpf_spin_lock(&lock);
//           rb_n = bpf_rbtree_first(&root);
//           if (!rb_n) {
//               bpf_spin_unlock(&lock);
//               return 0;
//           }
//
//           rb_n = bpf_rbtree_remove(&root, rb_n);
//           if (!rb_n) {
//               ret = __LINE__;
//               goto fail;
//           }
//           bpf_spin_unlock(&lock);
//
//           tnode = container_of(rb_n, struct tree_node, node);
//
//           node_data = bpf_kptr_xchg(&tnode->node_data, NULL);
//           if (node_data)
//               bpf_obj_drop(node_data);
//
//           bpf_obj_drop(tnode);
//       }
//
//       return 0;
//   fail:
//       bpf_spin_unlock(&lock);
//       return ret;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn rbtree_search_kptr(_ctx: *mut c_void) -> i64 {
    let lookup_key: i32 = NR_NODES / 2;
    let lookup_data: i32 = NR_NODES / 2;
    let ret: i32;

    unsafe {
        let root_p = addr_of_mut!(root) as *mut c_void;

        let mut i: i32 = 0;
        while i < NR_NODES {
            let tnode = bpf_obj_new(tree_node_id()) as *mut tree_node;
            if tnode.is_null() {
                return 64;
            }

            let node_data = bpf_obj_new(node_data_id()) as *mut node_data;
            if node_data.is_null() {
                bpf_obj_drop(tnode.cast());
                return 69;
            }

            (*tnode).key = i as u64;
            (*node_data).data = i;

            let node_data: *mut node_data =
                bpf_kptr_xchg(addr_of_mut!((*tnode).node_data).cast(), node_data.cast()).cast();
            if !node_data.is_null() {
                bpf_obj_drop(node_data.cast());
            }

            bpf_spin_lock(addr_of_mut!(lock));
            bpf_rbtree_add(root_p, addr_of_mut!((*tnode).node).cast(), less as *mut c_void);
            bpf_spin_unlock(addr_of_mut!(lock));
            i += 1;
        }

        'fail: {
            bpf_spin_lock(addr_of_mut!(lock));
            let mut rb_n = bpf_rbtree_root(root_p) as *mut bpf_rb_node;
            while !rb_n.is_null() {
                let tnode = tn_of(rb_n);
                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode).node_data).cast(), core::ptr::null_mut())
                        .cast();
                if node_data.is_null() {
                    ret = 90;
                    break 'fail;
                }

                let data = (*node_data).data;
                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode).node_data).cast(), node_data.cast()).cast();
                if !node_data.is_null() {
                    bpf_spin_unlock(addr_of_mut!(lock));
                    bpf_obj_drop(node_data.cast());
                    return 99;
                }

                if lookup_key as u64 == (*tnode).key {
                    if data == lookup_data {
                        break;
                    }

                    ret = 106;
                    break 'fail;
                }

                if (lookup_key as u64) < (*tnode).key {
                    rb_n = bpf_rbtree_left(root_p, rb_n.cast()) as *mut bpf_rb_node;
                } else {
                    rb_n = bpf_rbtree_right(root_p, rb_n.cast()) as *mut bpf_rb_node;
                }
            }
            bpf_spin_unlock(addr_of_mut!(lock));

            // while (1): every way out is a return or the `goto fail`, so the
            // C's `return 0` after the loop has no Rust counterpart
            loop {
                bpf_spin_lock(addr_of_mut!(lock));
                let rb_n = bpf_rbtree_first(root_p);
                if rb_n.is_null() {
                    bpf_spin_unlock(addr_of_mut!(lock));
                    return 0;
                }

                let rb_n = bpf_rbtree_remove(root_p, rb_n) as *mut bpf_rb_node;
                if rb_n.is_null() {
                    ret = 127;
                    break 'fail;
                }
                bpf_spin_unlock(addr_of_mut!(lock));

                let tnode = tn_of(rb_n);

                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode).node_data).cast(), core::ptr::null_mut())
                        .cast();
                if !node_data.is_null() {
                    bpf_obj_drop(node_data.cast());
                }

                bpf_obj_drop(tnode.cast());
            }
        }
        bpf_spin_unlock(addr_of_mut!(lock));
    }
    ret as i64
}

// HAND: less_r -- translate the C below (see the file comment)
//   static bool less_r(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct tree_node_ref *node_a, *node_b;
//
//       node_a = container_of(a, struct tree_node_ref, node);
//       node_b = container_of(b, struct tree_node_ref, node);
//
//       return node_a->key < node_b->key;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less_r(a: *mut bpf_rb_node, b: *mut bpf_rb_node) -> bool {
    unsafe {
        let node_a = tnr_of(a);
        let node_b = tnr_of(b);

        (*node_a).key < (*node_b).key
    }
}

// HAND: rbtree_search_kptr_ref -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0)
//   #ifndef __clang__
//   __skip("GCC's layout: the may_goto that the verifier adds leaves the loop with a reference")
//   #endif
//   long rbtree_search_kptr_ref(void *ctx)
//   {
//       struct tree_node_ref *tnode_r, *tnode_m;
//       struct bpf_rb_node *rb_n;
//       struct node_data __kptr * node_data;
//       int lookup_key  = NR_NODES / 2;
//       int lookup_data = NR_NODES / 2;
//       int i, data, ret = 0;
//
//       for (i = 0; i < NR_NODES; i++) {
//           tnode_r = bpf_obj_new(typeof(*tnode_r));
//           if (!tnode_r)
//               return __LINE__;
//
//           node_data = bpf_obj_new(typeof(*node_data));
//           if (!node_data) {
//               bpf_obj_drop(tnode_r);
//               return __LINE__;
//           }
//
//           tnode_r->key = i;
//           node_data->data = i;
//
//           node_data = bpf_kptr_xchg(&tnode_r->node_data, node_data);
//           if (node_data)
//               bpf_obj_drop(node_data);
//
//           /* Unused reference */
//           tnode_m = bpf_refcount_acquire(tnode_r);
//           if (!tnode_m)
//               return __LINE__;
//
//           bpf_spin_lock(&lock_r);
//           bpf_rbtree_add(&root_r, &tnode_r->node, less_r);
//           bpf_spin_unlock(&lock_r);
//
//           bpf_obj_drop(tnode_m);
//       }
//
//       bpf_spin_lock(&lock_r);
//       rb_n = bpf_rbtree_root(&root_r);
//       while (rb_n) {
//           tnode_r = container_of(rb_n, struct tree_node_ref, node);
//           node_data = bpf_kptr_xchg(&tnode_r->node_data, NULL);
//           if (!node_data) {
//               ret = __LINE__;
//               goto fail;
//           }
//
//           data = node_data->data;
//           node_data = bpf_kptr_xchg(&tnode_r->node_data, node_data);
//           if (node_data) {
//               bpf_spin_unlock(&lock_r);
//               bpf_obj_drop(node_data);
//               return __LINE__;
//           }
//
//           if (lookup_key == tnode_r->key) {
//               if (data == lookup_data)
//                   break;
//
//               ret = __LINE__;
//               goto fail;
//           }
//
//           if (lookup_key < tnode_r->key)
//               rb_n = bpf_rbtree_left(&root_r, rb_n);
//           else
//               rb_n = bpf_rbtree_right(&root_r, rb_n);
//       }
//       bpf_spin_unlock(&lock_r);
//
//       while (1) {
//           bpf_spin_lock(&lock_r);
//           rb_n = bpf_rbtree_first(&root_r);
//           if (!rb_n) {
//               bpf_spin_unlock(&lock_r);
//               return 0;
//           }
//
//           rb_n = bpf_rbtree_remove(&root_r, rb_n);
//           if (!rb_n) {
//               ret = __LINE__;
//               goto fail;
//           }
//           bpf_spin_unlock(&lock_r);
//
//           tnode_r = container_of(rb_n, struct tree_node_ref, node);
//
//           node_data = bpf_kptr_xchg(&tnode_r->node_data, NULL);
//           if (node_data)
//               bpf_obj_drop(node_data);
//
//           bpf_obj_drop(tnode_r);
//       }
//
//       return 0;
//   fail:
//       bpf_spin_unlock(&lock_r);
//       return ret;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn rbtree_search_kptr_ref(_ctx: *mut c_void) -> i64 {
    let lookup_key: i32 = NR_NODES / 2;
    let lookup_data: i32 = NR_NODES / 2;
    let ret: i32;

    unsafe {
        let root_p = addr_of_mut!(root_r) as *mut c_void;

        let mut i: i32 = 0;
        while i < NR_NODES {
            let tnode_r = bpf_obj_new(tree_node_ref_id()) as *mut tree_node_ref;
            if tnode_r.is_null() {
                return 174;
            }

            let node_data = bpf_obj_new(node_data_id()) as *mut node_data;
            if node_data.is_null() {
                bpf_obj_drop(tnode_r.cast());
                return 179;
            }

            (*tnode_r).key = i as u64;
            (*node_data).data = i;

            let node_data: *mut node_data =
                bpf_kptr_xchg(addr_of_mut!((*tnode_r).node_data).cast(), node_data.cast()).cast();
            if !node_data.is_null() {
                bpf_obj_drop(node_data.cast());
            }

            // Unused reference
            let tnode_m = bpf_refcount_acquire(tnode_r.cast()) as *mut tree_node_ref;
            if tnode_m.is_null() {
                return 192;
            }

            bpf_spin_lock(addr_of_mut!(lock_r));
            bpf_rbtree_add(root_p, addr_of_mut!((*tnode_r).node).cast(), less_r as *mut c_void);
            bpf_spin_unlock(addr_of_mut!(lock_r));

            bpf_obj_drop(tnode_m.cast());
            i += 1;
        }

        'fail: {
            bpf_spin_lock(addr_of_mut!(lock_r));
            let mut rb_n = bpf_rbtree_root(root_p) as *mut bpf_rb_node;
            while !rb_n.is_null() {
                let tnode_r = tnr_of(rb_n);
                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode_r).node_data).cast(), core::ptr::null_mut())
                        .cast();
                if node_data.is_null() {
                    ret = 207;
                    break 'fail;
                }

                let data = (*node_data).data;
                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode_r).node_data).cast(), node_data.cast()).cast();
                if !node_data.is_null() {
                    bpf_spin_unlock(addr_of_mut!(lock_r));
                    bpf_obj_drop(node_data.cast());
                    return 216;
                }

                if lookup_key as u64 == (*tnode_r).key {
                    if data == lookup_data {
                        break;
                    }

                    ret = 223;
                    break 'fail;
                }

                if (lookup_key as u64) < (*tnode_r).key {
                    rb_n = bpf_rbtree_left(root_p, rb_n.cast()) as *mut bpf_rb_node;
                } else {
                    rb_n = bpf_rbtree_right(root_p, rb_n.cast()) as *mut bpf_rb_node;
                }
            }
            bpf_spin_unlock(addr_of_mut!(lock_r));

            // while (1): every way out is a return or the `goto fail`, so the
            // C's `return 0` after the loop has no Rust counterpart
            loop {
                bpf_spin_lock(addr_of_mut!(lock_r));
                let rb_n = bpf_rbtree_first(root_p);
                if rb_n.is_null() {
                    bpf_spin_unlock(addr_of_mut!(lock_r));
                    return 0;
                }

                let rb_n = bpf_rbtree_remove(root_p, rb_n) as *mut bpf_rb_node;
                if rb_n.is_null() {
                    ret = 244;
                    break 'fail;
                }
                bpf_spin_unlock(addr_of_mut!(lock_r));

                let tnode_r = tnr_of(rb_n);

                let node_data: *mut node_data =
                    bpf_kptr_xchg(addr_of_mut!((*tnode_r).node_data).cast(), core::ptr::null_mut())
                        .cast();
                if !node_data.is_null() {
                    bpf_obj_drop(node_data.cast());
                }

                bpf_obj_drop(tnode_r.cast());
            }
        }
        bpf_spin_unlock(addr_of_mut!(lock_r));
    }
    ret as i64
}
