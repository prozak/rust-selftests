// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_subprog_callers.c, translated
// by hand; include!d by the generated progs/verifier_subprog_callers.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::{bpf_get_current_task_btf, bpf_map_lookup_elem, bpf_skb_pull_data, bpf_spin_lock, bpf_spin_unlock};
use bpf_rs_core::vload;
use btf_macros::btf;

// vmlinux.h's, for struct elem
#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_list_node {
    __opaque: [u64; 3],
}

// struct elem {
//     struct bpf_list_node l;
//     __u64 data;
// };
#[allow(non_camel_case_types)]
#[repr(C)]
struct elem {
    l: bpf_list_node,
    data: u64,
}

// bpf_obj_new(typeof(*n)) passes bpf_core_type_id_local() of the struct
// BTF_TYPE_ID: elem_id local struct elem
// BTF_TYPE_ID: tree_elem_id local struct tree_elem
extern "C" {
    fn elem_id() -> u64;
    fn tree_elem_id() -> u64;
}

// The two members of vmlinux.h's task_struct that the C reads, as CO-RE
// field relocations.
#[btf]
struct task_struct {
    real_parent: *mut task_struct,
    pid: i32,
}

/// bpf_timer_set_callback (helper 170) with the C's callback type: the C
/// passes a subprogram that returns int (bpf-rs-core's binding wants long).
#[inline(always)]
fn timer_set_callback(timer: *mut bpf_timer, cb: extern "C" fn(*mut c_void, *mut i32, *mut timer_elem) -> i32) -> i64 {
    let f: extern "C" fn(*mut bpf_timer, extern "C" fn(*mut c_void, *mut i32, *mut timer_elem) -> i32) -> i64 =
        unsafe { core::mem::transmute(170usize) };
    f(timer, cb)
}

// container_of(ptr, struct tree_elem, node)
#[inline(always)]
unsafe fn tree_elem_of(n: *const bpf_rb_node) -> *mut tree_elem {
    (n as *mut u8).sub(core::mem::offset_of!(tree_elem, node)) as *mut tree_elem
}

// HAND: relock_a -- translate the C below (see the file comment)
//   static __noinline void relock_a(void)
//   {
//       bpf_spin_unlock(&lock_a);
//       bpf_spin_lock(&lock_a);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn relock_a() {
    unsafe {
        bpf_spin_unlock(core::ptr::addr_of_mut!(lock_a));
        bpf_spin_lock(core::ptr::addr_of_mut!(lock_a));
    }
}

// HAND: relock_non_owning_ref -- translate the C below (see the file comment)
//   /* Somebody else can pop and free the node while the lock is not held. */
//   SEC("tc")
//   __description("subprog drops the lock of its caller for a while, non-owning reference")
//   __failure __msg("invalid mem access 'scalar'")
//   int relock_non_owning_ref(struct __sk_buff *skb)
//   {
//       struct elem *n;
//
//       n = bpf_obj_new(typeof(*n));
//       if (!n)
//           return 0;
//       bpf_spin_lock(&lock_a);
//       bpf_list_push_front(&head_a, &n->l);
//       relock_a();
//       n->data = 42;
//       bpf_spin_unlock(&lock_a);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn relock_non_owning_ref(_skb: *mut __sk_buff) -> i32 {
    unsafe {
        let n = bpf_obj_new(elem_id()) as *mut elem;
        if n.is_null() {
            return 0;
        }
        bpf_spin_lock(core::ptr::addr_of_mut!(lock_a));
        bpf_list_push_front(core::ptr::addr_of_mut!(head_a) as *mut c_void, core::ptr::addr_of_mut!((*n).l) as *mut c_void);
        relock_a();
        (*n).data = 42;
        bpf_spin_unlock(core::ptr::addr_of_mut!(lock_a));
    }
    0
}

// HAND: rcu_window_rcu_ptr -- translate the C below (see the file comment)
//   SEC("?fentry.s/" SYS_PREFIX "sys_getpgid")
//   __description("subprog leaves the RCU section of its caller for a while")
//   __failure __msg("R1 must be a rcu pointer")
//   int rcu_window_rcu_ptr(void *ctx)
//   {
//       struct task_struct *task = bpf_get_current_task_btf(), *parent;
//
//       bpf_rcu_read_lock();
//       parent = task->real_parent;
//       if (!parent)
//           goto out;
//       rcu_window();
//       parent = bpf_task_acquire(parent);
//       if (parent) {
//           pid = parent->pid;
//           bpf_task_release(parent);
//       }
//   out:
//       bpf_rcu_read_unlock();
//       return 0;
//   }
#[link_section = "?fentry.s/__x64_sys_getpgid"]
#[no_mangle]
extern "C" fn rcu_window_rcu_ptr(_ctx: *mut c_void) -> i32 {
    let task = bpf_get_current_task_btf::<task_struct>();

    unsafe {
        bpf_rcu_read_lock();
        let mut parent = *(&*task).real_parent().get().unwrap();
        if !parent.is_null() {
            rcu_window();
            parent = bpf_task_acquire(parent as *mut c_void) as *mut task_struct;
            if !parent.is_null() {
                pid = *(&*parent).pid().get().unwrap();
                bpf_task_release(parent as *mut c_void);
            }
        }
        bpf_rcu_read_unlock();
    }
    0
}

// HAND: leaves_preempt_off -- translate the C below (see the file comment)
//   static __noinline int leaves_preempt_off(void *map, int *key, struct timer_elem *val)
//   {
//       bpf_preempt_disable();
//       return 0;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn leaves_preempt_off(_map: *mut c_void, _key: *mut i32, _val: *mut timer_elem) -> i32 {
    unsafe {
        bpf_preempt_disable();
    }
    0
}

// HAND: call_then_timer_callback -- translate the C below (see the file comment)
//   /* The call and the callback have one frame each. The callback returns to the kernel. */
//   SEC("tc")
//   __description("subprog is called, then it is made a timer callback")
//   __failure __msg("cannot be used inside bpf_preempt_disable-ed region")
//   int call_then_timer_callback(struct __sk_buff *skb)
//   {
//       struct timer_elem *val = bpf_map_lookup_elem(&timers, &(int){0});
//
//       if (!val)
//           return 0;
//       leaves_preempt_off(NULL, NULL, NULL);
//       bpf_preempt_enable();
//       bpf_timer_set_callback(&val->timer, leaves_preempt_off);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn call_then_timer_callback(_skb: *mut __sk_buff) -> i32 {
    let key: i32 = 0;
    let val = bpf_map_lookup_elem(&timers, &key) as *mut timer_elem;

    if val.is_null() {
        return 0;
    }
    leaves_preempt_off(core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut());
    unsafe {
        bpf_preempt_enable();
        timer_set_callback(core::ptr::addr_of_mut!((*val).timer), leaves_preempt_off);
    }
    0
}

// HAND: less -- translate the C below (see the file comment)
//   static bool less(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct tree_elem *elem_a = container_of(a, struct tree_elem, node);
//       struct tree_elem *elem_b = container_of(b, struct tree_elem, node);
//
//       return elem_a->key < elem_b->key;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less(a: *mut bpf_rb_node, b: *const bpf_rb_node) -> bool {
    unsafe {
        let elem_a = tree_elem_of(a);
        let elem_b = tree_elem_of(b);

        (*elem_a).key < (*elem_b).key
    }
}

// HAND: removes_and_recurses -- translate the C below (see the file comment)
//   static __noinline long removes_and_recurses(struct tree_elem *e, int n)
//   {
//       struct bpf_rb_node *node;
//
//       if (n <= 0)
//           return 0;
//       node = bpf_rbtree_remove(&root_d, &e->node);
//       if (node)
//           bpf_rbtree_add(&root_d, node, less);
//       n = removes_and_recurses(e, n - 1);
//       barrier_var(n);
//       return n + 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn removes_and_recurses(e: *mut tree_elem, n: i32) -> i64 {
    if n <= 0 {
        return 0;
    }
    unsafe {
        let node = bpf_rbtree_remove(core::ptr::addr_of_mut!(root_d) as *mut c_void, core::ptr::addr_of_mut!((*e).node) as *mut c_void);
        if !node.is_null() {
            bpf_rbtree_add(core::ptr::addr_of_mut!(root_d) as *mut c_void, node, less as *mut c_void);
        }
    }
    let mut n = removes_and_recurses(e, n - 1) as i32;
    // barrier_var(n)
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg) n, options(nostack));
    }
    n.wrapping_add(1) as i64
}

// HAND: less_changes_tree -- translate the C below (see the file comment)
//   static bool less_changes_tree(struct bpf_rb_node *a, const struct bpf_rb_node *b)
//   {
//       struct tree_elem *elem_a = container_of(a, struct tree_elem, node);
//       struct tree_elem *elem_b = container_of(b, struct tree_elem, node);
//
//       removes_and_recurses(elem_b, 1);
//       return elem_a->key < elem_b->key;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn less_changes_tree(a: *mut bpf_rb_node, b: *const bpf_rb_node) -> bool {
    unsafe {
        let elem_a = tree_elem_of(a);
        let elem_b = tree_elem_of(b);

        removes_and_recurses(elem_b, 1);
        (*elem_a).key < (*elem_b).key
    }
}

// HAND: recursion_removes_in_rbtree_callback -- translate the C below (see the file comment)
//   /* bpf_rbtree_add() walks the tree while it calls the callback. */
//   SEC("?tc")
//   __description("recursive subprog changes the tree, it is called from the callback of rbtree_add")
//   __arch_x86_64
//   __arch_arm64
//   __failure __msg("bpf_rbtree_remove not allowed in rbtree cb")
//   int recursion_removes_in_rbtree_callback(void *ctx)
//   {
//       struct tree_elem *e;
//
//       e = bpf_obj_new(typeof(*e));
//       if (!e)
//           return 0;
//       bpf_spin_lock(&lock_d);
//       bpf_rbtree_add(&root_d, &e->node, less_changes_tree);
//       bpf_spin_unlock(&lock_d);
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn recursion_removes_in_rbtree_callback(_ctx: *mut c_void) -> i32 {
    unsafe {
        let e = bpf_obj_new(tree_elem_id()) as *mut tree_elem;
        if e.is_null() {
            return 0;
        }
        bpf_spin_lock(core::ptr::addr_of_mut!(lock_d));
        bpf_rbtree_add(
            core::ptr::addr_of_mut!(root_d) as *mut c_void,
            core::ptr::addr_of_mut!((*e).node) as *mut c_void,
            less_changes_tree as *mut c_void,
        );
        bpf_spin_unlock(core::ptr::addr_of_mut!(lock_d));
    }
    0
}

// HAND: pulls_data -- translate the C below (see the file comment)
//   /*
//    * What a subprog does is what its callees do. The walk over the graph is done with second()
//    * before it is done with first(), which second() calls: the prog calls second() and then
//    * first(), so first() is looked at first, and in it the call that comes last.
//    */
//   static __noinline int pulls_data(struct __sk_buff *skb)
//   {
//       return bpf_skb_pull_data(skb, 0);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn pulls_data(skb: *mut __sk_buff) -> i32 {
    bpf_skb_pull_data(skb as *const c_void, 0) as i32
}

// HAND: pulls_second -- translate the C below (see the file comment)
//   static __noinline int pulls_second(struct __sk_buff *skb, int n)
//   {
//       if (n <= 0)
//           return 0;
//       return pulls_first(skb, n - 1) + 1;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn pulls_second(skb: *mut __sk_buff, n: i32) -> i32 {
    if n <= 0 {
        return 0;
    }
    pulls_first(skb, n - 1).wrapping_add(1)
}

// HAND: pulls_first -- translate the C below (see the file comment)
//   static __noinline int pulls_first(struct __sk_buff *skb, int n)
//   {
//       int r = pulls_data(skb);
//
//       return r + pulls_second(skb, n);
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn pulls_first(skb: *mut __sk_buff, n: i32) -> i32 {
    let r = pulls_data(skb);

    r.wrapping_add(pulls_second(skb, n))
}

// HAND: recursion_changes_pkt_data -- translate the C below (see the file comment)
//   SEC("?tc")
//   __description("recursive static subprogs, the one that is explored last changes packet data")
//   __arch_x86_64
//   __arch_arm64
//   __failure __msg("invalid mem access 'scalar'")
//   int recursion_changes_pkt_data(struct __sk_buff *skb)
//   {
//       char *p = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
//       int r;
//
//       if (p + 1 > end)
//           return 0;
//       r = pulls_second(skb, 1);
//       *p = 42;
//       r += pulls_first(skb, 0);
//       return r & 1;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn recursion_changes_pkt_data(skb: *mut __sk_buff) -> i32 {
    unsafe {
        let p = vload!((*skb).data) as usize as *mut u8;
        let end = vload!((*skb).data_end) as usize as *mut u8;

        if p.add(1) > end {
            return 0;
        }
        let mut r = pulls_second(skb, 1);
        *p = 42;
        r = r.wrapping_add(pulls_first(skb, 0));
        r & 1
    }
}

// HAND: too_many_ids_at_the_return -- translate the C below (see the file comment)
//   SEC("tc")
//   __description("subprog comes back with more ids than there is room for")
//   __failure __msg("too many ids")
//   __log_level(4)
//   int too_many_ids_at_the_return(void *ctx)
//   {
//       unsigned long flags;
//
//       saves_irq_flags_many_times();
//       bpf_local_irq_save(&flags);
//       bpf_local_irq_restore(&flags);
//       return 0;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn too_many_ids_at_the_return(_ctx: *mut c_void) -> i32 {
    // unsigned long flags;
    let mut flags = core::mem::MaybeUninit::<u64>::uninit();

    saves_irq_flags_many_times();
    unsafe {
        bpf_local_irq_save(flags.as_mut_ptr() as *mut c_void);
        bpf_local_irq_restore(flags.as_mut_ptr() as *mut c_void);
    }
    0
}
