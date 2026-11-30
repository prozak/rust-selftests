// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_mptcp_subflow.c, translated
// by hand; include!d by the generated progs/plain_c_mptcp_subflow.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// The bodies are the twin's (progs/mptcp_subflow.rs): type casts and every
// kernel field use CO-RE, no kernel BTF IDs or layout offsets are pinned.
// The two list walks are the plain C's list_for_each_entry(), which has no
// cond_break: the twin's can_loop (may_goto) guard is gone and nothing else
// bounds them.
// BTF_TYPE_ID: tid_mptcp_sock struct mptcp_sock
// BTF_TYPE_ID: tid_subflow struct mptcp_subflow_context
// BTF_TYPE_ID: tid_icsk struct inet_connection_sock

use bpf_rs_core::helpers::bpf_get_current_pid_tgid;
use btf_macros::btf;

extern "C" {
    fn tid_mptcp_sock() -> u64;
    fn tid_subflow() -> u64;
    fn tid_icsk() -> u64;
}

const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;
const SOL_TCP: i32 = 6;
const TCP_CONGESTION: i32 = 13;
const TCP_CA_NAME_MAX: usize = 16;
const IPPROTO_MPTCP: u32 = 262;

/// UAPI struct bpf_sock (linux/bpf.h), through `protocol` only.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct bpf_sock {
    pub bound_dev_if: u32,
    pub family: u32,
    pub r#type: u32,
    pub protocol: u32,
}

#[btf]
struct mptcp_pm_data {
    extra_subflows: u8,
}

// CO-RE byte_offset matching requires kind-compatible local/target field
// types (STRUCT vs STRUCT), so this can't be a bare `[u8; 16]` even though
// only its address is ever taken -- an ARRAY-kind local field fails to
// match the target's `struct list_head conn_list;` (STRUCT kind).
#[btf]
struct list_head {
    next: *mut list_head,
}

#[btf]
struct mptcp_sock {
    pm: mptcp_pm_data,
    conn_list: list_head,
}

#[btf]
struct mptcp_subflow_context {
    node: list_head,
    tcp_sock: *mut sock,
}

#[btf]
struct sock {
    sk_mark: u32,
}

#[btf]
struct inet_connection_sock {
    icsk_ca_ops: *const tcp_congestion_ops,
}

#[btf]
struct tcp_congestion_ops {
    name: [u8; TCP_CA_NAME_MAX],
}

// /* list helpers from include/linux/list.h */
// static inline int list_is_head(const struct list_head *list,
//                    const struct list_head *head)
// {
//     return list == head;
// }
//
// #define list_entry(ptr, type, member)
//     container_of(ptr, type, member)
//
// #define list_first_entry(ptr, type, member)
//     list_entry((ptr)->next, type, member)
//
// #define list_next_entry(pos, member)
//     list_entry((pos)->member.next, typeof(*(pos)), member)
//
// #define list_entry_is_head(pos, head, member)
//     list_is_head(&pos->member, (head))
//
// #define list_for_each_entry(pos, head, member)
//     for (pos = list_first_entry(head, typeof(*pos), member);
//          !list_entry_is_head(pos, head, member);
//          pos = list_next_entry(pos, member))
//
// /* mptcp helpers from protocol.h */
// #define mptcp_for_each_subflow(__msk, __subflow)
//     list_for_each_entry(__subflow, &((__msk)->conn_list), node)
//
// static struct sock *
// mptcp_subflow_tcp_sock(const struct mptcp_subflow_context *subflow)
// {
//     return subflow->tcp_sock;
// }
//
// As in the twin, list_entry() is container_of(ptr, struct
// mptcp_subflow_context, node), with the CO-RE offset of `node` taken without
// dereferencing the temporary view. The result is the C's un-cast `subflow`:
// the walks read `subflow->node.next` through it, not through a bpf_core_cast
// result.
#[inline(always)]
unsafe fn list_entry(node: *const list_head) -> *const mptcp_subflow_context {
    let view = &*(node as *const mptcp_subflow_context);
    let offset = view.node().field.as_ptr() as usize - node as usize;
    (node as *const u8).wrapping_sub(offset).cast()
}

// bpf_core_cast(subflow, struct mptcp_subflow_context)
#[inline(always)]
unsafe fn core_cast_subflow(subflow: *const mptcp_subflow_context) -> *const mptcp_subflow_context {
    bpf_rdonly_cast(subflow as *mut c_void, tid_subflow() as u32).cast()
}

// static int _check_getsockopt_subflow_mark(struct mptcp_sock *msk, struct bpf_sockopt *ctx)
// {
//     struct mptcp_subflow_context *subflow;
//     int i = 0;
//
//     mptcp_for_each_subflow(msk, subflow) {
//         struct sock *ssk;
//
//         ssk = mptcp_subflow_tcp_sock(bpf_core_cast(subflow,
//                                struct mptcp_subflow_context));
//
//         if (ssk->sk_mark != ++i) {
//             ctx->retval = -2;
//             break;
//         }
//     }
//
//     return 1;
// }
#[inline(always)]
fn check_getsockopt_subflow_mark(msk: &mptcp_sock, ctx: &mut bpf_sockopt) -> i32 {
    let head = msk.conn_list().field.as_ptr();
    // mptcp_for_each_subflow(): list_first_entry(), then while
    // !list_entry_is_head(), list_next_entry().
    let mut subflow = unsafe { &*list_entry(*(*head).next().as_ptr()) };
    let mut i: i32 = 0;
    while subflow.node().field.as_ptr() != head {
        let ssk = unsafe { &**(*core_cast_subflow(subflow)).tcp_sock().as_ptr() };
        i = i.wrapping_add(1);
        if unsafe { *ssk.sk_mark().as_ptr() } != i as u32 {
            ctx.retval = -2;
            break;
        }
        subflow = unsafe { &*list_entry(*subflow.node().next().as_ptr()) };
    }
    1
}

// static int _check_getsockopt_subflow_cc(struct mptcp_sock *msk, struct bpf_sockopt *ctx)
// {
//     struct mptcp_subflow_context *subflow;
//
//     mptcp_for_each_subflow(msk, subflow) {
//         struct inet_connection_sock *icsk;
//         struct sock *ssk;
//
//         ssk = mptcp_subflow_tcp_sock(bpf_core_cast(subflow,
//                                struct mptcp_subflow_context));
//         icsk = bpf_core_cast(ssk, struct inet_connection_sock);
//
//         if (ssk->sk_mark == 2 &&
//             __builtin_memcmp(icsk->icsk_ca_ops->name, cc, TCP_CA_NAME_MAX)) {
//             ctx->retval = -2;
//             break;
//         }
//     }
//
//     return 1;
// }
#[inline(always)]
fn check_getsockopt_subflow_cc(msk: &mptcp_sock, ctx: &mut bpf_sockopt) -> i32 {
    let head = msk.conn_list().field.as_ptr();
    let mut subflow = unsafe { &*list_entry(*(*head).next().as_ptr()) };
    while subflow.node().field.as_ptr() != head {
        let ssk = unsafe { &**(*core_cast_subflow(subflow)).tcp_sock().as_ptr() };
        let icsk = unsafe { &*(bpf_rdonly_cast(ssk as *const sock as *mut c_void,
                                            tid_icsk() as u32) as *const inet_connection_sock) };
        if unsafe { *ssk.sk_mark().as_ptr() } == 2 {
            // __builtin_memcmp(icsk->icsk_ca_ops->name, cc, TCP_CA_NAME_MAX)
            let ops = unsafe { &**icsk.icsk_ca_ops().as_ptr() };
            let name = ops.name().as_ptr().cast::<u8>();
            let mut j = 0;
            while j < TCP_CA_NAME_MAX {
                if unsafe { *name.add(j) != cc[j] as u8 } {
                    ctx.retval = -2;
                    return 1;
                }
                j += 1;
            }
        }
        subflow = unsafe { &*list_entry(*subflow.node().next().as_ptr()) };
    }
    1
}

// HAND: _getsockopt_subflow -- translate the C below (see the file comment)
//   SEC("cgroup/getsockopt")
//   __success
//   int _getsockopt_subflow(struct bpf_sockopt *ctx)
//   {
//       struct bpf_sock *sk = ctx->sk;
//       struct mptcp_sock *msk;
//
//       if (bpf_get_current_pid_tgid() >> 32 != pid)
//           return 1;
//
//       if (!sk || sk->protocol != IPPROTO_MPTCP ||
//           (!(ctx->level == SOL_SOCKET && ctx->optname == SO_MARK) &&
//            !(ctx->level == SOL_TCP && ctx->optname == TCP_CONGESTION)))
//           return 1;
//
//       msk = bpf_core_cast(sk, struct mptcp_sock);
//       if (msk->pm.extra_subflows != 1) {
//           ctx->retval = -1;
//           return 1;
//       }
//
//       if (ctx->optname == SO_MARK)
//           return _check_getsockopt_subflow_mark(msk, ctx);
//       return _check_getsockopt_subflow_cc(msk, ctx);
//   }
#[link_section = "cgroup/getsockopt"]
#[no_mangle]
extern "C" fn _getsockopt_subflow(ctx: *mut bpf_sockopt) -> i32 {
    let c = unsafe { &mut *ctx };

    if (bpf_get_current_pid_tgid() >> 32) != unsafe { pid } as i64 as u64 {
        return 1;
    }

    let sk_ptr = unsafe { c.__anon0.sk } as *const bpf_sock;
    if sk_ptr.is_null() {
        return 1;
    }
    let sk = unsafe { &*sk_ptr };

    let is_mark_opt = c.level == SOL_SOCKET && c.optname == SO_MARK;
    let is_cc_opt = c.level == SOL_TCP && c.optname == TCP_CONGESTION;
    if sk.protocol != IPPROTO_MPTCP || (!is_mark_opt && !is_cc_opt) {
        return 1;
    }

    // msk = bpf_core_cast(sk, struct mptcp_sock), dereferenced unchecked as
    // in the C.
    let msk = unsafe {
        &*(bpf_rdonly_cast(c.__anon0.sk, tid_mptcp_sock() as u32) as *const mptcp_sock)
    };

    let extra_subflows = *msk.pm().extra_subflows().get().unwrap();
    if extra_subflows != 1 {
        c.retval = -1;
        return 1;
    }

    if c.optname == SO_MARK {
        check_getsockopt_subflow_mark(msk, c)
    } else {
        check_getsockopt_subflow_cc(msk, c)
    }
}
