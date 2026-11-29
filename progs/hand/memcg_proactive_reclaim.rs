// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/memcg_proactive_reclaim.c, translated
// by hand; include!d by the generated progs/memcg_proactive_reclaim.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: memcg_proactive_reclaim -- translate the C below (see the file comment)
//   SEC("syscall")
//   int memcg_proactive_reclaim(struct reclaim_args *ctx)
//   {
//       struct mem_cgroup *memcg;
//       struct cgroup *cgrp;
//
//       cgrp = bpf_cgroup_from_id(ctx->cgroup_id);
//       if (!cgrp)
//           return 0;
//
//       memcg = bpf_get_mem_cgroup(&cgrp->self);
//       if (memcg) {
//           reclaimed = bpf_proactive_reclaim(memcg, ctx->size, -1);
//           bpf_put_mem_cgroup(memcg);
//       }
//       bpf_cgroup_release(cgrp);
//
//       return 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn memcg_proactive_reclaim(ctx: *mut reclaim_args) -> i32 {
    unsafe {
        let cgrp = bpf_cgroup_from_id((*ctx).cgroup_id);
        if cgrp.is_null() {
            return 0;
        }

        // &cgrp->self: `self` is the first member of struct cgroup, and a
        // Rust field cannot have that name, so there is no CO-RE view to
        // take the address through. The cgroup pointer itself is passed:
        // offset 0, where the C's relocated offset of `self` is 0 as well.
        let memcg = bpf_get_mem_cgroup(cgrp);
        if !memcg.is_null() {
            reclaimed = bpf_proactive_reclaim(memcg, (*ctx).size, -1);
            bpf_put_mem_cgroup(memcg);
        }
        bpf_cgroup_release(cgrp);
    }
    0
}
