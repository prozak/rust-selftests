// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/cgroup_skb_egress_ret.c, translated
// by hand; include!d by the generated progs/cgroup_skb_egress_ret.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::vload;

// HAND: one_or_two -- translate the C below (see the file comment)
//   /* Only a prog at egress returns 2. At exit the verifier has 1 and 2 in one state. */
//   SEC("cgroup_skb/egress")
//   int one_or_two(struct __sk_buff *skb)
//   {
//       return skb->len > 100 ? 2 : 1;
//   }
#[link_section = "cgroup_skb/egress"]
#[no_mangle]
extern "C" fn one_or_two(skb: *mut __sk_buff) -> i32 {
    if unsafe { vload!((*skb).len) } > 100 {
        2
    } else {
        1
    }
}
