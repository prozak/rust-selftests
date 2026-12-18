// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/patch_list.c, translated
// by hand; include!d by the generated progs/patch_list.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: poke_target -- translate the C below (see the file comment)
//   SEC("tc")
//   int poke_target(struct __sk_buff *skb)
//   {
//       return 7;
//   }
#[link_section = "tc"]
#[no_mangle]
extern "C" fn poke_target(_skb: *mut __sk_buff) -> i32 {
    7
}
