// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/map_value_align.c, translated
// by hand; include!d by the generated progs/map_value_align.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

use bpf_rs_core::helpers::bpf_map_lookup_elem;

const XDP_PASS: i32 = 2;

// HAND: lookup -- translate the C below (see the file comment)
//   SEC("xdp")
//   int lookup(struct xdp_md *ctx)
//   {
//       struct lpm_key lkey = { .prefixlen = 32 };
//       __u32 key = 0;
//
//       lpm_addr = (unsigned long)bpf_map_lookup_elem(&lpm, &lkey);
//       hash_addr = (unsigned long)bpf_map_lookup_elem(&hash, &key);
//       devmap_addr = (unsigned long)bpf_map_lookup_elem(&devmap, &key);
//       return XDP_PASS;
//   }
#[link_section = "xdp"]
#[no_mangle]
extern "C" fn lookup(_ctx: *mut xdp_md) -> i32 {
    let lkey = lpm_key { prefixlen: 32, data: 0 };
    let key: u32 = 0;

    unsafe {
        lpm_addr = bpf_map_lookup_elem(&lpm, &lkey) as u64;
        hash_addr = bpf_map_lookup_elem(&hash, &key) as u64;
        devmap_addr = bpf_map_lookup_elem(&devmap, &key) as u64;
    }
    XDP_PASS
}
