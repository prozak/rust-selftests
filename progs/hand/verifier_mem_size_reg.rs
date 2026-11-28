// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/verifier_mem_size_reg.c, translated
// by hand; include!d by the generated progs/verifier_mem_size_reg.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).

// HAND: dynptr_slice_null_buf_size_precise -- translate the C below (see the file comment)
//   /*
//    * The __szk size of a kfunc memory/size pair must be marked precise even when
//    * the nullable buffer is passed as NULL.
//    */
//   SEC("?tc")
//   __success __log_level(2)
//   __msg("mark_precise: frame0: regs=r4 stack= before")
//   int dynptr_slice_null_buf_size_precise(struct __sk_buff *skb)
//   {
//       struct bpf_dynptr dptr;
//       char *p;
//
//       bpf_dynptr_from_skb(skb, 0, &dptr);
//
//       p = bpf_dynptr_slice(&dptr, 0, NULL, 8);
//       if (p)
//           return p[0];
//       return 0;
//   }
// The __szk size of a kfunc memory/size pair must be marked precise even
// when the nullable buffer is passed as NULL.
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn dynptr_slice_null_buf_size_precise(skb: *mut __sk_buff) -> i32 {
    let mut dptr = core::mem::MaybeUninit::<[u64; 2]>::uninit();
    unsafe {
        bpf_dynptr_from_skb(skb as *mut c_void, 0, dptr.as_mut_ptr() as *mut c_void);
        let p = bpf_dynptr_slice(dptr.as_mut_ptr() as *mut c_void, 0, core::ptr::null_mut(), 8) as *mut i8;
        if !p.is_null() {
            return *p as i32;
        }
    }
    0
}

// HAND: dynptr_slice_two_sizes -- translate the C below (see the file comment)
//   /*
//    * A size that has to be a known constant is one of two constants, and a compiler makes one call
//    * of the two. The constants must not be joined on the way to the call.
//    */
//   SEC("?tc")
//   __description("one of two constants: __szk, the header of IPv4 or of IPv6")
//   __success
//   int dynptr_slice_two_sizes(struct __sk_buff *skb)
//   {
//       char buf[sizeof(struct ipv6hdr)];
//       __u32 sz = sizeof(struct iphdr);
//       struct bpf_dynptr dptr;
//       __u8 *p;
//
//       bpf_dynptr_from_skb(skb, 0, &dptr);
//
//       if (skb->protocol != bpf_htons(0x0800))
//           sz = sizeof(struct ipv6hdr);
//       p = bpf_dynptr_slice(&dptr, 14, buf, sz);
//       if (p)
//           return p[0] >> 4;
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn dynptr_slice_two_sizes(skb: *mut __sk_buff) -> i32 {
    // sizeof(struct ipv6hdr) = 40, sizeof(struct iphdr) = 20
    let mut buf = core::mem::MaybeUninit::<[u8; 40]>::uninit();
    let mut sz: u64 = 20;
    let mut dptr = core::mem::MaybeUninit::<[u64; 2]>::uninit();
    unsafe {
        bpf_dynptr_from_skb(skb as *mut c_void, 0, dptr.as_mut_ptr() as *mut c_void);

        // bpf_htons(0x0800)
        if (*skb).protocol != 0x0008 {
            sz = 40;
        }
        let p = bpf_dynptr_slice(dptr.as_mut_ptr() as *mut c_void, 14, buf.as_mut_ptr() as *mut c_void, sz) as *mut u8;
        if !p.is_null() {
            return (*p >> 4) as i32;
        }
    }
    0
}

// HAND: ringbuf_reserve_two_sizes -- translate the C below (see the file comment)
//   SEC("?tc")
//   __description("one of two constants: the size of bpf_ringbuf_reserve()")
//   __success
//   int ringbuf_reserve_two_sizes(struct __sk_buff *skb)
//   {
//       __u32 sz = 8;
//       char *p;
//
//       if (skb->len > 100)
//           sz = 16;
//       p = bpf_ringbuf_reserve(&ringbuf, sz, 0);
//       if (!p)
//           return 0;
//       p[7] = 1;
//       bpf_ringbuf_discard(p, 0);
//       return 0;
//   }
#[link_section = "?tc"]
#[no_mangle]
extern "C" fn ringbuf_reserve_two_sizes(skb: *mut __sk_buff) -> i32 {
    let mut sz: u64 = 8;

    if unsafe { (*skb).len } > 100 {
        sz = 16;
    }
    let p = bpf_rs_core::helpers::bpf_ringbuf_reserve(&ringbuf, sz, 0) as *mut u8;
    if p.is_null() {
        return 0;
    }
    unsafe { *p.add(7) = 1 };
    bpf_rs_core::helpers::bpf_ringbuf_discard(p as *mut c_void, 0);
    0
}
