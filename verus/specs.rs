// Verus-only specifications shared by every Verus copy verus/<n>.rs
// (docs/verus-feasibility.md). Included with
// `#[cfg(verus_keep_ghost)] include!("specs.rs");`
// so the normal (plain rustc, BPF target) build never sees this file.
// Every item here is TRUSTED: Verus assumes it, it does not prove it.
// Helper specs say nothing about results (no `ensures`) unless stated.
verus! {

// BPF is a 64-bit target; without this Verus also considers 32-bit usize.
// (Checked by rustc at compile time, not assumed.)
global size_of usize == 8;

// core::ffi::c_void as an opaque type, so helper signatures can mention it.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExCVoid(core::ffi::c_void);

// Raw-pointer null tests (vstd has no spec for these).
pub assume_specification<T: core::marker::PointeeSized>[ <*mut T>::is_null ](p: *mut T) -> (r: bool)
    ensures r == (p@.addr == 0);
pub assume_specification<T: core::marker::PointeeSized>[ <*const T>::is_null ](p: *const T) -> (r: bool)
    ensures r == (p@.addr == 0);

// BPF helpers from bpf-rs-core (helpers.rs). No `ensures` = Verus knows
// nothing about the result except its type: a lookup may return null.
pub assume_specification<M, K>[ bpf_rs_core::helpers::bpf_map_lookup_elem::<M, K> ]
    (map: *const M, key: &K) -> *mut core::ffi::c_void;
pub assume_specification[ bpf_rs_core::helpers::bpf_get_current_pid_tgid ]() -> u64;

} // verus!

verus! {

// Raw-pointer arithmetic: address moves by count * size_of::<T>(). Rust's
// own precondition (stay inside one allocation) is not expressed here; the
// verified code states its packet bounds explicitly instead.
pub assume_specification<T>[ <*const T>::add ](p: *const T, count: usize) -> (r: *const T)
    ensures
        r@.addr == p@.addr + count * vstd::layout::size_of::<T>(),
        r@.provenance == p@.provenance,
        r@.metadata == p@.metadata;
pub assume_specification<T>[ <*mut T>::add ](p: *mut T, count: usize) -> (r: *mut T)
    ensures
        r@.addr == p@.addr + count * vstd::layout::size_of::<T>(),
        r@.provenance == p@.provenance,
        r@.metadata == p@.metadata;

// Taking a raw pointer to a local array (no claim about the result).
pub assume_specification<T>[ <[T]>::as_mut_ptr ](s: &mut [T]) -> *mut T;

pub assume_specification<C>[ bpf_rs_core::helpers::bpf_sysctl_get_name::<C> ]
    (ctx: *mut C, buf: *mut core::ffi::c_void, buf_len: u64, flags: u64) -> i64;
pub assume_specification<C>[ bpf_rs_core::helpers::bpf_sysctl_get_current_value::<C> ]
    (ctx: *mut C, buf: *mut core::ffi::c_void, buf_len: u64) -> i64;

} // verus!

verus! {

// Context structs from bpf-rs-core, opaque to Verus (only trusted accessors
// read their fields).
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSkBuff(bpf_rs_core::ctx::__sk_buff);

} // verus!
