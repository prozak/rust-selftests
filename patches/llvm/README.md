# LLVM patches

Patches that `scripts/build-llvm.sh` applies, in name order, to llvm-project
at the `LLVM_COMMIT` in that script before building the LLVM every
translation and every C object is compiled with (`LLVM_PREFIX`). When
upstream carries a patch, delete it here.

None today. The one this directory held until 2026-11-28 (an unused
`llvm.bpf.preserve.field.info` call crashed BPFAbstractMemberAccess, issues
#49 and #60) is in upstream main, which is what the script builds now.
