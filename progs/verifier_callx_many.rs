// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_callx_many.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_callx_many` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: many000 many001 many002 many003 many004 many005 many006 many007 many008 many009 many010 many011 many012 many013 many014 many015 many016 many017 many018 many019 many020 many021 many022 many023 many024 many025 many026 many027 many028 many029 many030 many031 many032 many033 many034 many035 many036 many037 many038 many039 many040 many041 many042 many043 many044 many045 many046 many047 many048 many049 many050 many051 many052 many053 many054 many055 many056 many057 many058 many059 many060 many061 many062 many063 many064 many065 many066 many067 many068 many069 many070 many071 many072 many073 many074 many075 many076 many077 many078 many079 many080 many081 many082 many083 many084 many085 many086 many087 many088 many089 many090 many091 many092 many093 many094 many095 many096 many097 many098 many099 many100 many101 many102 many103 many104 many105 many106 many107 many108 many109 many110 many111 many112 many113 many114 many115 many116 many117 many118 many119 many120 many121 many122 many123 many124 many125 many126 many127 many128 many129 many130 many131 many132 many133 many134 many135 many136 many137 many138 many139 many140 many141 many142 many143 many144 many145 many146 many147 many148 many149 many150 many151 many152 many153 many154 many155 many156 many157 many158 many159 many160 many161 many162 many163 many164 many165 many166 many167 many168 many169 many170 many171 many172 many173 many174 many175 many176 many177 many178 many179 many180 many181 many182 many183 many184 many185 many186 many187 many188 many189 many190 many191 many192 many193 many194 many195 many196 many197 many198 many199 many200 many201 many202 many203 many204 many205 many206 many207 many208 many209 many210 many211 many212 many213 many214 many215 many216 many217 many218 many219 many220 many221 many222 many223 many224 many225 many226 many227 many228 many229 many230 many231 many232 many233 many234 many235 many236 many237 many238 many239 many240 many241 many242 many243 many244 many245 many246 many247 many248 many249 many250 many251 many252 many253 many254 many255 many256 many257 many258 many259 many260 many261 many262 many263 many264 many265 many266 many267 many268 many269 many270 many271 many272 many273 many274 many275 many276 many277 many278 many279 many280 many281 many282 many283 many284 many285 many286 many287 many288 many289 many290 many291 many292 many293 many294 many295 many296 many297 many298 many299 many300 many301 many302 many303 many304 many305 many306 many307 many308 many309 many310 many311 many312 many313 many314 many315 many316 many317 many318 many319 many320 many321 many322 many323 many324 many325 many326 many327 many328 many329 many330 many331 many332 many333 many334 many335 many336 many337 many338 many339 many340 many341 many342 many343 many344 many345 many346 many347 many348 many349 many350 many351 many352 many353 many354 many355 many356 many357 many358 many359 many360 many361 many362 many363 many364 many365 many366 many367 many368 many369 many370 many371 many372 many373 many374 many375 many376 many377 many378 many379 many380 many381 many382 many383 many384 many385 many386 many387 many388 many389 many390 many391 many392 many393 many394 many395 many396 many397 many398 many399 callx_rodata_4400_sets callx_rodata_5000_pointers callx_rodata_5000_pointers_and_data callx_rodata_400_functions

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    callx_rodata_4400_sets:
        __success,
        __retval("11");
    callx_rodata_5000_pointers:
        __success,
        __retval("11");
    callx_rodata_5000_pointers_and_data:
        __failure,
        __msg("overlaps with a pointer to a function");
    callx_rodata_400_functions:
        __success,
        __retval("11");
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many000
extern "C" fn many000() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many001
extern "C" fn many001() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many002
extern "C" fn many002() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many003
extern "C" fn many003() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many004
extern "C" fn many004() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many005
extern "C" fn many005() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many006
extern "C" fn many006() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many007
extern "C" fn many007() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many008
extern "C" fn many008() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many009
extern "C" fn many009() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many010
extern "C" fn many010() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many011
extern "C" fn many011() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many012
extern "C" fn many012() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many013
extern "C" fn many013() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many014
extern "C" fn many014() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many015
extern "C" fn many015() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many016
extern "C" fn many016() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many017
extern "C" fn many017() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many018
extern "C" fn many018() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many019
extern "C" fn many019() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many020
extern "C" fn many020() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many021
extern "C" fn many021() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many022
extern "C" fn many022() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many023
extern "C" fn many023() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many024
extern "C" fn many024() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many025
extern "C" fn many025() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many026
extern "C" fn many026() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many027
extern "C" fn many027() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many028
extern "C" fn many028() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many029
extern "C" fn many029() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many030
extern "C" fn many030() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many031
extern "C" fn many031() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many032
extern "C" fn many032() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many033
extern "C" fn many033() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many034
extern "C" fn many034() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many035
extern "C" fn many035() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many036
extern "C" fn many036() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many037
extern "C" fn many037() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many038
extern "C" fn many038() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many039
extern "C" fn many039() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many040
extern "C" fn many040() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many041
extern "C" fn many041() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many042
extern "C" fn many042() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many043
extern "C" fn many043() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many044
extern "C" fn many044() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many045
extern "C" fn many045() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many046
extern "C" fn many046() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many047
extern "C" fn many047() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many048
extern "C" fn many048() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many049
extern "C" fn many049() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many050
extern "C" fn many050() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many051
extern "C" fn many051() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many052
extern "C" fn many052() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many053
extern "C" fn many053() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many054
extern "C" fn many054() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many055
extern "C" fn many055() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many056
extern "C" fn many056() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many057
extern "C" fn many057() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many058
extern "C" fn many058() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many059
extern "C" fn many059() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many060
extern "C" fn many060() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many061
extern "C" fn many061() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many062
extern "C" fn many062() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many063
extern "C" fn many063() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many064
extern "C" fn many064() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many065
extern "C" fn many065() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many066
extern "C" fn many066() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many067
extern "C" fn many067() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many068
extern "C" fn many068() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many069
extern "C" fn many069() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many070
extern "C" fn many070() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many071
extern "C" fn many071() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many072
extern "C" fn many072() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many073
extern "C" fn many073() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many074
extern "C" fn many074() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many075
extern "C" fn many075() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many076
extern "C" fn many076() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many077
extern "C" fn many077() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many078
extern "C" fn many078() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many079
extern "C" fn many079() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many080
extern "C" fn many080() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many081
extern "C" fn many081() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many082
extern "C" fn many082() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many083
extern "C" fn many083() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many084
extern "C" fn many084() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many085
extern "C" fn many085() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many086
extern "C" fn many086() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many087
extern "C" fn many087() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many088
extern "C" fn many088() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many089
extern "C" fn many089() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many090
extern "C" fn many090() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many091
extern "C" fn many091() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many092
extern "C" fn many092() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many093
extern "C" fn many093() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many094
extern "C" fn many094() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many095
extern "C" fn many095() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many096
extern "C" fn many096() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many097
extern "C" fn many097() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many098
extern "C" fn many098() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many099
extern "C" fn many099() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many100
extern "C" fn many100() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many101
extern "C" fn many101() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many102
extern "C" fn many102() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many103
extern "C" fn many103() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many104
extern "C" fn many104() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many105
extern "C" fn many105() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many106
extern "C" fn many106() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many107
extern "C" fn many107() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many108
extern "C" fn many108() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many109
extern "C" fn many109() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many110
extern "C" fn many110() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many111
extern "C" fn many111() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many112
extern "C" fn many112() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many113
extern "C" fn many113() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many114
extern "C" fn many114() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many115
extern "C" fn many115() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many116
extern "C" fn many116() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many117
extern "C" fn many117() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many118
extern "C" fn many118() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many119
extern "C" fn many119() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many120
extern "C" fn many120() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many121
extern "C" fn many121() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many122
extern "C" fn many122() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many123
extern "C" fn many123() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many124
extern "C" fn many124() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many125
extern "C" fn many125() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many126
extern "C" fn many126() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many127
extern "C" fn many127() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many128
extern "C" fn many128() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many129
extern "C" fn many129() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many130
extern "C" fn many130() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many131
extern "C" fn many131() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many132
extern "C" fn many132() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many133
extern "C" fn many133() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many134
extern "C" fn many134() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many135
extern "C" fn many135() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many136
extern "C" fn many136() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many137
extern "C" fn many137() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many138
extern "C" fn many138() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many139
extern "C" fn many139() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many140
extern "C" fn many140() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many141
extern "C" fn many141() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many142
extern "C" fn many142() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many143
extern "C" fn many143() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many144
extern "C" fn many144() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many145
extern "C" fn many145() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many146
extern "C" fn many146() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many147
extern "C" fn many147() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many148
extern "C" fn many148() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many149
extern "C" fn many149() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many150
extern "C" fn many150() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many151
extern "C" fn many151() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many152
extern "C" fn many152() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many153
extern "C" fn many153() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many154
extern "C" fn many154() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many155
extern "C" fn many155() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many156
extern "C" fn many156() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many157
extern "C" fn many157() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many158
extern "C" fn many158() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many159
extern "C" fn many159() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many160
extern "C" fn many160() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many161
extern "C" fn many161() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many162
extern "C" fn many162() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many163
extern "C" fn many163() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many164
extern "C" fn many164() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many165
extern "C" fn many165() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many166
extern "C" fn many166() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many167
extern "C" fn many167() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many168
extern "C" fn many168() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many169
extern "C" fn many169() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many170
extern "C" fn many170() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many171
extern "C" fn many171() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many172
extern "C" fn many172() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many173
extern "C" fn many173() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many174
extern "C" fn many174() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many175
extern "C" fn many175() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many176
extern "C" fn many176() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many177
extern "C" fn many177() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many178
extern "C" fn many178() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many179
extern "C" fn many179() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many180
extern "C" fn many180() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many181
extern "C" fn many181() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many182
extern "C" fn many182() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many183
extern "C" fn many183() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many184
extern "C" fn many184() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many185
extern "C" fn many185() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many186
extern "C" fn many186() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many187
extern "C" fn many187() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many188
extern "C" fn many188() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many189
extern "C" fn many189() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many190
extern "C" fn many190() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many191
extern "C" fn many191() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many192
extern "C" fn many192() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many193
extern "C" fn many193() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many194
extern "C" fn many194() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many195
extern "C" fn many195() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many196
extern "C" fn many196() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many197
extern "C" fn many197() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many198
extern "C" fn many198() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many199
extern "C" fn many199() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many200
extern "C" fn many200() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many201
extern "C" fn many201() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many202
extern "C" fn many202() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many203
extern "C" fn many203() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many204
extern "C" fn many204() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many205
extern "C" fn many205() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many206
extern "C" fn many206() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many207
extern "C" fn many207() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many208
extern "C" fn many208() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many209
extern "C" fn many209() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many210
extern "C" fn many210() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many211
extern "C" fn many211() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many212
extern "C" fn many212() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many213
extern "C" fn many213() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many214
extern "C" fn many214() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many215
extern "C" fn many215() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many216
extern "C" fn many216() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many217
extern "C" fn many217() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many218
extern "C" fn many218() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many219
extern "C" fn many219() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many220
extern "C" fn many220() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many221
extern "C" fn many221() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many222
extern "C" fn many222() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many223
extern "C" fn many223() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many224
extern "C" fn many224() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many225
extern "C" fn many225() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many226
extern "C" fn many226() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many227
extern "C" fn many227() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many228
extern "C" fn many228() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many229
extern "C" fn many229() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many230
extern "C" fn many230() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many231
extern "C" fn many231() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many232
extern "C" fn many232() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many233
extern "C" fn many233() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many234
extern "C" fn many234() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many235
extern "C" fn many235() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many236
extern "C" fn many236() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many237
extern "C" fn many237() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many238
extern "C" fn many238() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many239
extern "C" fn many239() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many240
extern "C" fn many240() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many241
extern "C" fn many241() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many242
extern "C" fn many242() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many243
extern "C" fn many243() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many244
extern "C" fn many244() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many245
extern "C" fn many245() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many246
extern "C" fn many246() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many247
extern "C" fn many247() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many248
extern "C" fn many248() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many249
extern "C" fn many249() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many250
extern "C" fn many250() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many251
extern "C" fn many251() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many252
extern "C" fn many252() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many253
extern "C" fn many253() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many254
extern "C" fn many254() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many255
extern "C" fn many255() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many256
extern "C" fn many256() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many257
extern "C" fn many257() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many258
extern "C" fn many258() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many259
extern "C" fn many259() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many260
extern "C" fn many260() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many261
extern "C" fn many261() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many262
extern "C" fn many262() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many263
extern "C" fn many263() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many264
extern "C" fn many264() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many265
extern "C" fn many265() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many266
extern "C" fn many266() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many267
extern "C" fn many267() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many268
extern "C" fn many268() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many269
extern "C" fn many269() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many270
extern "C" fn many270() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many271
extern "C" fn many271() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many272
extern "C" fn many272() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many273
extern "C" fn many273() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many274
extern "C" fn many274() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many275
extern "C" fn many275() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many276
extern "C" fn many276() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many277
extern "C" fn many277() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many278
extern "C" fn many278() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many279
extern "C" fn many279() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many280
extern "C" fn many280() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many281
extern "C" fn many281() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many282
extern "C" fn many282() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many283
extern "C" fn many283() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many284
extern "C" fn many284() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many285
extern "C" fn many285() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many286
extern "C" fn many286() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many287
extern "C" fn many287() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many288
extern "C" fn many288() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many289
extern "C" fn many289() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many290
extern "C" fn many290() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many291
extern "C" fn many291() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many292
extern "C" fn many292() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many293
extern "C" fn many293() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many294
extern "C" fn many294() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many295
extern "C" fn many295() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many296
extern "C" fn many296() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many297
extern "C" fn many297() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many298
extern "C" fn many298() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many299
extern "C" fn many299() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many300
extern "C" fn many300() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many301
extern "C" fn many301() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many302
extern "C" fn many302() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many303
extern "C" fn many303() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many304
extern "C" fn many304() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many305
extern "C" fn many305() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many306
extern "C" fn many306() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many307
extern "C" fn many307() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many308
extern "C" fn many308() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many309
extern "C" fn many309() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many310
extern "C" fn many310() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many311
extern "C" fn many311() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many312
extern "C" fn many312() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many313
extern "C" fn many313() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many314
extern "C" fn many314() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many315
extern "C" fn many315() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many316
extern "C" fn many316() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many317
extern "C" fn many317() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many318
extern "C" fn many318() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many319
extern "C" fn many319() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many320
extern "C" fn many320() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many321
extern "C" fn many321() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many322
extern "C" fn many322() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many323
extern "C" fn many323() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many324
extern "C" fn many324() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many325
extern "C" fn many325() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many326
extern "C" fn many326() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many327
extern "C" fn many327() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many328
extern "C" fn many328() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many329
extern "C" fn many329() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many330
extern "C" fn many330() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many331
extern "C" fn many331() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many332
extern "C" fn many332() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many333
extern "C" fn many333() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many334
extern "C" fn many334() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many335
extern "C" fn many335() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many336
extern "C" fn many336() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many337
extern "C" fn many337() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many338
extern "C" fn many338() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many339
extern "C" fn many339() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many340
extern "C" fn many340() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many341
extern "C" fn many341() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many342
extern "C" fn many342() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many343
extern "C" fn many343() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many344
extern "C" fn many344() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many345
extern "C" fn many345() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many346
extern "C" fn many346() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many347
extern "C" fn many347() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many348
extern "C" fn many348() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many349
extern "C" fn many349() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many350
extern "C" fn many350() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many351
extern "C" fn many351() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many352
extern "C" fn many352() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many353
extern "C" fn many353() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many354
extern "C" fn many354() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many355
extern "C" fn many355() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many356
extern "C" fn many356() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many357
extern "C" fn many357() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many358
extern "C" fn many358() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many359
extern "C" fn many359() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many360
extern "C" fn many360() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many361
extern "C" fn many361() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many362
extern "C" fn many362() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many363
extern "C" fn many363() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many364
extern "C" fn many364() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many365
extern "C" fn many365() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many366
extern "C" fn many366() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many367
extern "C" fn many367() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many368
extern "C" fn many368() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many369
extern "C" fn many369() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many370
extern "C" fn many370() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many371
extern "C" fn many371() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many372
extern "C" fn many372() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many373
extern "C" fn many373() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many374
extern "C" fn many374() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many375
extern "C" fn many375() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many376
extern "C" fn many376() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many377
extern "C" fn many377() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many378
extern "C" fn many378() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many379
extern "C" fn many379() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many380
extern "C" fn many380() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many381
extern "C" fn many381() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many382
extern "C" fn many382() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many383
extern "C" fn many383() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many384
extern "C" fn many384() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many385
extern "C" fn many385() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many386
extern "C" fn many386() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many387
extern "C" fn many387() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many388
extern "C" fn many388() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many389
extern "C" fn many389() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many390
extern "C" fn many390() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many391
extern "C" fn many391() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many392
extern "C" fn many392() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many393
extern "C" fn many393() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many394
extern "C" fn many394() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many395
extern "C" fn many395() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many396
extern "C" fn many396() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many397
extern "C" fn many397() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many398
extern "C" fn many398() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: many399
extern "C" fn many399() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_rodata_4400_sets
extern "C" fn callx_rodata_4400_sets() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "twice_0:",
            ".quad {many000};",
            ".quad {many001};",
            ".quad {many002};",
            ".quad {many003};",
            ".quad {many004};",
            ".quad {many005};",
            ".quad {many006};",
            ".quad {many007};",
            ".quad {many008};",
            ".quad {many009};",
            ".quad {many010};",
            ".quad {many011};",
            ".quad {many012};",
            ".quad {many013};",
            ".quad {many014};",
            ".quad {many015};",
            ".quad {many016};",
            ".quad {many017};",
            ".quad {many018};",
            ".quad {many019};",
            ".quad {many020};",
            ".quad {many021};",
            ".quad {many022};",
            ".quad {many023};",
            ".quad {many024};",
            ".quad {many025};",
            ".quad {many026};",
            ".quad {many027};",
            ".quad {many028};",
            ".quad {many029};",
            ".quad {many030};",
            ".quad {many031};",
            ".quad {many032};",
            ".quad {many033};",
            ".quad {many034};",
            ".quad {many035};",
            ".quad {many036};",
            ".quad {many037};",
            ".quad {many038};",
            ".quad {many039};",
            ".quad {many040};",
            ".quad {many041};",
            ".quad {many042};",
            ".quad {many043};",
            ".quad {many044};",
            ".quad {many045};",
            ".quad {many046};",
            ".quad {many047};",
            ".quad {many048};",
            ".quad {many049};",
            ".quad {many050};",
            ".quad {many051};",
            ".quad {many052};",
            ".quad {many053};",
            ".quad {many054};",
            ".quad {many055};",
            ".quad {many056};",
            ".quad {many057};",
            ".quad {many058};",
            ".quad {many059};",
            ".quad {many060};",
            ".quad {many061};",
            ".quad {many062};",
            ".quad {many063};",
            ".quad {many064};",
            ".quad {many065};",
            ".quad {many066};",
            ".quad {many067};",
            ".quad {many068};",
            ".quad {many069};",
            ".quad {many070};",
            ".quad {many071};",
            ".quad {many072};",
            ".quad {many073};",
            ".quad {many074};",
            ".quad {many075};",
            ".quad {many076};",
            ".quad {many077};",
            ".quad {many078};",
            ".quad {many079};",
            ".quad {many080};",
            ".quad {many081};",
            ".quad {many082};",
            ".quad {many083};",
            ".quad {many084};",
            ".quad {many085};",
            ".quad {many086};",
            ".quad {many087};",
            ".quad {many088};",
            ".quad {many089};",
            ".quad {many090};",
            ".quad {many091};",
            ".quad {many092};",
            ".quad {many093};",
            ".quad {many094};",
            ".quad {many095};",
            ".quad {many096};",
            ".quad {many097};",
            ".quad {many098};",
            ".quad {many099};",
            ".quad {many100};",
            ".quad {many101};",
            ".quad {many102};",
            ".quad {many103};",
            ".quad {many104};",
            ".quad {many105};",
            ".quad {many106};",
            ".quad {many107};",
            ".quad {many108};",
            ".quad {many109};",
            ".quad {many110};",
            ".quad {many111};",
            ".quad {many112};",
            ".quad {many113};",
            ".quad {many114};",
            ".quad {many115};",
            ".quad {many116};",
            ".quad {many117};",
            ".quad {many118};",
            ".quad {many119};",
            ".quad {many120};",
            ".quad {many121};",
            ".quad {many122};",
            ".quad {many123};",
            ".quad {many124};",
            ".quad {many125};",
            ".quad {many126};",
            ".quad {many127};",
            ".quad {many128};",
            ".quad {many129};",
            ".quad {many130};",
            ".quad {many131};",
            ".quad {many132};",
            ".quad {many133};",
            ".quad {many134};",
            ".quad {many135};",
            ".quad {many136};",
            ".quad {many137};",
            ".quad {many138};",
            ".quad {many139};",
            ".quad {many140};",
            ".quad {many141};",
            ".quad {many142};",
            ".quad {many143};",
            ".quad {many144};",
            ".quad {many145};",
            ".quad {many146};",
            ".quad {many147};",
            ".quad {many148};",
            ".quad {many149};",
            ".quad {many150};",
            ".quad {many151};",
            ".quad {many152};",
            ".quad {many153};",
            ".quad {many154};",
            ".quad {many155};",
            ".quad {many156};",
            ".quad {many157};",
            ".quad {many158};",
            ".quad {many159};",
            ".quad {many160};",
            ".quad {many161};",
            ".quad {many162};",
            ".quad {many163};",
            ".quad {many164};",
            ".quad {many165};",
            ".quad {many166};",
            ".quad {many167};",
            ".quad {many168};",
            ".quad {many169};",
            ".quad {many170};",
            ".quad {many171};",
            ".quad {many172};",
            ".quad {many173};",
            ".quad {many174};",
            ".quad {many175};",
            ".quad {many176};",
            ".quad {many177};",
            ".quad {many178};",
            ".quad {many179};",
            ".quad {many180};",
            ".quad {many181};",
            ".quad {many182};",
            ".quad {many183};",
            ".quad {many184};",
            ".quad {many185};",
            ".quad {many186};",
            ".quad {many187};",
            ".quad {many188};",
            ".quad {many189};",
            ".quad {many190};",
            ".quad {many191};",
            ".quad {many192};",
            ".quad {many193};",
            ".quad {many194};",
            ".quad {many195};",
            ".quad {many196};",
            ".quad {many197};",
            ".quad {many198};",
            ".quad {many199};",
            ".quad {many200};",
            ".quad {many201};",
            ".quad {many202};",
            ".quad {many203};",
            ".quad {many204};",
            ".quad {many205};",
            ".quad {many206};",
            ".quad {many207};",
            ".quad {many208};",
            ".quad {many209};",
            ".quad {many210};",
            ".quad {many211};",
            ".quad {many212};",
            ".quad {many213};",
            ".quad {many214};",
            ".quad {many215};",
            ".quad {many216};",
            ".quad {many217};",
            ".quad {many218};",
            ".quad {many219};",
            ".quad {many220};",
            ".quad {many221};",
            ".quad {many222};",
            ".quad {many223};",
            ".quad {many224};",
            ".quad {many225};",
            ".quad {many226};",
            ".quad {many227};",
            ".quad {many228};",
            ".quad {many229};",
            ".quad {many230};",
            ".quad {many231};",
            ".quad {many232};",
            ".quad {many233};",
            ".quad {many234};",
            ".quad {many235};",
            ".quad {many236};",
            ".quad {many237};",
            ".quad {many238};",
            ".quad {many239};",
            ".quad {many240};",
            ".quad {many241};",
            ".quad {many242};",
            ".quad {many243};",
            ".quad {many244};",
            ".quad {many245};",
            ".quad {many246};",
            ".quad {many247};",
            ".quad {many248};",
            ".quad {many249};",
            ".quad {many250};",
            ".quad {many251};",
            ".quad {many252};",
            ".quad {many253};",
            ".quad {many254};",
            ".quad {many255};",
            ".quad {many256};",
            ".quad {many257};",
            ".quad {many258};",
            ".quad {many259};",
            ".quad {many260};",
            ".quad {many261};",
            ".quad {many262};",
            ".quad {many263};",
            ".quad {many264};",
            ".quad {many265};",
            ".quad {many266};",
            ".quad {many267};",
            ".quad {many268};",
            ".quad {many269};",
            ".quad {many270};",
            ".quad {many271};",
            ".quad {many272};",
            ".quad {many273};",
            ".quad {many274};",
            ".quad {many275};",
            ".quad {many276};",
            ".quad {many277};",
            ".quad {many278};",
            ".quad {many279};",
            ".quad {many280};",
            ".quad {many281};",
            ".quad {many282};",
            ".quad {many283};",
            ".quad {many284};",
            ".quad {many285};",
            ".quad {many286};",
            ".quad {many287};",
            ".quad {many288};",
            ".quad {many289};",
            ".quad {many290};",
            ".quad {many291};",
            ".quad {many292};",
            ".quad {many293};",
            ".quad {many294};",
            ".quad {many295};",
            ".quad {many296};",
            ".quad {many297};",
            ".quad {many298};",
            ".quad {many299};",
            ".quad {many300};",
            ".quad {many301};",
            ".quad {many302};",
            ".quad {many303};",
            ".quad {many304};",
            ".quad {many305};",
            ".quad {many306};",
            ".quad {many307};",
            ".quad {many308};",
            ".quad {many309};",
            ".quad {many310};",
            ".quad {many311};",
            ".quad {many312};",
            ".quad {many313};",
            ".quad {many314};",
            ".quad {many315};",
            ".quad {many316};",
            ".quad {many317};",
            ".quad {many318};",
            ".quad {many319};",
            ".quad {many320};",
            ".quad {many321};",
            ".quad {many322};",
            ".quad {many323};",
            ".quad {many324};",
            ".quad {many325};",
            ".quad {many326};",
            ".quad {many327};",
            ".quad {many328};",
            ".quad {many329};",
            ".quad {many330};",
            ".quad {many331};",
            ".quad {many332};",
            ".quad {many333};",
            ".quad {many334};",
            ".quad {many335};",
            ".quad {many336};",
            ".quad {many337};",
            ".quad {many338};",
            ".quad {many339};",
            ".quad {many340};",
            ".quad {many341};",
            ".quad {many342};",
            ".quad {many343};",
            ".quad {many344};",
            ".quad {many345};",
            ".quad {many346};",
            ".quad {many347};",
            ".quad {many348};",
            ".quad {many349};",
            ".quad {many350};",
            ".quad {many351};",
            ".quad {many352};",
            ".quad {many353};",
            ".quad {many354};",
            ".quad {many355};",
            ".quad {many356};",
            ".quad {many357};",
            ".quad {many358};",
            ".quad {many359};",
            ".quad {many360};",
            ".quad {many361};",
            ".quad {many362};",
            ".quad {many363};",
            ".quad {many364};",
            ".quad {many365};",
            ".quad {many366};",
            ".quad {many367};",
            ".quad {many368};",
            ".quad {many369};",
            ".quad {many370};",
            ".quad {many371};",
            ".quad {many372};",
            ".quad {many373};",
            ".quad {many374};",
            ".quad {many375};",
            ".quad {many376};",
            ".quad {many377};",
            ".quad {many378};",
            ".quad {many379};",
            ".quad {many380};",
            ".quad {many381};",
            ".quad {many382};",
            ".quad {many383};",
            ".quad {many384};",
            ".quad {many385};",
            ".quad {many386};",
            ".quad {many387};",
            ".quad {many388};",
            ".quad {many389};",
            ".quad {many390};",
            ".quad {many391};",
            ".quad {many392};",
            ".quad {many393};",
            ".quad {many394};",
            ".quad {many395};",
            ".quad {many396};",
            ".quad {many397};",
            ".quad {many398};",
            ".quad {many399};",
            ".quad {many000};",
            ".quad {many001};",
            ".quad {many002};",
            ".quad {many003};",
            ".quad {many004};",
            ".quad {many005};",
            ".quad {many006};",
            ".quad {many007};",
            ".quad {many008};",
            ".quad {many009};",
            ".quad {many010};",
            ".quad {many011};",
            ".quad {many012};",
            ".quad {many013};",
            ".quad {many014};",
            ".quad {many015};",
            ".quad {many016};",
            ".quad {many017};",
            ".quad {many018};",
            ".quad {many019};",
            ".quad {many020};",
            ".quad {many021};",
            ".quad {many022};",
            ".quad {many023};",
            ".quad {many024};",
            ".quad {many025};",
            ".quad {many026};",
            ".quad {many027};",
            ".quad {many028};",
            ".quad {many029};",
            ".quad {many030};",
            ".quad {many031};",
            ".quad {many032};",
            ".quad {many033};",
            ".quad {many034};",
            ".quad {many035};",
            ".quad {many036};",
            ".quad {many037};",
            ".quad {many038};",
            ".quad {many039};",
            ".quad {many040};",
            ".quad {many041};",
            ".quad {many042};",
            ".quad {many043};",
            ".quad {many044};",
            ".quad {many045};",
            ".quad {many046};",
            ".quad {many047};",
            ".quad {many048};",
            ".quad {many049};",
            ".quad {many050};",
            ".quad {many051};",
            ".quad {many052};",
            ".quad {many053};",
            ".quad {many054};",
            ".quad {many055};",
            ".quad {many056};",
            ".quad {many057};",
            ".quad {many058};",
            ".quad {many059};",
            ".quad {many060};",
            ".quad {many061};",
            ".quad {many062};",
            ".quad {many063};",
            ".quad {many064};",
            ".quad {many065};",
            ".quad {many066};",
            ".quad {many067};",
            ".quad {many068};",
            ".quad {many069};",
            ".quad {many070};",
            ".quad {many071};",
            ".quad {many072};",
            ".quad {many073};",
            ".quad {many074};",
            ".quad {many075};",
            ".quad {many076};",
            ".quad {many077};",
            ".quad {many078};",
            ".quad {many079};",
            ".quad {many080};",
            ".quad {many081};",
            ".quad {many082};",
            ".quad {many083};",
            ".quad {many084};",
            ".quad {many085};",
            ".quad {many086};",
            ".quad {many087};",
            ".quad {many088};",
            ".quad {many089};",
            ".quad {many090};",
            ".quad {many091};",
            ".quad {many092};",
            ".quad {many093};",
            ".quad {many094};",
            ".quad {many095};",
            ".quad {many096};",
            ".quad {many097};",
            ".quad {many098};",
            ".quad {many099};",
            ".quad {many100};",
            ".quad {many101};",
            ".quad {many102};",
            ".quad {many103};",
            ".quad {many104};",
            ".quad {many105};",
            ".quad {many106};",
            ".quad {many107};",
            ".quad {many108};",
            ".quad {many109};",
            ".quad {many110};",
            ".quad {many111};",
            ".quad {many112};",
            ".quad {many113};",
            ".quad {many114};",
            ".quad {many115};",
            ".quad {many116};",
            ".quad {many117};",
            ".quad {many118};",
            ".quad {many119};",
            ".quad {many120};",
            ".quad {many121};",
            ".quad {many122};",
            ".quad {many123};",
            ".quad {many124};",
            ".quad {many125};",
            ".quad {many126};",
            ".quad {many127};",
            ".quad {many128};",
            ".quad {many129};",
            ".quad {many130};",
            ".quad {many131};",
            ".quad {many132};",
            ".quad {many133};",
            ".quad {many134};",
            ".quad {many135};",
            ".quad {many136};",
            ".quad {many137};",
            ".quad {many138};",
            ".quad {many139};",
            ".quad {many140};",
            ".quad {many141};",
            ".quad {many142};",
            ".quad {many143};",
            ".quad {many144};",
            ".quad {many145};",
            ".quad {many146};",
            ".quad {many147};",
            ".quad {many148};",
            ".quad {many149};",
            ".quad {many150};",
            ".quad {many151};",
            ".quad {many152};",
            ".quad {many153};",
            ".quad {many154};",
            ".quad {many155};",
            ".quad {many156};",
            ".quad {many157};",
            ".quad {many158};",
            ".quad {many159};",
            ".quad {many160};",
            ".quad {many161};",
            ".quad {many162};",
            ".quad {many163};",
            ".quad {many164};",
            ".quad {many165};",
            ".quad {many166};",
            ".quad {many167};",
            ".quad {many168};",
            ".quad {many169};",
            ".quad {many170};",
            ".quad {many171};",
            ".quad {many172};",
            ".quad {many173};",
            ".quad {many174};",
            ".quad {many175};",
            ".quad {many176};",
            ".quad {many177};",
            ".quad {many178};",
            ".quad {many179};",
            ".quad {many180};",
            ".quad {many181};",
            ".quad {many182};",
            ".quad {many183};",
            ".quad {many184};",
            ".quad {many185};",
            ".quad {many186};",
            ".quad {many187};",
            ".quad {many188};",
            ".quad {many189};",
            ".quad {many190};",
            ".quad {many191};",
            ".quad {many192};",
            ".quad {many193};",
            ".quad {many194};",
            ".quad {many195};",
            ".quad {many196};",
            ".quad {many197};",
            ".quad {many198};",
            ".quad {many199};",
            ".quad {many200};",
            ".quad {many201};",
            ".quad {many202};",
            ".quad {many203};",
            ".quad {many204};",
            ".quad {many205};",
            ".quad {many206};",
            ".quad {many207};",
            ".quad {many208};",
            ".quad {many209};",
            ".quad {many210};",
            ".quad {many211};",
            ".quad {many212};",
            ".quad {many213};",
            ".quad {many214};",
            ".quad {many215};",
            ".quad {many216};",
            ".quad {many217};",
            ".quad {many218};",
            ".quad {many219};",
            ".quad {many220};",
            ".quad {many221};",
            ".quad {many222};",
            ".quad {many223};",
            ".quad {many224};",
            ".quad {many225};",
            ".quad {many226};",
            ".quad {many227};",
            ".quad {many228};",
            ".quad {many229};",
            ".quad {many230};",
            ".quad {many231};",
            ".quad {many232};",
            ".quad {many233};",
            ".quad {many234};",
            ".quad {many235};",
            ".quad {many236};",
            ".quad {many237};",
            ".quad {many238};",
            ".quad {many239};",
            ".quad {many240};",
            ".quad {many241};",
            ".quad {many242};",
            ".quad {many243};",
            ".quad {many244};",
            ".quad {many245};",
            ".quad {many246};",
            ".quad {many247};",
            ".quad {many248};",
            ".quad {many249};",
            ".quad {many250};",
            ".quad {many251};",
            ".quad {many252};",
            ".quad {many253};",
            ".quad {many254};",
            ".quad {many255};",
            ".quad {many256};",
            ".quad {many257};",
            ".quad {many258};",
            ".quad {many259};",
            ".quad {many260};",
            ".quad {many261};",
            ".quad {many262};",
            ".quad {many263};",
            ".quad {many264};",
            ".quad {many265};",
            ".quad {many266};",
            ".quad {many267};",
            ".quad {many268};",
            ".quad {many269};",
            ".quad {many270};",
            ".quad {many271};",
            ".quad {many272};",
            ".quad {many273};",
            ".quad {many274};",
            ".quad {many275};",
            ".quad {many276};",
            ".quad {many277};",
            ".quad {many278};",
            ".quad {many279};",
            ".quad {many280};",
            ".quad {many281};",
            ".quad {many282};",
            ".quad {many283};",
            ".quad {many284};",
            ".quad {many285};",
            ".quad {many286};",
            ".quad {many287};",
            ".quad {many288};",
            ".quad {many289};",
            ".quad {many290};",
            ".quad {many291};",
            ".quad {many292};",
            ".quad {many293};",
            ".quad {many294};",
            ".quad {many295};",
            ".quad {many296};",
            ".quad {many297};",
            ".quad {many298};",
            ".quad {many299};",
            ".quad {many300};",
            ".quad {many301};",
            ".quad {many302};",
            ".quad {many303};",
            ".quad {many304};",
            ".quad {many305};",
            ".quad {many306};",
            ".quad {many307};",
            ".quad {many308};",
            ".quad {many309};",
            ".quad {many310};",
            ".quad {many311};",
            ".quad {many312};",
            ".quad {many313};",
            ".quad {many314};",
            ".quad {many315};",
            ".quad {many316};",
            ".quad {many317};",
            ".quad {many318};",
            ".quad {many319};",
            ".quad {many320};",
            ".quad {many321};",
            ".quad {many322};",
            ".quad {many323};",
            ".quad {many324};",
            ".quad {many325};",
            ".quad {many326};",
            ".quad {many327};",
            ".quad {many328};",
            ".quad {many329};",
            ".quad {many330};",
            ".quad {many331};",
            ".quad {many332};",
            ".quad {many333};",
            ".quad {many334};",
            ".quad {many335};",
            ".quad {many336};",
            ".quad {many337};",
            ".quad {many338};",
            ".quad {many339};",
            ".quad {many340};",
            ".quad {many341};",
            ".quad {many342};",
            ".quad {many343};",
            ".quad {many344};",
            ".quad {many345};",
            ".quad {many346};",
            ".quad {many347};",
            ".quad {many348};",
            ".quad {many349};",
            ".quad {many350};",
            ".quad {many351};",
            ".quad {many352};",
            ".quad {many353};",
            ".quad {many354};",
            ".quad {many355};",
            ".quad {many356};",
            ".quad {many357};",
            ".quad {many358};",
            ".quad {many359};",
            ".quad {many360};",
            ".quad {many361};",
            ".quad {many362};",
            ".quad {many363};",
            ".quad {many364};",
            ".quad {many365};",
            ".quad {many366};",
            ".quad {many367};",
            ".quad {many368};",
            ".quad {many369};",
            ".quad {many370};",
            ".quad {many371};",
            ".quad {many372};",
            ".quad {many373};",
            ".quad {many374};",
            ".quad {many375};",
            ".quad {many376};",
            ".quad {many377};",
            ".quad {many378};",
            ".quad {many379};",
            ".quad {many380};",
            ".quad {many381};",
            ".quad {many382};",
            ".quad {many383};",
            ".quad {many384};",
            ".quad {many385};",
            ".quad {many386};",
            ".quad {many387};",
            ".quad {many388};",
            ".quad {many389};",
            ".quad {many390};",
            ".quad {many391};",
            ".quad {many392};",
            ".quad {many393};",
            ".quad {many394};",
            ".quad {many395};",
            ".quad {many396};",
            ".quad {many397};",
            ".quad {many398};",
            ".quad {many399};",
            ".type twice_0, @object;",
            ".size twice_0, .-twice_0;",
            ".popsection;",
            "call 7;",
            "r6 = r0;",
            "r8 = twice_0 ll;",
            "r7 = r6;",
            "r7 &= 8;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 16;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 32;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 64;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 128;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 256;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 512;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 1024;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 2048;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 24;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r7 = r6;",
            "r7 &= 40;",
            "r7 += r8;",
            "r2 = *(u64 *)(r7 + 8 * (1000 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1001 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1002 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1003 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1004 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1005 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1006 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1007 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1008 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1009 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1010 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1011 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1012 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1013 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1014 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1015 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1016 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1017 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1018 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1019 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1020 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1021 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1022 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1023 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1024 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1025 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1026 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1027 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1028 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1029 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1030 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1031 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1032 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1033 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1034 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1035 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1036 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1037 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1038 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1039 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1040 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1041 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1042 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1043 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1044 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1045 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1046 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1047 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1048 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1049 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1050 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1051 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1052 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1053 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1054 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1055 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1056 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1057 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1058 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1059 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1060 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1061 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1062 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1063 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1064 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1065 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1066 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1067 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1068 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1069 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1070 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1071 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1072 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1073 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1074 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1075 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1076 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1077 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1078 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1079 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1080 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1081 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1082 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1083 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1084 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1085 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1086 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1087 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1088 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1089 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1090 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1091 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1092 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1093 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1094 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1095 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1096 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1097 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1098 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1099 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1100 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1101 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1102 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1103 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1104 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1105 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1106 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1107 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1108 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1109 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1110 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1111 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1112 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1113 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1114 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1115 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1116 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1117 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1118 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1119 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1120 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1121 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1122 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1123 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1124 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1125 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1126 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1127 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1128 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1129 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1130 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1131 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1132 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1133 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1134 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1135 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1136 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1137 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1138 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1139 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1140 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1141 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1142 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1143 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1144 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1145 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1146 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1147 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1148 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1149 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1150 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1151 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1152 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1153 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1154 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1155 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1156 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1157 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1158 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1159 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1160 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1161 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1162 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1163 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1164 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1165 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1166 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1167 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1168 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1169 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1170 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1171 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1172 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1173 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1174 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1175 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1176 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1177 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1178 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1179 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1180 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1181 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1182 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1183 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1184 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1185 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1186 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1187 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1188 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1189 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1190 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1191 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1192 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1193 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1194 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1195 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1196 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1197 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1198 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1199 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1200 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1201 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1202 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1203 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1204 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1205 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1206 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1207 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1208 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1209 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1210 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1211 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1212 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1213 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1214 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1215 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1216 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1217 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1218 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1219 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1220 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1221 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1222 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1223 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1224 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1225 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1226 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1227 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1228 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1229 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1230 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1231 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1232 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1233 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1234 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1235 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1236 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1237 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1238 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1239 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1240 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1241 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1242 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1243 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1244 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1245 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1246 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1247 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1248 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1249 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1250 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1251 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1252 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1253 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1254 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1255 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1256 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1257 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1258 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1259 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1260 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1261 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1262 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1263 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1264 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1265 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1266 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1267 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1268 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1269 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1270 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1271 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1272 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1273 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1274 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1275 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1276 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1277 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1278 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1279 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1280 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1281 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1282 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1283 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1284 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1285 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1286 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1287 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1288 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1289 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1290 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1291 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1292 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1293 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1294 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1295 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1296 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1297 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1298 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1299 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1300 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1301 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1302 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1303 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1304 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1305 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1306 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1307 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1308 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1309 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1310 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1311 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1312 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1313 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1314 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1315 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1316 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1317 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1318 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1319 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1320 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1321 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1322 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1323 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1324 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1325 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1326 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1327 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1328 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1329 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1330 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1331 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1332 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1333 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1334 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1335 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1336 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1337 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1338 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1339 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1340 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1341 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1342 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1343 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1344 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1345 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1346 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1347 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1348 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1349 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1350 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1351 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1352 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1353 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1354 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1355 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1356 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1357 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1358 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1359 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1360 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1361 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1362 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1363 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1364 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1365 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1366 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1367 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1368 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1369 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1370 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1371 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1372 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1373 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1374 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1375 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1376 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1377 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1378 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1379 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1380 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1381 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1382 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1383 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1384 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1385 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1386 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1387 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1388 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1389 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1390 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1391 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1392 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1393 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1394 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1395 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1396 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1397 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1398 - 1000));",
            "r2 = *(u64 *)(r7 + 8 * (1399 - 1000));",
            "r1 = 10;",
            "callx r2;",
            "exit;",
            many000 = sym many000,
            many001 = sym many001,
            many002 = sym many002,
            many003 = sym many003,
            many004 = sym many004,
            many005 = sym many005,
            many006 = sym many006,
            many007 = sym many007,
            many008 = sym many008,
            many009 = sym many009,
            many010 = sym many010,
            many011 = sym many011,
            many012 = sym many012,
            many013 = sym many013,
            many014 = sym many014,
            many015 = sym many015,
            many016 = sym many016,
            many017 = sym many017,
            many018 = sym many018,
            many019 = sym many019,
            many020 = sym many020,
            many021 = sym many021,
            many022 = sym many022,
            many023 = sym many023,
            many024 = sym many024,
            many025 = sym many025,
            many026 = sym many026,
            many027 = sym many027,
            many028 = sym many028,
            many029 = sym many029,
            many030 = sym many030,
            many031 = sym many031,
            many032 = sym many032,
            many033 = sym many033,
            many034 = sym many034,
            many035 = sym many035,
            many036 = sym many036,
            many037 = sym many037,
            many038 = sym many038,
            many039 = sym many039,
            many040 = sym many040,
            many041 = sym many041,
            many042 = sym many042,
            many043 = sym many043,
            many044 = sym many044,
            many045 = sym many045,
            many046 = sym many046,
            many047 = sym many047,
            many048 = sym many048,
            many049 = sym many049,
            many050 = sym many050,
            many051 = sym many051,
            many052 = sym many052,
            many053 = sym many053,
            many054 = sym many054,
            many055 = sym many055,
            many056 = sym many056,
            many057 = sym many057,
            many058 = sym many058,
            many059 = sym many059,
            many060 = sym many060,
            many061 = sym many061,
            many062 = sym many062,
            many063 = sym many063,
            many064 = sym many064,
            many065 = sym many065,
            many066 = sym many066,
            many067 = sym many067,
            many068 = sym many068,
            many069 = sym many069,
            many070 = sym many070,
            many071 = sym many071,
            many072 = sym many072,
            many073 = sym many073,
            many074 = sym many074,
            many075 = sym many075,
            many076 = sym many076,
            many077 = sym many077,
            many078 = sym many078,
            many079 = sym many079,
            many080 = sym many080,
            many081 = sym many081,
            many082 = sym many082,
            many083 = sym many083,
            many084 = sym many084,
            many085 = sym many085,
            many086 = sym many086,
            many087 = sym many087,
            many088 = sym many088,
            many089 = sym many089,
            many090 = sym many090,
            many091 = sym many091,
            many092 = sym many092,
            many093 = sym many093,
            many094 = sym many094,
            many095 = sym many095,
            many096 = sym many096,
            many097 = sym many097,
            many098 = sym many098,
            many099 = sym many099,
            many100 = sym many100,
            many101 = sym many101,
            many102 = sym many102,
            many103 = sym many103,
            many104 = sym many104,
            many105 = sym many105,
            many106 = sym many106,
            many107 = sym many107,
            many108 = sym many108,
            many109 = sym many109,
            many110 = sym many110,
            many111 = sym many111,
            many112 = sym many112,
            many113 = sym many113,
            many114 = sym many114,
            many115 = sym many115,
            many116 = sym many116,
            many117 = sym many117,
            many118 = sym many118,
            many119 = sym many119,
            many120 = sym many120,
            many121 = sym many121,
            many122 = sym many122,
            many123 = sym many123,
            many124 = sym many124,
            many125 = sym many125,
            many126 = sym many126,
            many127 = sym many127,
            many128 = sym many128,
            many129 = sym many129,
            many130 = sym many130,
            many131 = sym many131,
            many132 = sym many132,
            many133 = sym many133,
            many134 = sym many134,
            many135 = sym many135,
            many136 = sym many136,
            many137 = sym many137,
            many138 = sym many138,
            many139 = sym many139,
            many140 = sym many140,
            many141 = sym many141,
            many142 = sym many142,
            many143 = sym many143,
            many144 = sym many144,
            many145 = sym many145,
            many146 = sym many146,
            many147 = sym many147,
            many148 = sym many148,
            many149 = sym many149,
            many150 = sym many150,
            many151 = sym many151,
            many152 = sym many152,
            many153 = sym many153,
            many154 = sym many154,
            many155 = sym many155,
            many156 = sym many156,
            many157 = sym many157,
            many158 = sym many158,
            many159 = sym many159,
            many160 = sym many160,
            many161 = sym many161,
            many162 = sym many162,
            many163 = sym many163,
            many164 = sym many164,
            many165 = sym many165,
            many166 = sym many166,
            many167 = sym many167,
            many168 = sym many168,
            many169 = sym many169,
            many170 = sym many170,
            many171 = sym many171,
            many172 = sym many172,
            many173 = sym many173,
            many174 = sym many174,
            many175 = sym many175,
            many176 = sym many176,
            many177 = sym many177,
            many178 = sym many178,
            many179 = sym many179,
            many180 = sym many180,
            many181 = sym many181,
            many182 = sym many182,
            many183 = sym many183,
            many184 = sym many184,
            many185 = sym many185,
            many186 = sym many186,
            many187 = sym many187,
            many188 = sym many188,
            many189 = sym many189,
            many190 = sym many190,
            many191 = sym many191,
            many192 = sym many192,
            many193 = sym many193,
            many194 = sym many194,
            many195 = sym many195,
            many196 = sym many196,
            many197 = sym many197,
            many198 = sym many198,
            many199 = sym many199,
            many200 = sym many200,
            many201 = sym many201,
            many202 = sym many202,
            many203 = sym many203,
            many204 = sym many204,
            many205 = sym many205,
            many206 = sym many206,
            many207 = sym many207,
            many208 = sym many208,
            many209 = sym many209,
            many210 = sym many210,
            many211 = sym many211,
            many212 = sym many212,
            many213 = sym many213,
            many214 = sym many214,
            many215 = sym many215,
            many216 = sym many216,
            many217 = sym many217,
            many218 = sym many218,
            many219 = sym many219,
            many220 = sym many220,
            many221 = sym many221,
            many222 = sym many222,
            many223 = sym many223,
            many224 = sym many224,
            many225 = sym many225,
            many226 = sym many226,
            many227 = sym many227,
            many228 = sym many228,
            many229 = sym many229,
            many230 = sym many230,
            many231 = sym many231,
            many232 = sym many232,
            many233 = sym many233,
            many234 = sym many234,
            many235 = sym many235,
            many236 = sym many236,
            many237 = sym many237,
            many238 = sym many238,
            many239 = sym many239,
            many240 = sym many240,
            many241 = sym many241,
            many242 = sym many242,
            many243 = sym many243,
            many244 = sym many244,
            many245 = sym many245,
            many246 = sym many246,
            many247 = sym many247,
            many248 = sym many248,
            many249 = sym many249,
            many250 = sym many250,
            many251 = sym many251,
            many252 = sym many252,
            many253 = sym many253,
            many254 = sym many254,
            many255 = sym many255,
            many256 = sym many256,
            many257 = sym many257,
            many258 = sym many258,
            many259 = sym many259,
            many260 = sym many260,
            many261 = sym many261,
            many262 = sym many262,
            many263 = sym many263,
            many264 = sym many264,
            many265 = sym many265,
            many266 = sym many266,
            many267 = sym many267,
            many268 = sym many268,
            many269 = sym many269,
            many270 = sym many270,
            many271 = sym many271,
            many272 = sym many272,
            many273 = sym many273,
            many274 = sym many274,
            many275 = sym many275,
            many276 = sym many276,
            many277 = sym many277,
            many278 = sym many278,
            many279 = sym many279,
            many280 = sym many280,
            many281 = sym many281,
            many282 = sym many282,
            many283 = sym many283,
            many284 = sym many284,
            many285 = sym many285,
            many286 = sym many286,
            many287 = sym many287,
            many288 = sym many288,
            many289 = sym many289,
            many290 = sym many290,
            many291 = sym many291,
            many292 = sym many292,
            many293 = sym many293,
            many294 = sym many294,
            many295 = sym many295,
            many296 = sym many296,
            many297 = sym many297,
            many298 = sym many298,
            many299 = sym many299,
            many300 = sym many300,
            many301 = sym many301,
            many302 = sym many302,
            many303 = sym many303,
            many304 = sym many304,
            many305 = sym many305,
            many306 = sym many306,
            many307 = sym many307,
            many308 = sym many308,
            many309 = sym many309,
            many310 = sym many310,
            many311 = sym many311,
            many312 = sym many312,
            many313 = sym many313,
            many314 = sym many314,
            many315 = sym many315,
            many316 = sym many316,
            many317 = sym many317,
            many318 = sym many318,
            many319 = sym many319,
            many320 = sym many320,
            many321 = sym many321,
            many322 = sym many322,
            many323 = sym many323,
            many324 = sym many324,
            many325 = sym many325,
            many326 = sym many326,
            many327 = sym many327,
            many328 = sym many328,
            many329 = sym many329,
            many330 = sym many330,
            many331 = sym many331,
            many332 = sym many332,
            many333 = sym many333,
            many334 = sym many334,
            many335 = sym many335,
            many336 = sym many336,
            many337 = sym many337,
            many338 = sym many338,
            many339 = sym many339,
            many340 = sym many340,
            many341 = sym many341,
            many342 = sym many342,
            many343 = sym many343,
            many344 = sym many344,
            many345 = sym many345,
            many346 = sym many346,
            many347 = sym many347,
            many348 = sym many348,
            many349 = sym many349,
            many350 = sym many350,
            many351 = sym many351,
            many352 = sym many352,
            many353 = sym many353,
            many354 = sym many354,
            many355 = sym many355,
            many356 = sym many356,
            many357 = sym many357,
            many358 = sym many358,
            many359 = sym many359,
            many360 = sym many360,
            many361 = sym many361,
            many362 = sym many362,
            many363 = sym many363,
            many364 = sym many364,
            many365 = sym many365,
            many366 = sym many366,
            many367 = sym many367,
            many368 = sym many368,
            many369 = sym many369,
            many370 = sym many370,
            many371 = sym many371,
            many372 = sym many372,
            many373 = sym many373,
            many374 = sym many374,
            many375 = sym many375,
            many376 = sym many376,
            many377 = sym many377,
            many378 = sym many378,
            many379 = sym many379,
            many380 = sym many380,
            many381 = sym many381,
            many382 = sym many382,
            many383 = sym many383,
            many384 = sym many384,
            many385 = sym many385,
            many386 = sym many386,
            many387 = sym many387,
            many388 = sym many388,
            many389 = sym many389,
            many390 = sym many390,
            many391 = sym many391,
            many392 = sym many392,
            many393 = sym many393,
            many394 = sym many394,
            many395 = sym many395,
            many396 = sym many396,
            many397 = sym many397,
            many398 = sym many398,
            many399 = sym many399,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_rodata_5000_pointers
extern "C" fn callx_rodata_5000_pointers() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "tab_1:",
            ".rept 2500;",
            ".quad {many000};",
            ".quad {many001};",
            ".endr;",
            ".type tab_1, @object;",
            ".size tab_1, .-tab_1;",
            ".popsection;",
            "call 7;",
            "r0 &= 8191;",
            "if r0 < 5000 goto +1;",
            "r0 = 0;",
            "r0 <<= 3;",
            "r2 = tab_1 ll;",
            "r2 += r0;",
            "r2 = *(u64 *)(r2 + 0);",
            "r1 = 10;",
            "callx r2;",
            "exit;",
            many000 = sym many000,
            many001 = sym many001,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_rodata_5000_pointers_and_data
extern "C" fn callx_rodata_5000_pointers_and_data() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "tab_2:",
            ".rept 2500;",
            ".quad {many000};",
            ".quad {many001};",
            ".endr;",
            ".quad 1;",
            ".type tab_2, @object;",
            ".size tab_2, .-tab_2;",
            ".popsection;",
            "call 7;",
            "r0 &= 8191;",
            "if r0 < 5001 goto +1;",
            "r0 = 0;",
            "r0 <<= 3;",
            "r2 = tab_2 ll;",
            "r2 += r0;",
            "r2 = *(u64 *)(r2 + 0);",
            "r1 = 10;",
            "callx r2;",
            "exit;",
            many000 = sym many000,
            many001 = sym many001,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_rodata_400_functions
extern "C" fn callx_rodata_400_functions() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "big_3:",
            ".quad {many000};",
            ".quad {many001};",
            ".quad {many002};",
            ".quad {many003};",
            ".quad {many004};",
            ".quad {many005};",
            ".quad {many006};",
            ".quad {many007};",
            ".quad {many008};",
            ".quad {many009};",
            ".quad {many010};",
            ".quad {many011};",
            ".quad {many012};",
            ".quad {many013};",
            ".quad {many014};",
            ".quad {many015};",
            ".quad {many016};",
            ".quad {many017};",
            ".quad {many018};",
            ".quad {many019};",
            ".quad {many020};",
            ".quad {many021};",
            ".quad {many022};",
            ".quad {many023};",
            ".quad {many024};",
            ".quad {many025};",
            ".quad {many026};",
            ".quad {many027};",
            ".quad {many028};",
            ".quad {many029};",
            ".quad {many030};",
            ".quad {many031};",
            ".quad {many032};",
            ".quad {many033};",
            ".quad {many034};",
            ".quad {many035};",
            ".quad {many036};",
            ".quad {many037};",
            ".quad {many038};",
            ".quad {many039};",
            ".quad {many040};",
            ".quad {many041};",
            ".quad {many042};",
            ".quad {many043};",
            ".quad {many044};",
            ".quad {many045};",
            ".quad {many046};",
            ".quad {many047};",
            ".quad {many048};",
            ".quad {many049};",
            ".quad {many050};",
            ".quad {many051};",
            ".quad {many052};",
            ".quad {many053};",
            ".quad {many054};",
            ".quad {many055};",
            ".quad {many056};",
            ".quad {many057};",
            ".quad {many058};",
            ".quad {many059};",
            ".quad {many060};",
            ".quad {many061};",
            ".quad {many062};",
            ".quad {many063};",
            ".quad {many064};",
            ".quad {many065};",
            ".quad {many066};",
            ".quad {many067};",
            ".quad {many068};",
            ".quad {many069};",
            ".quad {many070};",
            ".quad {many071};",
            ".quad {many072};",
            ".quad {many073};",
            ".quad {many074};",
            ".quad {many075};",
            ".quad {many076};",
            ".quad {many077};",
            ".quad {many078};",
            ".quad {many079};",
            ".quad {many080};",
            ".quad {many081};",
            ".quad {many082};",
            ".quad {many083};",
            ".quad {many084};",
            ".quad {many085};",
            ".quad {many086};",
            ".quad {many087};",
            ".quad {many088};",
            ".quad {many089};",
            ".quad {many090};",
            ".quad {many091};",
            ".quad {many092};",
            ".quad {many093};",
            ".quad {many094};",
            ".quad {many095};",
            ".quad {many096};",
            ".quad {many097};",
            ".quad {many098};",
            ".quad {many099};",
            ".quad {many100};",
            ".quad {many101};",
            ".quad {many102};",
            ".quad {many103};",
            ".quad {many104};",
            ".quad {many105};",
            ".quad {many106};",
            ".quad {many107};",
            ".quad {many108};",
            ".quad {many109};",
            ".quad {many110};",
            ".quad {many111};",
            ".quad {many112};",
            ".quad {many113};",
            ".quad {many114};",
            ".quad {many115};",
            ".quad {many116};",
            ".quad {many117};",
            ".quad {many118};",
            ".quad {many119};",
            ".quad {many120};",
            ".quad {many121};",
            ".quad {many122};",
            ".quad {many123};",
            ".quad {many124};",
            ".quad {many125};",
            ".quad {many126};",
            ".quad {many127};",
            ".quad {many128};",
            ".quad {many129};",
            ".quad {many130};",
            ".quad {many131};",
            ".quad {many132};",
            ".quad {many133};",
            ".quad {many134};",
            ".quad {many135};",
            ".quad {many136};",
            ".quad {many137};",
            ".quad {many138};",
            ".quad {many139};",
            ".quad {many140};",
            ".quad {many141};",
            ".quad {many142};",
            ".quad {many143};",
            ".quad {many144};",
            ".quad {many145};",
            ".quad {many146};",
            ".quad {many147};",
            ".quad {many148};",
            ".quad {many149};",
            ".quad {many150};",
            ".quad {many151};",
            ".quad {many152};",
            ".quad {many153};",
            ".quad {many154};",
            ".quad {many155};",
            ".quad {many156};",
            ".quad {many157};",
            ".quad {many158};",
            ".quad {many159};",
            ".quad {many160};",
            ".quad {many161};",
            ".quad {many162};",
            ".quad {many163};",
            ".quad {many164};",
            ".quad {many165};",
            ".quad {many166};",
            ".quad {many167};",
            ".quad {many168};",
            ".quad {many169};",
            ".quad {many170};",
            ".quad {many171};",
            ".quad {many172};",
            ".quad {many173};",
            ".quad {many174};",
            ".quad {many175};",
            ".quad {many176};",
            ".quad {many177};",
            ".quad {many178};",
            ".quad {many179};",
            ".quad {many180};",
            ".quad {many181};",
            ".quad {many182};",
            ".quad {many183};",
            ".quad {many184};",
            ".quad {many185};",
            ".quad {many186};",
            ".quad {many187};",
            ".quad {many188};",
            ".quad {many189};",
            ".quad {many190};",
            ".quad {many191};",
            ".quad {many192};",
            ".quad {many193};",
            ".quad {many194};",
            ".quad {many195};",
            ".quad {many196};",
            ".quad {many197};",
            ".quad {many198};",
            ".quad {many199};",
            ".quad {many200};",
            ".quad {many201};",
            ".quad {many202};",
            ".quad {many203};",
            ".quad {many204};",
            ".quad {many205};",
            ".quad {many206};",
            ".quad {many207};",
            ".quad {many208};",
            ".quad {many209};",
            ".quad {many210};",
            ".quad {many211};",
            ".quad {many212};",
            ".quad {many213};",
            ".quad {many214};",
            ".quad {many215};",
            ".quad {many216};",
            ".quad {many217};",
            ".quad {many218};",
            ".quad {many219};",
            ".quad {many220};",
            ".quad {many221};",
            ".quad {many222};",
            ".quad {many223};",
            ".quad {many224};",
            ".quad {many225};",
            ".quad {many226};",
            ".quad {many227};",
            ".quad {many228};",
            ".quad {many229};",
            ".quad {many230};",
            ".quad {many231};",
            ".quad {many232};",
            ".quad {many233};",
            ".quad {many234};",
            ".quad {many235};",
            ".quad {many236};",
            ".quad {many237};",
            ".quad {many238};",
            ".quad {many239};",
            ".quad {many240};",
            ".quad {many241};",
            ".quad {many242};",
            ".quad {many243};",
            ".quad {many244};",
            ".quad {many245};",
            ".quad {many246};",
            ".quad {many247};",
            ".quad {many248};",
            ".quad {many249};",
            ".quad {many250};",
            ".quad {many251};",
            ".quad {many252};",
            ".quad {many253};",
            ".quad {many254};",
            ".quad {many255};",
            ".quad {many256};",
            ".quad {many257};",
            ".quad {many258};",
            ".quad {many259};",
            ".quad {many260};",
            ".quad {many261};",
            ".quad {many262};",
            ".quad {many263};",
            ".quad {many264};",
            ".quad {many265};",
            ".quad {many266};",
            ".quad {many267};",
            ".quad {many268};",
            ".quad {many269};",
            ".quad {many270};",
            ".quad {many271};",
            ".quad {many272};",
            ".quad {many273};",
            ".quad {many274};",
            ".quad {many275};",
            ".quad {many276};",
            ".quad {many277};",
            ".quad {many278};",
            ".quad {many279};",
            ".quad {many280};",
            ".quad {many281};",
            ".quad {many282};",
            ".quad {many283};",
            ".quad {many284};",
            ".quad {many285};",
            ".quad {many286};",
            ".quad {many287};",
            ".quad {many288};",
            ".quad {many289};",
            ".quad {many290};",
            ".quad {many291};",
            ".quad {many292};",
            ".quad {many293};",
            ".quad {many294};",
            ".quad {many295};",
            ".quad {many296};",
            ".quad {many297};",
            ".quad {many298};",
            ".quad {many299};",
            ".quad {many300};",
            ".quad {many301};",
            ".quad {many302};",
            ".quad {many303};",
            ".quad {many304};",
            ".quad {many305};",
            ".quad {many306};",
            ".quad {many307};",
            ".quad {many308};",
            ".quad {many309};",
            ".quad {many310};",
            ".quad {many311};",
            ".quad {many312};",
            ".quad {many313};",
            ".quad {many314};",
            ".quad {many315};",
            ".quad {many316};",
            ".quad {many317};",
            ".quad {many318};",
            ".quad {many319};",
            ".quad {many320};",
            ".quad {many321};",
            ".quad {many322};",
            ".quad {many323};",
            ".quad {many324};",
            ".quad {many325};",
            ".quad {many326};",
            ".quad {many327};",
            ".quad {many328};",
            ".quad {many329};",
            ".quad {many330};",
            ".quad {many331};",
            ".quad {many332};",
            ".quad {many333};",
            ".quad {many334};",
            ".quad {many335};",
            ".quad {many336};",
            ".quad {many337};",
            ".quad {many338};",
            ".quad {many339};",
            ".quad {many340};",
            ".quad {many341};",
            ".quad {many342};",
            ".quad {many343};",
            ".quad {many344};",
            ".quad {many345};",
            ".quad {many346};",
            ".quad {many347};",
            ".quad {many348};",
            ".quad {many349};",
            ".quad {many350};",
            ".quad {many351};",
            ".quad {many352};",
            ".quad {many353};",
            ".quad {many354};",
            ".quad {many355};",
            ".quad {many356};",
            ".quad {many357};",
            ".quad {many358};",
            ".quad {many359};",
            ".quad {many360};",
            ".quad {many361};",
            ".quad {many362};",
            ".quad {many363};",
            ".quad {many364};",
            ".quad {many365};",
            ".quad {many366};",
            ".quad {many367};",
            ".quad {many368};",
            ".quad {many369};",
            ".quad {many370};",
            ".quad {many371};",
            ".quad {many372};",
            ".quad {many373};",
            ".quad {many374};",
            ".quad {many375};",
            ".quad {many376};",
            ".quad {many377};",
            ".quad {many378};",
            ".quad {many379};",
            ".quad {many380};",
            ".quad {many381};",
            ".quad {many382};",
            ".quad {many383};",
            ".quad {many384};",
            ".quad {many385};",
            ".quad {many386};",
            ".quad {many387};",
            ".quad {many388};",
            ".quad {many389};",
            ".quad {many390};",
            ".quad {many391};",
            ".quad {many392};",
            ".quad {many393};",
            ".quad {many394};",
            ".quad {many395};",
            ".quad {many396};",
            ".quad {many397};",
            ".quad {many398};",
            ".quad {many399};",
            ".type big_3, @object;",
            ".size big_3, .-big_3;",
            ".popsection;",
            "r7 = r1;",
            "call 7;",
            "if r0 == 1 goto 1f;",
            "r7 = r10;",
            "if r0 == 2 goto 1f;",
            "r7 = 0;",
            "1:",
            "call 7;",
            "r0 &= 511;",
            "if r0 > 399 goto 2f;",
            "r0 <<= 3;",
            "r2 = big_3 ll;",
            "r2 += r0;",
            "r2 = *(u64 *)(r2 + 0);",
            "r1 = 10;",
            "callx r2;",
            "if r7 != 0 goto +0;",
            "exit;",
            "2:",
            "r0 = 11;",
            "exit;",
            many000 = sym many000,
            many001 = sym many001,
            many002 = sym many002,
            many003 = sym many003,
            many004 = sym many004,
            many005 = sym many005,
            many006 = sym many006,
            many007 = sym many007,
            many008 = sym many008,
            many009 = sym many009,
            many010 = sym many010,
            many011 = sym many011,
            many012 = sym many012,
            many013 = sym many013,
            many014 = sym many014,
            many015 = sym many015,
            many016 = sym many016,
            many017 = sym many017,
            many018 = sym many018,
            many019 = sym many019,
            many020 = sym many020,
            many021 = sym many021,
            many022 = sym many022,
            many023 = sym many023,
            many024 = sym many024,
            many025 = sym many025,
            many026 = sym many026,
            many027 = sym many027,
            many028 = sym many028,
            many029 = sym many029,
            many030 = sym many030,
            many031 = sym many031,
            many032 = sym many032,
            many033 = sym many033,
            many034 = sym many034,
            many035 = sym many035,
            many036 = sym many036,
            many037 = sym many037,
            many038 = sym many038,
            many039 = sym many039,
            many040 = sym many040,
            many041 = sym many041,
            many042 = sym many042,
            many043 = sym many043,
            many044 = sym many044,
            many045 = sym many045,
            many046 = sym many046,
            many047 = sym many047,
            many048 = sym many048,
            many049 = sym many049,
            many050 = sym many050,
            many051 = sym many051,
            many052 = sym many052,
            many053 = sym many053,
            many054 = sym many054,
            many055 = sym many055,
            many056 = sym many056,
            many057 = sym many057,
            many058 = sym many058,
            many059 = sym many059,
            many060 = sym many060,
            many061 = sym many061,
            many062 = sym many062,
            many063 = sym many063,
            many064 = sym many064,
            many065 = sym many065,
            many066 = sym many066,
            many067 = sym many067,
            many068 = sym many068,
            many069 = sym many069,
            many070 = sym many070,
            many071 = sym many071,
            many072 = sym many072,
            many073 = sym many073,
            many074 = sym many074,
            many075 = sym many075,
            many076 = sym many076,
            many077 = sym many077,
            many078 = sym many078,
            many079 = sym many079,
            many080 = sym many080,
            many081 = sym many081,
            many082 = sym many082,
            many083 = sym many083,
            many084 = sym many084,
            many085 = sym many085,
            many086 = sym many086,
            many087 = sym many087,
            many088 = sym many088,
            many089 = sym many089,
            many090 = sym many090,
            many091 = sym many091,
            many092 = sym many092,
            many093 = sym many093,
            many094 = sym many094,
            many095 = sym many095,
            many096 = sym many096,
            many097 = sym many097,
            many098 = sym many098,
            many099 = sym many099,
            many100 = sym many100,
            many101 = sym many101,
            many102 = sym many102,
            many103 = sym many103,
            many104 = sym many104,
            many105 = sym many105,
            many106 = sym many106,
            many107 = sym many107,
            many108 = sym many108,
            many109 = sym many109,
            many110 = sym many110,
            many111 = sym many111,
            many112 = sym many112,
            many113 = sym many113,
            many114 = sym many114,
            many115 = sym many115,
            many116 = sym many116,
            many117 = sym many117,
            many118 = sym many118,
            many119 = sym many119,
            many120 = sym many120,
            many121 = sym many121,
            many122 = sym many122,
            many123 = sym many123,
            many124 = sym many124,
            many125 = sym many125,
            many126 = sym many126,
            many127 = sym many127,
            many128 = sym many128,
            many129 = sym many129,
            many130 = sym many130,
            many131 = sym many131,
            many132 = sym many132,
            many133 = sym many133,
            many134 = sym many134,
            many135 = sym many135,
            many136 = sym many136,
            many137 = sym many137,
            many138 = sym many138,
            many139 = sym many139,
            many140 = sym many140,
            many141 = sym many141,
            many142 = sym many142,
            many143 = sym many143,
            many144 = sym many144,
            many145 = sym many145,
            many146 = sym many146,
            many147 = sym many147,
            many148 = sym many148,
            many149 = sym many149,
            many150 = sym many150,
            many151 = sym many151,
            many152 = sym many152,
            many153 = sym many153,
            many154 = sym many154,
            many155 = sym many155,
            many156 = sym many156,
            many157 = sym many157,
            many158 = sym many158,
            many159 = sym many159,
            many160 = sym many160,
            many161 = sym many161,
            many162 = sym many162,
            many163 = sym many163,
            many164 = sym many164,
            many165 = sym many165,
            many166 = sym many166,
            many167 = sym many167,
            many168 = sym many168,
            many169 = sym many169,
            many170 = sym many170,
            many171 = sym many171,
            many172 = sym many172,
            many173 = sym many173,
            many174 = sym many174,
            many175 = sym many175,
            many176 = sym many176,
            many177 = sym many177,
            many178 = sym many178,
            many179 = sym many179,
            many180 = sym many180,
            many181 = sym many181,
            many182 = sym many182,
            many183 = sym many183,
            many184 = sym many184,
            many185 = sym many185,
            many186 = sym many186,
            many187 = sym many187,
            many188 = sym many188,
            many189 = sym many189,
            many190 = sym many190,
            many191 = sym many191,
            many192 = sym many192,
            many193 = sym many193,
            many194 = sym many194,
            many195 = sym many195,
            many196 = sym many196,
            many197 = sym many197,
            many198 = sym many198,
            many199 = sym many199,
            many200 = sym many200,
            many201 = sym many201,
            many202 = sym many202,
            many203 = sym many203,
            many204 = sym many204,
            many205 = sym many205,
            many206 = sym many206,
            many207 = sym many207,
            many208 = sym many208,
            many209 = sym many209,
            many210 = sym many210,
            many211 = sym many211,
            many212 = sym many212,
            many213 = sym many213,
            many214 = sym many214,
            many215 = sym many215,
            many216 = sym many216,
            many217 = sym many217,
            many218 = sym many218,
            many219 = sym many219,
            many220 = sym many220,
            many221 = sym many221,
            many222 = sym many222,
            many223 = sym many223,
            many224 = sym many224,
            many225 = sym many225,
            many226 = sym many226,
            many227 = sym many227,
            many228 = sym many228,
            many229 = sym many229,
            many230 = sym many230,
            many231 = sym many231,
            many232 = sym many232,
            many233 = sym many233,
            many234 = sym many234,
            many235 = sym many235,
            many236 = sym many236,
            many237 = sym many237,
            many238 = sym many238,
            many239 = sym many239,
            many240 = sym many240,
            many241 = sym many241,
            many242 = sym many242,
            many243 = sym many243,
            many244 = sym many244,
            many245 = sym many245,
            many246 = sym many246,
            many247 = sym many247,
            many248 = sym many248,
            many249 = sym many249,
            many250 = sym many250,
            many251 = sym many251,
            many252 = sym many252,
            many253 = sym many253,
            many254 = sym many254,
            many255 = sym many255,
            many256 = sym many256,
            many257 = sym many257,
            many258 = sym many258,
            many259 = sym many259,
            many260 = sym many260,
            many261 = sym many261,
            many262 = sym many262,
            many263 = sym many263,
            many264 = sym many264,
            many265 = sym many265,
            many266 = sym many266,
            many267 = sym many267,
            many268 = sym many268,
            many269 = sym many269,
            many270 = sym many270,
            many271 = sym many271,
            many272 = sym many272,
            many273 = sym many273,
            many274 = sym many274,
            many275 = sym many275,
            many276 = sym many276,
            many277 = sym many277,
            many278 = sym many278,
            many279 = sym many279,
            many280 = sym many280,
            many281 = sym many281,
            many282 = sym many282,
            many283 = sym many283,
            many284 = sym many284,
            many285 = sym many285,
            many286 = sym many286,
            many287 = sym many287,
            many288 = sym many288,
            many289 = sym many289,
            many290 = sym many290,
            many291 = sym many291,
            many292 = sym many292,
            many293 = sym many293,
            many294 = sym many294,
            many295 = sym many295,
            many296 = sym many296,
            many297 = sym many297,
            many298 = sym many298,
            many299 = sym many299,
            many300 = sym many300,
            many301 = sym many301,
            many302 = sym many302,
            many303 = sym many303,
            many304 = sym many304,
            many305 = sym many305,
            many306 = sym many306,
            many307 = sym many307,
            many308 = sym many308,
            many309 = sym many309,
            many310 = sym many310,
            many311 = sym many311,
            many312 = sym many312,
            many313 = sym many313,
            many314 = sym many314,
            many315 = sym many315,
            many316 = sym many316,
            many317 = sym many317,
            many318 = sym many318,
            many319 = sym many319,
            many320 = sym many320,
            many321 = sym many321,
            many322 = sym many322,
            many323 = sym many323,
            many324 = sym many324,
            many325 = sym many325,
            many326 = sym many326,
            many327 = sym many327,
            many328 = sym many328,
            many329 = sym many329,
            many330 = sym many330,
            many331 = sym many331,
            many332 = sym many332,
            many333 = sym many333,
            many334 = sym many334,
            many335 = sym many335,
            many336 = sym many336,
            many337 = sym many337,
            many338 = sym many338,
            many339 = sym many339,
            many340 = sym many340,
            many341 = sym many341,
            many342 = sym many342,
            many343 = sym many343,
            many344 = sym many344,
            many345 = sym many345,
            many346 = sym many346,
            many347 = sym many347,
            many348 = sym many348,
            many349 = sym many349,
            many350 = sym many350,
            many351 = sym many351,
            many352 = sym many352,
            many353 = sym many353,
            many354 = sym many354,
            many355 = sym many355,
            many356 = sym many356,
            many357 = sym many357,
            many358 = sym many358,
            many359 = sym many359,
            many360 = sym many360,
            many361 = sym many361,
            many362 = sym many362,
            many363 = sym many363,
            many364 = sym many364,
            many365 = sym many365,
            many366 = sym many366,
            many367 = sym many367,
            many368 = sym many368,
            many369 = sym many369,
            many370 = sym many370,
            many371 = sym many371,
            many372 = sym many372,
            many373 = sym many373,
            many374 = sym many374,
            many375 = sym many375,
            many376 = sym many376,
            many377 = sym many377,
            many378 = sym many378,
            many379 = sym many379,
            many380 = sym many380,
            many381 = sym many381,
            many382 = sym many382,
            many383 = sym many383,
            many384 = sym many384,
            many385 = sym many385,
            many386 = sym many386,
            many387 = sym many387,
            many388 = sym many388,
            many389 = sym many389,
            many390 = sym many390,
            many391 = sym many391,
            many392 = sym many392,
            many393 = sym many393,
            many394 = sym many394,
            many395 = sym many395,
            many396 = sym many396,
            many397 = sym many397,
            many398 = sym many398,
            many399 = sym many399,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
