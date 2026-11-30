// SPDX-License-Identifier: GPL-2.0
// The C bodies of tools/testing/selftests/bpf/progs/plain_c_arena_strsearch.c, translated
// by hand; include!d by the generated progs/plain_c_arena_strsearch.rs (scripts/naked_gen.py
// --with-c-bodies writes this file once, with stubs, and never overwrites it).
//
// From progs/arena_strsearch.rs, with its cond_break stand-in (should_break(),
// a hand-encoded may_goto) taken out of every loop: the loops are the plain
// C's. rustc has no address-space pointer type, so where clang casts an
// `__arena` pointer at each dereference, a pointer here is cast once with the
// hand-encoded addr_space_cast insn of progs/common/arena.rs (cast_kern()) and
// what is derived from it by pointer arithmetic stays an arena pointer, as in
// the twin. The twin has bpf_arena_strlen() and glob_match() as private
// functions, because a parameter type could not carry the `arena` type tag
// then; they are the C's global functions here (the generated file tags the
// parameters), a global function gets its arena argument as a scalar, and so
// glob_match() casts its arguments on entry (bpf_arena_strlen(): see there).
// test() is `static` in C and clang inlines it.

#[path = "../common/arena.rs"]
mod arena_cast;
use arena_cast::cast_kern;

// static bool test(char const __arena *pat, char const __arena *str, bool expected)
// {
//     bool match = glob_match(pat, str);
//     bool success = match == expected;
//
//     /* bpf_printk("glob_match %s %s res %d ok %d", pat, str, match, success); */
//     return success;
// }
#[inline(always)]
unsafe fn test(pat: *const u8, str: *const u8, expected: bool) -> bool {
    let r#match = glob_match(pat as *mut i8, str as *mut i8);
    let success = r#match == expected;

    success
}

// HAND: bpf_arena_strlen -- translate the C below (see the file comment)
//   __noinline int bpf_arena_strlen(const char __arena *s)
//   {
//       const char __arena *sc;
//
//       for (sc = s; *sc != '\0'; ++sc)
//           ;
//       return sc - s;
//   }
// Unlike glob_match() below, `s` is not cast once on entry: with an arena
// pointer walking the string, LLVM's loop idiom pass takes the whole loop for
// a `call strlen` (an undefined symbol). The cast is where clang has it, at
// the dereference, and `sc` and `s` stay the scalars the function was given.
#[no_mangle]
#[inline(never)]
extern "C" fn bpf_arena_strlen(s: *mut i8) -> i32 {
    unsafe {
        let s = s as *mut u8;
        let mut sc = s;

        while *cast_kern(sc) != 0 {
            sc = sc.wrapping_add(1);
        }
        (sc as usize).wrapping_sub(s as usize) as i32
    }
}

// HAND: glob_match -- translate the C below (see the file comment)
//   /**
//    * glob_match - Shell-style pattern matching, like !fnmatch(pat, str, 0)
//    * @pat: Shell-style pattern to match, e.g. "*.[ch]".
//    * @str: String to match.  The pattern must match the entire string.
//    *
//    * Perform shell-style glob matching, returning true (1) if the match
//    * succeeds, or false (0) if it fails.  Equivalent to !fnmatch(@pat, @str, 0).
//    *
//    * Pattern metacharacters are ?, *, [ and \.
//    * (And, inside character classes, !, - and ].)
//    *
//    * This is small and simple implementation intended for device blacklists
//    * where a string is matched against a number of patterns.  Thus, it
//    * does not preprocess the patterns.  It is non-recursive, and run-time
//    * is at most quadratic: strlen(@str)*strlen(@pat).
//    *
//    * An example of the worst case is glob_match("*aaaaa", "aaaaaaaaaa");
//    * it takes 6 passes over the pattern before matching the string.
//    *
//    * Like !fnmatch(@pat, @str, 0) and unlike the shell, this does NOT
//    * treat / or leading . specially; it isn't actually used for pathnames.
//    *
//    * Note that according to glob(7) (and unlike bash), character classes
//    * are complemented by a leading !; this does not support the regex-style
//    * [^a-z] syntax.
//    *
//    * An opening bracket without a matching close is matched literally.
//    */
//   __noinline bool glob_match(char const __arena *pat, char const __arena *str)
//   {
//       /*
//        * Backtrack to previous * on mismatch and retry starting one
//        * character later in the string.  Because * matches all characters
//        * (no exception for /), it can be easily proved that there's
//        * never a need to backtrack multiple levels.
//        */
//       char const __arena *back_pat = NULL, *back_str;
//
//       /*
//        * Loop over each token (character or class) in pat, matching
//        * it against the remaining unmatched tail of str.  Return false
//        * on mismatch, or true after matching the trailing nul bytes.
//        */
//       for (;;) {
//           unsigned char c = *str++;
//           unsigned char d = *pat++;
//
//           switch (d) {
//           case '?':    /* Wildcard: anything but nul */
//               if (c == '\0')
//                   return false;
//               break;
//           case '*':    /* Any-length wildcard */
//               if (*pat == '\0')    /* Optimize trailing * case */
//                   return true;
//               back_pat = pat;
//               back_str = --str;    /* Allow zero-length match */
//               break;
//           case '[': {    /* Character class */
//               bool match = false, inverted = (*pat == '!');
//               char const __arena *class = pat + inverted;
//               unsigned char a = *class++;
//
//               /*
//                * Iterate over each span in the character class.
//                * A span is either a single character a, or a
//                * range a-b.  The first span may begin with ']'.
//                */
//               do {
//                   unsigned char b = a;
//
//                   if (a == '\0')    /* Malformed */
//                       goto literal;
//
//                   if (class[0] == '-' && class[1] != ']') {
//                       b = class[1];
//
//                       if (b == '\0')
//                           goto literal;
//
//                       class += 2;
//                       /* Any special action if a > b? */
//                   }
//                   match |= (a <= c && c <= b);
//               } while ((a = *class++) != ']');
//
//               if (match == inverted)
//                   goto backtrack;
//               pat = class;
//               }
//               break;
//           case '\\':
//               d = *pat++;
//               __attribute__((__fallthrough__));
//           default:    /* Literal character */
//   literal:
//               if (c == d) {
//                   if (d == '\0')
//                       return true;
//                   break;
//               }
//   backtrack:
//               if (c == '\0' || !back_pat)
//                   return false;    /* No point continuing */
//               /* Try again from last *, one character later in str. */
//               pat = back_pat;
//               str = ++back_str;
//               break;
//           }
//       }
//       return false;
//   }
#[no_mangle]
#[inline(never)]
extern "C" fn glob_match(pat: *mut i8, str: *mut i8) -> bool {
    unsafe {
        let mut pat = cast_kern(pat) as *const u8;
        let mut str = cast_kern(str) as *const u8;
        /*
         * Backtrack to previous * on mismatch and retry starting one
         * character later in the string.  Because * matches all characters
         * (no exception for /), it can be easily proved that there's
         * never a need to backtrack multiple levels.
         */
        let mut back_pat: *const u8 = core::ptr::null();
        let mut back_str: *const u8 = core::ptr::null();

        /*
         * Loop over each token (character or class) in pat, matching
         * it against the remaining unmatched tail of str.  Return false
         * on mismatch, or true after matching the trailing nul bytes.
         */
        loop {
            let c = *str;
            str = str.add(1);
            let d = *pat;
            pat = pat.add(1);

            match d {
                b'?' => {
                    /* Wildcard: anything but nul */
                    if c == 0 {
                        return false;
                    }
                }
                b'*' => {
                    /* Any-length wildcard */
                    if *pat == 0 {
                        /* Optimize trailing * case */
                        return true;
                    }
                    back_pat = pat;
                    str = str.sub(1); /* Allow zero-length match */
                    back_str = str;
                }
                b'[' => {
                    /* Character class */
                    let inverted = *pat == b'!';
                    let mut class = if inverted { pat.add(1) } else { pat };
                    let mut a = *class;
                    class = class.add(1);
                    let mut matched = false;
                    let mut malformed = false;

                    /*
                     * Iterate over each span in the character class.
                     * A span is either a single character a, or a
                     * range a-b.  The first span may begin with ']'.
                     */
                    loop {
                        let mut b = a;

                        if a == 0 {
                            /* Malformed */
                            malformed = true;
                            break;
                        }

                        if *class == b'-' && *class.add(1) != b']' {
                            b = *class.add(1);

                            if b == 0 {
                                malformed = true;
                                break;
                            }

                            class = class.add(2);
                            /* Any special action if a > b? */
                        }
                        matched |= a <= c && c <= b;
                        a = *class;
                        class = class.add(1);
                        if a == b']' {
                            break;
                        }
                    }

                    if malformed {
                        // goto literal (d is still '[' here).
                        if c == d {
                            if d == 0 {
                                return true;
                            }
                        } else {
                            if c == 0 || back_pat.is_null() {
                                return false; /* No point continuing */
                            }
                            /* Try again from last *, one character later in str. */
                            pat = back_pat;
                            back_str = back_str.add(1);
                            str = back_str;
                        }
                    } else if matched == inverted {
                        // goto backtrack
                        if c == 0 || back_pat.is_null() {
                            return false; /* No point continuing */
                        }
                        /* Try again from last *, one character later in str. */
                        pat = back_pat;
                        back_str = back_str.add(1);
                        str = back_str;
                    } else {
                        pat = class;
                    }
                }
                b'\\' => {
                    let d2 = *pat;
                    pat = pat.add(1);
                    // fallthrough to the literal character, with the new d
                    if c == d2 {
                        if d2 == 0 {
                            return true;
                        }
                    } else {
                        if c == 0 || back_pat.is_null() {
                            return false; /* No point continuing */
                        }
                        /* Try again from last *, one character later in str. */
                        pat = back_pat;
                        back_str = back_str.add(1);
                        str = back_str;
                    }
                }
                _ => {
                    /* Literal character */
                    if c == d {
                        if d == 0 {
                            return true;
                        }
                    } else {
                        if c == 0 || back_pat.is_null() {
                            return false; /* No point continuing */
                        }
                        /* Try again from last *, one character later in str. */
                        pat = back_pat;
                        back_str = back_str.add(1);
                        str = back_str;
                    }
                }
            }
        }
    }
}

// HAND: arena_strsearch -- translate the C below (see the file comment)
//   SEC("syscall")
//   __success __retval(0) __skip_without_arena
//   int arena_strsearch(void *ctx)
//   {
//       unsigned successes = 0;
//       unsigned n = 0;
//       char const __arena *p = glob_tests;
//
//       /*
//        * Tests are jammed together in a string.  The first byte is '1'
//        * or '0' to indicate the expected outcome, or '\0' to indicate the
//        * end of the tests.  Then come two null-terminated strings: the
//        * pattern and the string to match it against.
//        */
//       while (*p) {
//           bool expected = *p++ & 1;
//           char const __arena *pat = p;
//
//           p += bpf_arena_strlen(p) + 1;
//           successes += test(pat, p, expected);
//           p += bpf_arena_strlen(p) + 1;
//           n++;
//       }
//
//       n -= successes;
//       /* bpf_printk("glob: %u self-tests passed, %u failed\n", successes, n); */
//
//       return n ? -1 : 0;
//   }
#[link_section = "syscall"]
#[no_mangle]
extern "C" fn arena_strsearch(_ctx: *mut c_void) -> i32 {
    unsafe {
        let mut successes: u32 = 0;
        let mut n: u32 = 0;
        let mut p: *const u8 = cast_kern(core::ptr::addr_of_mut!(glob_tests) as *mut u8) as *const u8;

        /*
         * Tests are jammed together in a string.  The first byte is '1'
         * or '0' to indicate the expected outcome, or '\0' to indicate the
         * end of the tests.  Then come two null-terminated strings: the
         * pattern and the string to match it against.
         */
        while *p != 0 {
            let expected = (*p & 1) != 0;
            p = p.add(1);
            let pat = p;

            let len1 = bpf_arena_strlen(p as *mut i8) as usize;
            p = p.add(len1 + 1);
            successes = successes.wrapping_add(test(pat, p, expected) as u32);
            let len2 = bpf_arena_strlen(p as *mut i8) as usize;
            p = p.add(len2 + 1);
            n = n.wrapping_add(1);
        }

        n = n.wrapping_sub(successes);
        /* bpf_printk("glob: %u self-tests passed, %u failed\n", successes, n); */

        if n != 0 {
            -1
        } else {
            0
        }
    }
}
