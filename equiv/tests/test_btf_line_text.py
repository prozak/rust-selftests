"""`// BTF_LINE_TEXT`: the object's own source embedded in its DIFile."""
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
from btf_line_text import MARKER, embed, ir_string

IR = '''!5 = !DIFile(filename: "progs/p.rs", directory: "/rust-selftests", checksumkind: CSK_MD5, checksum: "00")
!6 = !DIFile(filename: "progs/hand/p.rs", directory: "/rust-selftests", checksumkind: CSK_MD5, checksum: "11")
!7 = !DIFile(filename: "progs/p.rs/@/p.cgu.0", directory: "/rust-selftests")
'''


def test_escaping_for_an_ir_string():
    assert ir_string('asm!("r0 = 1;"); // MARK(1);\n') == 'asm!(\\22r0 = 1;\\22); // MARK(1);\\0A'
    assert ir_string("a\\b\tc") == "a\\5Cb\\09c"
    assert ir_string("é") == "\\C3\\A9"            # per UTF-8 byte
    assert ir_string("\x7f") == "\\7F"


def test_only_the_main_file_gets_the_source():
    out = embed(IR, "progs/p.rs", 'x = "1";\n')
    lines = out.splitlines()
    assert lines[0] == ('!5 = !DIFile(filename: "progs/p.rs", directory: "/rust-selftests", '
                        'checksumkind: CSK_MD5, checksum: "00", source: "x = \\221\\22;\\0A")')
    assert lines[1:] == IR.splitlines()[1:]     # the hand file, the cgu: as they were


def test_no_or_an_already_embedded_difile_is_an_error():
    with pytest.raises(ValueError, match="expected one DIFile"):
        embed(IR, "progs/q.rs", "")
    with pytest.raises(ValueError, match="source already"):
        embed(embed(IR, "progs/p.rs", ""), "progs/p.rs", "")


def test_marker_is_a_line_of_its_own():
    assert MARKER.search("// x\n// BTF_LINE_TEXT\n")
    assert not MARKER.search("// BTF_LINE_TEXT: foo\n")
    assert not MARKER.search("    // BTF_LINE_TEXT\n")
