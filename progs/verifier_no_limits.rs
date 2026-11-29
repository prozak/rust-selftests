// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_no_limits.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_no_limits.rs
// (include!d below): kptrs_1000, kptrs_1000_bad, kptrs_1000_obj_new, kptrs_500_obj_bad.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_no_limits` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: maps_100 maps_100_bad func1000 func1001 func1002 func1003 func1004 func1005 func1006 func1007 func1008 func1009 func1010 func1011 func1012 func1013 func1014 func1015 func1016 func1017 func1018 func1019 func1020 func1021 func1022 func1023 func1024 func1025 func1026 func1027 func1028 func1029 func1030 func1031 func1032 func1033 func1034 func1035 func1036 func1037 func1038 func1039 func1040 func1041 func1042 func1043 func1044 func1045 func1046 func1047 func1048 func1049 func1050 func1051 func1052 func1053 func1054 func1055 func1056 func1057 func1058 func1059 func1060 func1061 func1062 func1063 func1064 func1065 func1066 func1067 func1068 func1069 func1070 func1071 func1072 func1073 func1074 func1075 func1076 func1077 func1078 func1079 func1080 func1081 func1082 func1083 func1084 func1085 func1086 func1087 func1088 func1089 func1090 func1091 func1092 func1093 func1094 func1095 func1096 func1097 func1098 func1099 func1100 func1101 func1102 func1103 func1104 func1105 func1106 func1107 func1108 func1109 func1110 func1111 func1112 func1113 func1114 func1115 func1116 func1117 func1118 func1119 func1120 func1121 func1122 func1123 func1124 func1125 func1126 func1127 func1128 func1129 func1130 func1131 func1132 func1133 func1134 func1135 func1136 func1137 func1138 func1139 func1140 func1141 func1142 func1143 func1144 func1145 func1146 func1147 func1148 func1149 func1150 func1151 func1152 func1153 func1154 func1155 func1156 func1157 func1158 func1159 func1160 func1161 func1162 func1163 func1164 func1165 func1166 func1167 func1168 func1169 func1170 func1171 func1172 func1173 func1174 func1175 func1176 func1177 func1178 func1179 func1180 func1181 func1182 func1183 func1184 func1185 func1186 func1187 func1188 func1189 func1190 func1191 func1192 func1193 func1194 func1195 func1196 func1197 func1198 func1199 func1200 func1201 func1202 func1203 func1204 func1205 func1206 func1207 func1208 func1209 func1210 func1211 func1212 func1213 func1214 func1215 func1216 func1217 func1218 func1219 func1220 func1221 func1222 func1223 func1224 func1225 func1226 func1227 func1228 func1229 func1230 func1231 func1232 func1233 func1234 func1235 func1236 func1237 func1238 func1239 func1240 func1241 func1242 func1243 func1244 func1245 func1246 func1247 func1248 func1249 func1250 func1251 func1252 func1253 func1254 func1255 func1256 func1257 func1258 func1259 func1260 func1261 func1262 func1263 func1264 func1265 func1266 func1267 func1268 func1269 func1270 func1271 func1272 func1273 func1274 func1275 func1276 func1277 func1278 func1279 func1280 func1281 func1282 func1283 func1284 func1285 func1286 func1287 func1288 func1289 func1290 func1291 func1292 func1293 func1294 func1295 func1296 func1297 func1298 func1299 func1300 func1301 func1302 func1303 func1304 func1305 func1306 func1307 func1308 func1309 func1310 func1311 func1312 func1313 func1314 func1315 func1316 func1317 func1318 func1319 func1320 func1321 func1322 func1323 func1324 func1325 func1326 func1327 func1328 func1329 func1330 func1331 func1332 func1333 func1334 func1335 func1336 func1337 func1338 func1339 func1340 func1341 func1342 func1343 func1344 func1345 func1346 func1347 func1348 func1349 func1350 func1351 func1352 func1353 func1354 func1355 func1356 func1357 func1358 func1359 func1360 func1361 func1362 func1363 func1364 func1365 func1366 func1367 func1368 func1369 func1370 func1371 func1372 func1373 func1374 func1375 func1376 func1377 func1378 func1379 func1380 func1381 func1382 func1383 func1384 func1385 func1386 func1387 func1388 func1389 func1390 func1391 func1392 func1393 func1394 func1395 func1396 func1397 func1398 func1399 func1400 func1401 func1402 func1403 func1404 func1405 func1406 func1407 func1408 func1409 func1410 func1411 func1412 func1413 func1414 func1415 func1416 func1417 func1418 func1419 func1420 func1421 func1422 func1423 func1424 func1425 func1426 func1427 func1428 func1429 func1430 func1431 func1432 func1433 func1434 func1435 func1436 func1437 func1438 func1439 func1440 func1441 func1442 func1443 func1444 func1445 func1446 func1447 func1448 func1449 func1450 func1451 func1452 func1453 func1454 func1455 func1456 func1457 func1458 func1459 func1460 func1461 func1462 func1463 func1464 func1465 func1466 func1467 func1468 func1469 func1470 func1471 func1472 func1473 func1474 func1475 func1476 func1477 func1478 func1479 func1480 func1481 func1482 func1483 func1484 func1485 func1486 func1487 func1488 func1489 func1490 func1491 func1492 func1493 func1494 func1495 func1496 func1497 func1498 func1499 func1500 func1501 func1502 func1503 func1504 func1505 func1506 func1507 func1508 func1509 func1510 func1511 func1512 func1513 func1514 func1515 func1516 func1517 func1518 func1519 func1520 func1521 func1522 func1523 func1524 func1525 func1526 func1527 func1528 func1529 func1530 func1531 func1532 func1533 func1534 func1535 func1536 func1537 func1538 func1539 func1540 func1541 func1542 func1543 func1544 func1545 func1546 func1547 func1548 func1549 func1550 func1551 func1552 func1553 func1554 func1555 func1556 func1557 func1558 func1559 func1560 func1561 func1562 func1563 func1564 func1565 func1566 func1567 func1568 func1569 func1570 func1571 func1572 func1573 func1574 func1575 func1576 func1577 func1578 func1579 func1580 func1581 func1582 func1583 func1584 func1585 func1586 func1587 func1588 func1589 func1590 func1591 func1592 func1593 func1594 func1595 func1596 func1597 func1598 func1599 func1600 func1601 func1602 func1603 func1604 func1605 func1606 func1607 func1608 func1609 func1610 func1611 func1612 func1613 func1614 func1615 func1616 func1617 func1618 func1619 func1620 func1621 func1622 func1623 func1624 func1625 func1626 func1627 func1628 func1629 func1630 func1631 func1632 func1633 func1634 func1635 func1636 func1637 func1638 func1639 func1640 func1641 func1642 func1643 func1644 func1645 func1646 func1647 func1648 func1649 func1650 func1651 func1652 func1653 func1654 func1655 func1656 func1657 func1658 func1659 func1660 func1661 func1662 func1663 func1664 func1665 func1666 func1667 func1668 func1669 func1670 func1671 func1672 func1673 func1674 func1675 func1676 func1677 func1678 func1679 func1680 func1681 func1682 func1683 func1684 func1685 func1686 func1687 func1688 func1689 func1690 func1691 func1692 func1693 func1694 func1695 func1696 func1697 func1698 func1699 func1700 func1701 func1702 func1703 func1704 func1705 func1706 func1707 func1708 func1709 func1710 func1711 func1712 func1713 func1714 func1715 func1716 func1717 func1718 func1719 func1720 func1721 func1722 func1723 func1724 func1725 func1726 func1727 func1728 func1729 func1730 func1731 func1732 func1733 func1734 func1735 func1736 func1737 func1738 func1739 func1740 func1741 func1742 func1743 func1744 func1745 func1746 func1747 func1748 func1749 func1750 func1751 func1752 func1753 func1754 func1755 func1756 func1757 func1758 func1759 func1760 func1761 func1762 func1763 func1764 func1765 func1766 func1767 func1768 func1769 func1770 func1771 func1772 func1773 func1774 func1775 func1776 func1777 func1778 func1779 func1780 func1781 func1782 func1783 func1784 func1785 func1786 func1787 func1788 func1789 func1790 func1791 func1792 func1793 func1794 func1795 func1796 func1797 func1798 func1799 func1800 func1801 func1802 func1803 func1804 func1805 func1806 func1807 func1808 func1809 func1810 func1811 func1812 func1813 func1814 func1815 func1816 func1817 func1818 func1819 func1820 func1821 func1822 func1823 func1824 func1825 func1826 func1827 func1828 func1829 func1830 func1831 func1832 func1833 func1834 func1835 func1836 func1837 func1838 func1839 func1840 func1841 func1842 func1843 func1844 func1845 func1846 func1847 func1848 func1849 func1850 func1851 func1852 func1853 func1854 func1855 func1856 func1857 func1858 func1859 func1860 func1861 func1862 func1863 func1864 func1865 func1866 func1867 func1868 func1869 func1870 func1871 func1872 func1873 func1874 func1875 func1876 func1877 func1878 func1879 func1880 func1881 func1882 func1883 func1884 func1885 func1886 func1887 func1888 func1889 func1890 func1891 func1892 func1893 func1894 func1895 func1896 func1897 func1898 func1899 func1900 func1901 func1902 func1903 func1904 func1905 func1906 func1907 func1908 func1909 func1910 func1911 func1912 func1913 func1914 func1915 func1916 func1917 func1918 func1919 func1920 func1921 func1922 func1923 func1924 func1925 func1926 func1927 func1928 func1929 func1930 func1931 func1932 func1933 func1934 func1935 func1936 func1937 func1938 func1939 func1940 func1941 func1942 func1943 func1944 func1945 func1946 func1947 func1948 func1949 func1950 func1951 func1952 func1953 func1954 func1955 func1956 func1957 func1958 func1959 func1960 func1961 func1962 func1963 func1964 func1965 func1966 func1967 func1968 func1969 func1970 func1971 func1972 func1973 func1974 func1975 func1976 func1977 func1978 func1979 func1980 func1981 func1982 func1983 func1984 func1985 func1986 func1987 func1988 func1989 func1990 func1991 func1992 func1993 func1994 func1995 func1996 func1997 func1998 func1999 func2000 func2001 func2002 func2003 func2004 func2005 func2006 func2007 func2008 func2009 func2010 func2011 func2012 func2013 func2014 func2015 func2016 func2017 func2018 func2019 func2020 func2021 func2022 func2023 func2024 func2025 func2026 func2027 func2028 func2029 func2030 func2031 func2032 func2033 func2034 func2035 func2036 func2037 func2038 func2039 func2040 func2041 func2042 func2043 func2044 func2045 func2046 func2047 func2048 func2049 func2050 func2051 func2052 func2053 func2054 func2055 func2056 func2057 func2058 func2059 func2060 func2061 func2062 func2063 func2064 func2065 func2066 func2067 func2068 func2069 func2070 func2071 func2072 func2073 func2074 func2075 func2076 func2077 func2078 func2079 func2080 func2081 func2082 func2083 func2084 func2085 func2086 func2087 func2088 func2089 func2090 func2091 func2092 func2093 func2094 func2095 func2096 func2097 func2098 func2099 subprogs_1100 subprogs_1100_bad dead_recursion_func dead_recursion live_recursion_func live_recursion dead_tail_call_in_cb_cb dead_tail_call_in_cb live_tail_call_in_cb_cb live_tail_call_in_cb goto_out_30000 kptrs_1000 kptrs_1000_bad kptrs_1000_obj_new kptrs_500_obj_bad

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: many_kptrs_id local struct many_kptrs
// BTF_TYPE_ID: obj_kptrs_id local struct obj_kptrs

use bpf_rs_core::{bpf_map, bpf_object, btf_type_tags, test_tags};
use btf_macros::btf;
use core::ffi::c_void;

test_tags! {
    maps_100:
        __success,
        __retval("100");
    maps_100_bad:
        __failure,
        __msg("invalid access to map value, value_size=8 off=8 size=1");
    subprogs_1100:
        __success,
        __retval("1100");
    subprogs_1100_bad:
        __failure,
        __msg("invalid mem access 'scalar'");
    dead_recursion:
        __success;
    live_recursion:
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("in a tracing program");
    dead_tail_call_in_cb:
        __success,
        __retval("1");
    live_tail_call_in_cb:
        __failure,
        __msg("tail call");
    goto_out_30000:
        __success,
        __retval("0");
    kptrs_1000:
        __success,
        __retval("0");
    kptrs_1000_bad:
        __failure,
        __msg("kptr access misaligned");
    kptrs_1000_obj_new:
        __success,
        __retval("1");
    kptrs_500_obj_bad:
        __failure,
        __msg("direct access to kptr is disallowed");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    many_kptrs.first: kptr;
    one_kptr.p: kptr;
    obj_kptrs.first: kptr;
}

/// An opaque stand-in for the kernel's: only pointed at.
#[allow(non_camel_case_types)]
#[btf]
struct task_struct {}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct one_kptr {
    p: *mut task_struct,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct many_kptrs {
    x: i64,
    first: *mut task_struct,
    task: [one_kptr; 1000],
}

bpf_map! {
    jmp_table {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 2],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

bpf_map! {
    kptr_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const many_kptrs,
    }
}

#[link_section = ".data.map100"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map100: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map101"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map101: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map102"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map102: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map103"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map103: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map104"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map104: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map105"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map105: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map106"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map106: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map107"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map107: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map108"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map108: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map109"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map109: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map110"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map110: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map111"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map111: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map112"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map112: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map113"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map113: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map114"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map114: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map115"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map115: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map116"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map116: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map117"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map117: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map118"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map118: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map119"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map119: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map120"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map120: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map121"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map121: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map122"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map122: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map123"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map123: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map124"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map124: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map125"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map125: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map126"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map126: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map127"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map127: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map128"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map128: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map129"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map129: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map130"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map130: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map131"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map131: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map132"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map132: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map133"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map133: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map134"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map134: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map135"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map135: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map136"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map136: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map137"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map137: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map138"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map138: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map139"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map139: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map140"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map140: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map141"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map141: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map142"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map142: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map143"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map143: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map144"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map144: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map145"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map145: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map146"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map146: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map147"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map147: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map148"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map148: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map149"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map149: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map150"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map150: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map151"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map151: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map152"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map152: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map153"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map153: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map154"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map154: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map155"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map155: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map156"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map156: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map157"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map157: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map158"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map158: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map159"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map159: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map160"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map160: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map161"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map161: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map162"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map162: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map163"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map163: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map164"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map164: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map165"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map165: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map166"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map166: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map167"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map167: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map168"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map168: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map169"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map169: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map170"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map170: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map171"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map171: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map172"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map172: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map173"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map173: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map174"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map174: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map175"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map175: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map176"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map176: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map177"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map177: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map178"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map178: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map179"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map179: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map180"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map180: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map181"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map181: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map182"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map182: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map183"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map183: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map184"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map184: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map185"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map185: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map186"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map186: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map187"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map187: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map188"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map188: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map189"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map189: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map190"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map190: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map191"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map191: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map192"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map192: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map193"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map193: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map194"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map194: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map195"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map195: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map196"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map196: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map197"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map197: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map198"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map198: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

#[link_section = ".data.map199"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map199: [i8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];

extern "C" {
    fn bpf_task_release(a0: *mut c_void);
    fn bpf_obj_new(a0: u64) -> *mut c_void;
    fn bpf_obj_drop(a0: *mut c_void);
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: maps_100
extern "C" fn maps_100() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = map100 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map101 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map102 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map103 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map104 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map105 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map106 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map107 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map108 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map109 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map110 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map111 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map112 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map113 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map114 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map115 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map116 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map117 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map118 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map119 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map120 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map121 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map122 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map123 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map124 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map125 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map126 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map127 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map128 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map129 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map130 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map131 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map132 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map133 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map134 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map135 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map136 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map137 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map138 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map139 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map140 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map141 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map142 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map143 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map144 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map145 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map146 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map147 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map148 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map149 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map150 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map151 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map152 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map153 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map154 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map155 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map156 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map157 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map158 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map159 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map160 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map161 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map162 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map163 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map164 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map165 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map166 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map167 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map168 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map169 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map170 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map171 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map172 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map173 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map174 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map175 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map176 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map177 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map178 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map179 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map180 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map181 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map182 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map183 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map184 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map185 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map186 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map187 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map188 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map189 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map190 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map191 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map192 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map193 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map194 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map195 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map196 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map197 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map198 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map199 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: maps_100_bad
extern "C" fn maps_100_bad() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = map100 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map101 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map102 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map103 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map104 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map105 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map106 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map107 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map108 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map109 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map110 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map111 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map112 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map113 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map114 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map115 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map116 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map117 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map118 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map119 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map120 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map121 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map122 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map123 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map124 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map125 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map126 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map127 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map128 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map129 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map130 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map131 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map132 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map133 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map134 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map135 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map136 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map137 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map138 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map139 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map140 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map141 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map142 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map143 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map144 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map145 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map146 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map147 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map148 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map149 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map150 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map151 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map152 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map153 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map154 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map155 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map156 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map157 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map158 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map159 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map160 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map161 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map162 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map163 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map164 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map165 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map166 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map167 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map168 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map169 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map170 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map171 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map172 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map173 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map174 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map175 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map176 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map177 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map178 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map179 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map180 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map181 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map182 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map183 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map184 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map185 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map186 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map187 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map188 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map189 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map190 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map191 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map192 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map193 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map194 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map195 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map196 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map197 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map198 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map199 ll;",
            "r1 = *(u8 *)(r1 + 0);",
            "r0 += r1;",
            "r1 = map199 ll;",
            "r0 = *(u8 *)(r1 + 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1000
extern "C" fn func1000() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1001
extern "C" fn func1001() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1002
extern "C" fn func1002() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1003
extern "C" fn func1003() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1004
extern "C" fn func1004() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1005
extern "C" fn func1005() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1006
extern "C" fn func1006() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1007
extern "C" fn func1007() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1008
extern "C" fn func1008() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1009
extern "C" fn func1009() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1010
extern "C" fn func1010() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1011
extern "C" fn func1011() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1012
extern "C" fn func1012() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1013
extern "C" fn func1013() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1014
extern "C" fn func1014() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1015
extern "C" fn func1015() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1016
extern "C" fn func1016() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1017
extern "C" fn func1017() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1018
extern "C" fn func1018() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1019
extern "C" fn func1019() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1020
extern "C" fn func1020() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1021
extern "C" fn func1021() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1022
extern "C" fn func1022() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1023
extern "C" fn func1023() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1024
extern "C" fn func1024() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1025
extern "C" fn func1025() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1026
extern "C" fn func1026() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1027
extern "C" fn func1027() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1028
extern "C" fn func1028() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1029
extern "C" fn func1029() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1030
extern "C" fn func1030() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1031
extern "C" fn func1031() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1032
extern "C" fn func1032() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1033
extern "C" fn func1033() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1034
extern "C" fn func1034() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1035
extern "C" fn func1035() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1036
extern "C" fn func1036() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1037
extern "C" fn func1037() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1038
extern "C" fn func1038() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1039
extern "C" fn func1039() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1040
extern "C" fn func1040() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1041
extern "C" fn func1041() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1042
extern "C" fn func1042() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1043
extern "C" fn func1043() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1044
extern "C" fn func1044() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1045
extern "C" fn func1045() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1046
extern "C" fn func1046() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1047
extern "C" fn func1047() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1048
extern "C" fn func1048() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1049
extern "C" fn func1049() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1050
extern "C" fn func1050() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1051
extern "C" fn func1051() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1052
extern "C" fn func1052() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1053
extern "C" fn func1053() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1054
extern "C" fn func1054() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1055
extern "C" fn func1055() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1056
extern "C" fn func1056() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1057
extern "C" fn func1057() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1058
extern "C" fn func1058() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1059
extern "C" fn func1059() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1060
extern "C" fn func1060() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1061
extern "C" fn func1061() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1062
extern "C" fn func1062() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1063
extern "C" fn func1063() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1064
extern "C" fn func1064() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1065
extern "C" fn func1065() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1066
extern "C" fn func1066() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1067
extern "C" fn func1067() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1068
extern "C" fn func1068() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1069
extern "C" fn func1069() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1070
extern "C" fn func1070() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1071
extern "C" fn func1071() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1072
extern "C" fn func1072() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1073
extern "C" fn func1073() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1074
extern "C" fn func1074() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1075
extern "C" fn func1075() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1076
extern "C" fn func1076() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1077
extern "C" fn func1077() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1078
extern "C" fn func1078() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1079
extern "C" fn func1079() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1080
extern "C" fn func1080() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1081
extern "C" fn func1081() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1082
extern "C" fn func1082() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1083
extern "C" fn func1083() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1084
extern "C" fn func1084() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1085
extern "C" fn func1085() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1086
extern "C" fn func1086() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1087
extern "C" fn func1087() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1088
extern "C" fn func1088() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1089
extern "C" fn func1089() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1090
extern "C" fn func1090() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1091
extern "C" fn func1091() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1092
extern "C" fn func1092() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1093
extern "C" fn func1093() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1094
extern "C" fn func1094() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1095
extern "C" fn func1095() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1096
extern "C" fn func1096() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1097
extern "C" fn func1097() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1098
extern "C" fn func1098() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1099
extern "C" fn func1099() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1100
extern "C" fn func1100() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1101
extern "C" fn func1101() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1102
extern "C" fn func1102() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1103
extern "C" fn func1103() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1104
extern "C" fn func1104() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1105
extern "C" fn func1105() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1106
extern "C" fn func1106() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1107
extern "C" fn func1107() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1108
extern "C" fn func1108() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1109
extern "C" fn func1109() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1110
extern "C" fn func1110() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1111
extern "C" fn func1111() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1112
extern "C" fn func1112() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1113
extern "C" fn func1113() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1114
extern "C" fn func1114() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1115
extern "C" fn func1115() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1116
extern "C" fn func1116() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1117
extern "C" fn func1117() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1118
extern "C" fn func1118() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1119
extern "C" fn func1119() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1120
extern "C" fn func1120() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1121
extern "C" fn func1121() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1122
extern "C" fn func1122() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1123
extern "C" fn func1123() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1124
extern "C" fn func1124() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1125
extern "C" fn func1125() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1126
extern "C" fn func1126() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1127
extern "C" fn func1127() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1128
extern "C" fn func1128() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1129
extern "C" fn func1129() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1130
extern "C" fn func1130() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1131
extern "C" fn func1131() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1132
extern "C" fn func1132() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1133
extern "C" fn func1133() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1134
extern "C" fn func1134() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1135
extern "C" fn func1135() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1136
extern "C" fn func1136() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1137
extern "C" fn func1137() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1138
extern "C" fn func1138() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1139
extern "C" fn func1139() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1140
extern "C" fn func1140() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1141
extern "C" fn func1141() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1142
extern "C" fn func1142() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1143
extern "C" fn func1143() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1144
extern "C" fn func1144() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1145
extern "C" fn func1145() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1146
extern "C" fn func1146() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1147
extern "C" fn func1147() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1148
extern "C" fn func1148() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1149
extern "C" fn func1149() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1150
extern "C" fn func1150() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1151
extern "C" fn func1151() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1152
extern "C" fn func1152() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1153
extern "C" fn func1153() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1154
extern "C" fn func1154() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1155
extern "C" fn func1155() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1156
extern "C" fn func1156() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1157
extern "C" fn func1157() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1158
extern "C" fn func1158() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1159
extern "C" fn func1159() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1160
extern "C" fn func1160() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1161
extern "C" fn func1161() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1162
extern "C" fn func1162() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1163
extern "C" fn func1163() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1164
extern "C" fn func1164() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1165
extern "C" fn func1165() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1166
extern "C" fn func1166() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1167
extern "C" fn func1167() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1168
extern "C" fn func1168() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1169
extern "C" fn func1169() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1170
extern "C" fn func1170() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1171
extern "C" fn func1171() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1172
extern "C" fn func1172() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1173
extern "C" fn func1173() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1174
extern "C" fn func1174() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1175
extern "C" fn func1175() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1176
extern "C" fn func1176() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1177
extern "C" fn func1177() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1178
extern "C" fn func1178() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1179
extern "C" fn func1179() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1180
extern "C" fn func1180() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1181
extern "C" fn func1181() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1182
extern "C" fn func1182() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1183
extern "C" fn func1183() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1184
extern "C" fn func1184() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1185
extern "C" fn func1185() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1186
extern "C" fn func1186() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1187
extern "C" fn func1187() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1188
extern "C" fn func1188() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1189
extern "C" fn func1189() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1190
extern "C" fn func1190() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1191
extern "C" fn func1191() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1192
extern "C" fn func1192() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1193
extern "C" fn func1193() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1194
extern "C" fn func1194() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1195
extern "C" fn func1195() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1196
extern "C" fn func1196() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1197
extern "C" fn func1197() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1198
extern "C" fn func1198() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1199
extern "C" fn func1199() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1200
extern "C" fn func1200() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1201
extern "C" fn func1201() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1202
extern "C" fn func1202() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1203
extern "C" fn func1203() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1204
extern "C" fn func1204() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1205
extern "C" fn func1205() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1206
extern "C" fn func1206() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1207
extern "C" fn func1207() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1208
extern "C" fn func1208() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1209
extern "C" fn func1209() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1210
extern "C" fn func1210() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1211
extern "C" fn func1211() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1212
extern "C" fn func1212() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1213
extern "C" fn func1213() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1214
extern "C" fn func1214() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1215
extern "C" fn func1215() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1216
extern "C" fn func1216() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1217
extern "C" fn func1217() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1218
extern "C" fn func1218() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1219
extern "C" fn func1219() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1220
extern "C" fn func1220() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1221
extern "C" fn func1221() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1222
extern "C" fn func1222() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1223
extern "C" fn func1223() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1224
extern "C" fn func1224() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1225
extern "C" fn func1225() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1226
extern "C" fn func1226() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1227
extern "C" fn func1227() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1228
extern "C" fn func1228() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1229
extern "C" fn func1229() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1230
extern "C" fn func1230() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1231
extern "C" fn func1231() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1232
extern "C" fn func1232() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1233
extern "C" fn func1233() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1234
extern "C" fn func1234() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1235
extern "C" fn func1235() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1236
extern "C" fn func1236() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1237
extern "C" fn func1237() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1238
extern "C" fn func1238() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1239
extern "C" fn func1239() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1240
extern "C" fn func1240() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1241
extern "C" fn func1241() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1242
extern "C" fn func1242() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1243
extern "C" fn func1243() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1244
extern "C" fn func1244() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1245
extern "C" fn func1245() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1246
extern "C" fn func1246() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1247
extern "C" fn func1247() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1248
extern "C" fn func1248() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1249
extern "C" fn func1249() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1250
extern "C" fn func1250() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1251
extern "C" fn func1251() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1252
extern "C" fn func1252() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1253
extern "C" fn func1253() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1254
extern "C" fn func1254() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1255
extern "C" fn func1255() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1256
extern "C" fn func1256() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1257
extern "C" fn func1257() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1258
extern "C" fn func1258() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1259
extern "C" fn func1259() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1260
extern "C" fn func1260() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1261
extern "C" fn func1261() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1262
extern "C" fn func1262() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1263
extern "C" fn func1263() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1264
extern "C" fn func1264() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1265
extern "C" fn func1265() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1266
extern "C" fn func1266() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1267
extern "C" fn func1267() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1268
extern "C" fn func1268() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1269
extern "C" fn func1269() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1270
extern "C" fn func1270() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1271
extern "C" fn func1271() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1272
extern "C" fn func1272() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1273
extern "C" fn func1273() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1274
extern "C" fn func1274() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1275
extern "C" fn func1275() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1276
extern "C" fn func1276() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1277
extern "C" fn func1277() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1278
extern "C" fn func1278() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1279
extern "C" fn func1279() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1280
extern "C" fn func1280() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1281
extern "C" fn func1281() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1282
extern "C" fn func1282() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1283
extern "C" fn func1283() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1284
extern "C" fn func1284() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1285
extern "C" fn func1285() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1286
extern "C" fn func1286() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1287
extern "C" fn func1287() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1288
extern "C" fn func1288() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1289
extern "C" fn func1289() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1290
extern "C" fn func1290() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1291
extern "C" fn func1291() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1292
extern "C" fn func1292() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1293
extern "C" fn func1293() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1294
extern "C" fn func1294() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1295
extern "C" fn func1295() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1296
extern "C" fn func1296() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1297
extern "C" fn func1297() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1298
extern "C" fn func1298() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1299
extern "C" fn func1299() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1300
extern "C" fn func1300() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1301
extern "C" fn func1301() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1302
extern "C" fn func1302() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1303
extern "C" fn func1303() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1304
extern "C" fn func1304() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1305
extern "C" fn func1305() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1306
extern "C" fn func1306() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1307
extern "C" fn func1307() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1308
extern "C" fn func1308() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1309
extern "C" fn func1309() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1310
extern "C" fn func1310() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1311
extern "C" fn func1311() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1312
extern "C" fn func1312() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1313
extern "C" fn func1313() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1314
extern "C" fn func1314() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1315
extern "C" fn func1315() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1316
extern "C" fn func1316() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1317
extern "C" fn func1317() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1318
extern "C" fn func1318() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1319
extern "C" fn func1319() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1320
extern "C" fn func1320() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1321
extern "C" fn func1321() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1322
extern "C" fn func1322() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1323
extern "C" fn func1323() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1324
extern "C" fn func1324() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1325
extern "C" fn func1325() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1326
extern "C" fn func1326() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1327
extern "C" fn func1327() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1328
extern "C" fn func1328() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1329
extern "C" fn func1329() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1330
extern "C" fn func1330() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1331
extern "C" fn func1331() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1332
extern "C" fn func1332() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1333
extern "C" fn func1333() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1334
extern "C" fn func1334() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1335
extern "C" fn func1335() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1336
extern "C" fn func1336() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1337
extern "C" fn func1337() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1338
extern "C" fn func1338() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1339
extern "C" fn func1339() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1340
extern "C" fn func1340() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1341
extern "C" fn func1341() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1342
extern "C" fn func1342() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1343
extern "C" fn func1343() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1344
extern "C" fn func1344() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1345
extern "C" fn func1345() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1346
extern "C" fn func1346() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1347
extern "C" fn func1347() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1348
extern "C" fn func1348() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1349
extern "C" fn func1349() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1350
extern "C" fn func1350() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1351
extern "C" fn func1351() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1352
extern "C" fn func1352() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1353
extern "C" fn func1353() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1354
extern "C" fn func1354() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1355
extern "C" fn func1355() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1356
extern "C" fn func1356() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1357
extern "C" fn func1357() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1358
extern "C" fn func1358() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1359
extern "C" fn func1359() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1360
extern "C" fn func1360() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1361
extern "C" fn func1361() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1362
extern "C" fn func1362() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1363
extern "C" fn func1363() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1364
extern "C" fn func1364() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1365
extern "C" fn func1365() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1366
extern "C" fn func1366() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1367
extern "C" fn func1367() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1368
extern "C" fn func1368() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1369
extern "C" fn func1369() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1370
extern "C" fn func1370() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1371
extern "C" fn func1371() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1372
extern "C" fn func1372() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1373
extern "C" fn func1373() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1374
extern "C" fn func1374() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1375
extern "C" fn func1375() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1376
extern "C" fn func1376() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1377
extern "C" fn func1377() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1378
extern "C" fn func1378() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1379
extern "C" fn func1379() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1380
extern "C" fn func1380() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1381
extern "C" fn func1381() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1382
extern "C" fn func1382() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1383
extern "C" fn func1383() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1384
extern "C" fn func1384() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1385
extern "C" fn func1385() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1386
extern "C" fn func1386() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1387
extern "C" fn func1387() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1388
extern "C" fn func1388() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1389
extern "C" fn func1389() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1390
extern "C" fn func1390() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1391
extern "C" fn func1391() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1392
extern "C" fn func1392() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1393
extern "C" fn func1393() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1394
extern "C" fn func1394() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1395
extern "C" fn func1395() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1396
extern "C" fn func1396() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1397
extern "C" fn func1397() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1398
extern "C" fn func1398() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1399
extern "C" fn func1399() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1400
extern "C" fn func1400() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1401
extern "C" fn func1401() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1402
extern "C" fn func1402() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1403
extern "C" fn func1403() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1404
extern "C" fn func1404() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1405
extern "C" fn func1405() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1406
extern "C" fn func1406() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1407
extern "C" fn func1407() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1408
extern "C" fn func1408() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1409
extern "C" fn func1409() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1410
extern "C" fn func1410() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1411
extern "C" fn func1411() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1412
extern "C" fn func1412() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1413
extern "C" fn func1413() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1414
extern "C" fn func1414() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1415
extern "C" fn func1415() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1416
extern "C" fn func1416() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1417
extern "C" fn func1417() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1418
extern "C" fn func1418() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1419
extern "C" fn func1419() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1420
extern "C" fn func1420() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1421
extern "C" fn func1421() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1422
extern "C" fn func1422() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1423
extern "C" fn func1423() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1424
extern "C" fn func1424() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1425
extern "C" fn func1425() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1426
extern "C" fn func1426() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1427
extern "C" fn func1427() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1428
extern "C" fn func1428() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1429
extern "C" fn func1429() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1430
extern "C" fn func1430() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1431
extern "C" fn func1431() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1432
extern "C" fn func1432() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1433
extern "C" fn func1433() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1434
extern "C" fn func1434() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1435
extern "C" fn func1435() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1436
extern "C" fn func1436() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1437
extern "C" fn func1437() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1438
extern "C" fn func1438() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1439
extern "C" fn func1439() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1440
extern "C" fn func1440() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1441
extern "C" fn func1441() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1442
extern "C" fn func1442() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1443
extern "C" fn func1443() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1444
extern "C" fn func1444() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1445
extern "C" fn func1445() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1446
extern "C" fn func1446() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1447
extern "C" fn func1447() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1448
extern "C" fn func1448() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1449
extern "C" fn func1449() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1450
extern "C" fn func1450() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1451
extern "C" fn func1451() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1452
extern "C" fn func1452() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1453
extern "C" fn func1453() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1454
extern "C" fn func1454() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1455
extern "C" fn func1455() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1456
extern "C" fn func1456() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1457
extern "C" fn func1457() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1458
extern "C" fn func1458() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1459
extern "C" fn func1459() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1460
extern "C" fn func1460() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1461
extern "C" fn func1461() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1462
extern "C" fn func1462() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1463
extern "C" fn func1463() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1464
extern "C" fn func1464() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1465
extern "C" fn func1465() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1466
extern "C" fn func1466() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1467
extern "C" fn func1467() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1468
extern "C" fn func1468() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1469
extern "C" fn func1469() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1470
extern "C" fn func1470() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1471
extern "C" fn func1471() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1472
extern "C" fn func1472() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1473
extern "C" fn func1473() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1474
extern "C" fn func1474() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1475
extern "C" fn func1475() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1476
extern "C" fn func1476() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1477
extern "C" fn func1477() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1478
extern "C" fn func1478() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1479
extern "C" fn func1479() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1480
extern "C" fn func1480() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1481
extern "C" fn func1481() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1482
extern "C" fn func1482() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1483
extern "C" fn func1483() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1484
extern "C" fn func1484() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1485
extern "C" fn func1485() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1486
extern "C" fn func1486() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1487
extern "C" fn func1487() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1488
extern "C" fn func1488() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1489
extern "C" fn func1489() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1490
extern "C" fn func1490() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1491
extern "C" fn func1491() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1492
extern "C" fn func1492() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1493
extern "C" fn func1493() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1494
extern "C" fn func1494() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1495
extern "C" fn func1495() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1496
extern "C" fn func1496() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1497
extern "C" fn func1497() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1498
extern "C" fn func1498() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1499
extern "C" fn func1499() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1500
extern "C" fn func1500() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1501
extern "C" fn func1501() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1502
extern "C" fn func1502() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1503
extern "C" fn func1503() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1504
extern "C" fn func1504() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1505
extern "C" fn func1505() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1506
extern "C" fn func1506() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1507
extern "C" fn func1507() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1508
extern "C" fn func1508() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1509
extern "C" fn func1509() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1510
extern "C" fn func1510() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1511
extern "C" fn func1511() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1512
extern "C" fn func1512() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1513
extern "C" fn func1513() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1514
extern "C" fn func1514() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1515
extern "C" fn func1515() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1516
extern "C" fn func1516() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1517
extern "C" fn func1517() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1518
extern "C" fn func1518() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1519
extern "C" fn func1519() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1520
extern "C" fn func1520() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1521
extern "C" fn func1521() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1522
extern "C" fn func1522() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1523
extern "C" fn func1523() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1524
extern "C" fn func1524() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1525
extern "C" fn func1525() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1526
extern "C" fn func1526() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1527
extern "C" fn func1527() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1528
extern "C" fn func1528() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1529
extern "C" fn func1529() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1530
extern "C" fn func1530() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1531
extern "C" fn func1531() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1532
extern "C" fn func1532() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1533
extern "C" fn func1533() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1534
extern "C" fn func1534() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1535
extern "C" fn func1535() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1536
extern "C" fn func1536() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1537
extern "C" fn func1537() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1538
extern "C" fn func1538() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1539
extern "C" fn func1539() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1540
extern "C" fn func1540() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1541
extern "C" fn func1541() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1542
extern "C" fn func1542() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1543
extern "C" fn func1543() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1544
extern "C" fn func1544() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1545
extern "C" fn func1545() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1546
extern "C" fn func1546() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1547
extern "C" fn func1547() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1548
extern "C" fn func1548() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1549
extern "C" fn func1549() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1550
extern "C" fn func1550() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1551
extern "C" fn func1551() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1552
extern "C" fn func1552() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1553
extern "C" fn func1553() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1554
extern "C" fn func1554() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1555
extern "C" fn func1555() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1556
extern "C" fn func1556() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1557
extern "C" fn func1557() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1558
extern "C" fn func1558() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1559
extern "C" fn func1559() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1560
extern "C" fn func1560() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1561
extern "C" fn func1561() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1562
extern "C" fn func1562() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1563
extern "C" fn func1563() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1564
extern "C" fn func1564() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1565
extern "C" fn func1565() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1566
extern "C" fn func1566() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1567
extern "C" fn func1567() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1568
extern "C" fn func1568() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1569
extern "C" fn func1569() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1570
extern "C" fn func1570() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1571
extern "C" fn func1571() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1572
extern "C" fn func1572() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1573
extern "C" fn func1573() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1574
extern "C" fn func1574() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1575
extern "C" fn func1575() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1576
extern "C" fn func1576() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1577
extern "C" fn func1577() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1578
extern "C" fn func1578() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1579
extern "C" fn func1579() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1580
extern "C" fn func1580() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1581
extern "C" fn func1581() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1582
extern "C" fn func1582() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1583
extern "C" fn func1583() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1584
extern "C" fn func1584() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1585
extern "C" fn func1585() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1586
extern "C" fn func1586() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1587
extern "C" fn func1587() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1588
extern "C" fn func1588() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1589
extern "C" fn func1589() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1590
extern "C" fn func1590() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1591
extern "C" fn func1591() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1592
extern "C" fn func1592() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1593
extern "C" fn func1593() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1594
extern "C" fn func1594() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1595
extern "C" fn func1595() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1596
extern "C" fn func1596() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1597
extern "C" fn func1597() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1598
extern "C" fn func1598() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1599
extern "C" fn func1599() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1600
extern "C" fn func1600() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1601
extern "C" fn func1601() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1602
extern "C" fn func1602() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1603
extern "C" fn func1603() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1604
extern "C" fn func1604() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1605
extern "C" fn func1605() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1606
extern "C" fn func1606() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1607
extern "C" fn func1607() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1608
extern "C" fn func1608() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1609
extern "C" fn func1609() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1610
extern "C" fn func1610() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1611
extern "C" fn func1611() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1612
extern "C" fn func1612() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1613
extern "C" fn func1613() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1614
extern "C" fn func1614() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1615
extern "C" fn func1615() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1616
extern "C" fn func1616() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1617
extern "C" fn func1617() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1618
extern "C" fn func1618() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1619
extern "C" fn func1619() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1620
extern "C" fn func1620() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1621
extern "C" fn func1621() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1622
extern "C" fn func1622() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1623
extern "C" fn func1623() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1624
extern "C" fn func1624() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1625
extern "C" fn func1625() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1626
extern "C" fn func1626() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1627
extern "C" fn func1627() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1628
extern "C" fn func1628() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1629
extern "C" fn func1629() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1630
extern "C" fn func1630() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1631
extern "C" fn func1631() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1632
extern "C" fn func1632() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1633
extern "C" fn func1633() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1634
extern "C" fn func1634() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1635
extern "C" fn func1635() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1636
extern "C" fn func1636() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1637
extern "C" fn func1637() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1638
extern "C" fn func1638() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1639
extern "C" fn func1639() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1640
extern "C" fn func1640() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1641
extern "C" fn func1641() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1642
extern "C" fn func1642() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1643
extern "C" fn func1643() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1644
extern "C" fn func1644() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1645
extern "C" fn func1645() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1646
extern "C" fn func1646() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1647
extern "C" fn func1647() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1648
extern "C" fn func1648() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1649
extern "C" fn func1649() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1650
extern "C" fn func1650() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1651
extern "C" fn func1651() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1652
extern "C" fn func1652() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1653
extern "C" fn func1653() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1654
extern "C" fn func1654() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1655
extern "C" fn func1655() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1656
extern "C" fn func1656() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1657
extern "C" fn func1657() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1658
extern "C" fn func1658() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1659
extern "C" fn func1659() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1660
extern "C" fn func1660() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1661
extern "C" fn func1661() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1662
extern "C" fn func1662() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1663
extern "C" fn func1663() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1664
extern "C" fn func1664() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1665
extern "C" fn func1665() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1666
extern "C" fn func1666() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1667
extern "C" fn func1667() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1668
extern "C" fn func1668() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1669
extern "C" fn func1669() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1670
extern "C" fn func1670() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1671
extern "C" fn func1671() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1672
extern "C" fn func1672() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1673
extern "C" fn func1673() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1674
extern "C" fn func1674() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1675
extern "C" fn func1675() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1676
extern "C" fn func1676() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1677
extern "C" fn func1677() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1678
extern "C" fn func1678() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1679
extern "C" fn func1679() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1680
extern "C" fn func1680() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1681
extern "C" fn func1681() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1682
extern "C" fn func1682() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1683
extern "C" fn func1683() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1684
extern "C" fn func1684() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1685
extern "C" fn func1685() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1686
extern "C" fn func1686() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1687
extern "C" fn func1687() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1688
extern "C" fn func1688() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1689
extern "C" fn func1689() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1690
extern "C" fn func1690() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1691
extern "C" fn func1691() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1692
extern "C" fn func1692() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1693
extern "C" fn func1693() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1694
extern "C" fn func1694() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1695
extern "C" fn func1695() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1696
extern "C" fn func1696() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1697
extern "C" fn func1697() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1698
extern "C" fn func1698() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1699
extern "C" fn func1699() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1700
extern "C" fn func1700() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1701
extern "C" fn func1701() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1702
extern "C" fn func1702() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1703
extern "C" fn func1703() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1704
extern "C" fn func1704() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1705
extern "C" fn func1705() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1706
extern "C" fn func1706() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1707
extern "C" fn func1707() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1708
extern "C" fn func1708() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1709
extern "C" fn func1709() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1710
extern "C" fn func1710() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1711
extern "C" fn func1711() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1712
extern "C" fn func1712() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1713
extern "C" fn func1713() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1714
extern "C" fn func1714() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1715
extern "C" fn func1715() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1716
extern "C" fn func1716() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1717
extern "C" fn func1717() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1718
extern "C" fn func1718() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1719
extern "C" fn func1719() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1720
extern "C" fn func1720() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1721
extern "C" fn func1721() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1722
extern "C" fn func1722() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1723
extern "C" fn func1723() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1724
extern "C" fn func1724() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1725
extern "C" fn func1725() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1726
extern "C" fn func1726() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1727
extern "C" fn func1727() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1728
extern "C" fn func1728() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1729
extern "C" fn func1729() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1730
extern "C" fn func1730() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1731
extern "C" fn func1731() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1732
extern "C" fn func1732() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1733
extern "C" fn func1733() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1734
extern "C" fn func1734() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1735
extern "C" fn func1735() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1736
extern "C" fn func1736() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1737
extern "C" fn func1737() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1738
extern "C" fn func1738() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1739
extern "C" fn func1739() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1740
extern "C" fn func1740() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1741
extern "C" fn func1741() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1742
extern "C" fn func1742() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1743
extern "C" fn func1743() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1744
extern "C" fn func1744() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1745
extern "C" fn func1745() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1746
extern "C" fn func1746() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1747
extern "C" fn func1747() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1748
extern "C" fn func1748() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1749
extern "C" fn func1749() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1750
extern "C" fn func1750() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1751
extern "C" fn func1751() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1752
extern "C" fn func1752() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1753
extern "C" fn func1753() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1754
extern "C" fn func1754() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1755
extern "C" fn func1755() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1756
extern "C" fn func1756() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1757
extern "C" fn func1757() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1758
extern "C" fn func1758() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1759
extern "C" fn func1759() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1760
extern "C" fn func1760() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1761
extern "C" fn func1761() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1762
extern "C" fn func1762() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1763
extern "C" fn func1763() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1764
extern "C" fn func1764() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1765
extern "C" fn func1765() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1766
extern "C" fn func1766() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1767
extern "C" fn func1767() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1768
extern "C" fn func1768() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1769
extern "C" fn func1769() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1770
extern "C" fn func1770() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1771
extern "C" fn func1771() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1772
extern "C" fn func1772() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1773
extern "C" fn func1773() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1774
extern "C" fn func1774() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1775
extern "C" fn func1775() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1776
extern "C" fn func1776() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1777
extern "C" fn func1777() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1778
extern "C" fn func1778() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1779
extern "C" fn func1779() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1780
extern "C" fn func1780() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1781
extern "C" fn func1781() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1782
extern "C" fn func1782() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1783
extern "C" fn func1783() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1784
extern "C" fn func1784() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1785
extern "C" fn func1785() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1786
extern "C" fn func1786() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1787
extern "C" fn func1787() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1788
extern "C" fn func1788() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1789
extern "C" fn func1789() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1790
extern "C" fn func1790() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1791
extern "C" fn func1791() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1792
extern "C" fn func1792() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1793
extern "C" fn func1793() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1794
extern "C" fn func1794() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1795
extern "C" fn func1795() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1796
extern "C" fn func1796() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1797
extern "C" fn func1797() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1798
extern "C" fn func1798() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1799
extern "C" fn func1799() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1800
extern "C" fn func1800() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1801
extern "C" fn func1801() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1802
extern "C" fn func1802() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1803
extern "C" fn func1803() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1804
extern "C" fn func1804() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1805
extern "C" fn func1805() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1806
extern "C" fn func1806() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1807
extern "C" fn func1807() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1808
extern "C" fn func1808() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1809
extern "C" fn func1809() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1810
extern "C" fn func1810() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1811
extern "C" fn func1811() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1812
extern "C" fn func1812() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1813
extern "C" fn func1813() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1814
extern "C" fn func1814() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1815
extern "C" fn func1815() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1816
extern "C" fn func1816() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1817
extern "C" fn func1817() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1818
extern "C" fn func1818() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1819
extern "C" fn func1819() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1820
extern "C" fn func1820() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1821
extern "C" fn func1821() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1822
extern "C" fn func1822() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1823
extern "C" fn func1823() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1824
extern "C" fn func1824() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1825
extern "C" fn func1825() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1826
extern "C" fn func1826() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1827
extern "C" fn func1827() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1828
extern "C" fn func1828() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1829
extern "C" fn func1829() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1830
extern "C" fn func1830() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1831
extern "C" fn func1831() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1832
extern "C" fn func1832() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1833
extern "C" fn func1833() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1834
extern "C" fn func1834() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1835
extern "C" fn func1835() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1836
extern "C" fn func1836() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1837
extern "C" fn func1837() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1838
extern "C" fn func1838() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1839
extern "C" fn func1839() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1840
extern "C" fn func1840() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1841
extern "C" fn func1841() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1842
extern "C" fn func1842() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1843
extern "C" fn func1843() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1844
extern "C" fn func1844() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1845
extern "C" fn func1845() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1846
extern "C" fn func1846() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1847
extern "C" fn func1847() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1848
extern "C" fn func1848() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1849
extern "C" fn func1849() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1850
extern "C" fn func1850() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1851
extern "C" fn func1851() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1852
extern "C" fn func1852() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1853
extern "C" fn func1853() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1854
extern "C" fn func1854() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1855
extern "C" fn func1855() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1856
extern "C" fn func1856() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1857
extern "C" fn func1857() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1858
extern "C" fn func1858() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1859
extern "C" fn func1859() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1860
extern "C" fn func1860() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1861
extern "C" fn func1861() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1862
extern "C" fn func1862() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1863
extern "C" fn func1863() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1864
extern "C" fn func1864() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1865
extern "C" fn func1865() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1866
extern "C" fn func1866() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1867
extern "C" fn func1867() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1868
extern "C" fn func1868() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1869
extern "C" fn func1869() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1870
extern "C" fn func1870() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1871
extern "C" fn func1871() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1872
extern "C" fn func1872() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1873
extern "C" fn func1873() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1874
extern "C" fn func1874() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1875
extern "C" fn func1875() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1876
extern "C" fn func1876() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1877
extern "C" fn func1877() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1878
extern "C" fn func1878() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1879
extern "C" fn func1879() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1880
extern "C" fn func1880() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1881
extern "C" fn func1881() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1882
extern "C" fn func1882() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1883
extern "C" fn func1883() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1884
extern "C" fn func1884() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1885
extern "C" fn func1885() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1886
extern "C" fn func1886() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1887
extern "C" fn func1887() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1888
extern "C" fn func1888() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1889
extern "C" fn func1889() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1890
extern "C" fn func1890() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1891
extern "C" fn func1891() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1892
extern "C" fn func1892() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1893
extern "C" fn func1893() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1894
extern "C" fn func1894() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1895
extern "C" fn func1895() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1896
extern "C" fn func1896() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1897
extern "C" fn func1897() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1898
extern "C" fn func1898() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1899
extern "C" fn func1899() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1900
extern "C" fn func1900() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1901
extern "C" fn func1901() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1902
extern "C" fn func1902() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1903
extern "C" fn func1903() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1904
extern "C" fn func1904() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1905
extern "C" fn func1905() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1906
extern "C" fn func1906() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1907
extern "C" fn func1907() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1908
extern "C" fn func1908() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1909
extern "C" fn func1909() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1910
extern "C" fn func1910() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1911
extern "C" fn func1911() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1912
extern "C" fn func1912() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1913
extern "C" fn func1913() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1914
extern "C" fn func1914() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1915
extern "C" fn func1915() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1916
extern "C" fn func1916() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1917
extern "C" fn func1917() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1918
extern "C" fn func1918() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1919
extern "C" fn func1919() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1920
extern "C" fn func1920() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1921
extern "C" fn func1921() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1922
extern "C" fn func1922() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1923
extern "C" fn func1923() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1924
extern "C" fn func1924() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1925
extern "C" fn func1925() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1926
extern "C" fn func1926() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1927
extern "C" fn func1927() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1928
extern "C" fn func1928() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1929
extern "C" fn func1929() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1930
extern "C" fn func1930() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1931
extern "C" fn func1931() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1932
extern "C" fn func1932() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1933
extern "C" fn func1933() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1934
extern "C" fn func1934() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1935
extern "C" fn func1935() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1936
extern "C" fn func1936() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1937
extern "C" fn func1937() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1938
extern "C" fn func1938() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1939
extern "C" fn func1939() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1940
extern "C" fn func1940() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1941
extern "C" fn func1941() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1942
extern "C" fn func1942() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1943
extern "C" fn func1943() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1944
extern "C" fn func1944() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1945
extern "C" fn func1945() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1946
extern "C" fn func1946() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1947
extern "C" fn func1947() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1948
extern "C" fn func1948() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1949
extern "C" fn func1949() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1950
extern "C" fn func1950() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1951
extern "C" fn func1951() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1952
extern "C" fn func1952() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1953
extern "C" fn func1953() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1954
extern "C" fn func1954() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1955
extern "C" fn func1955() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1956
extern "C" fn func1956() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1957
extern "C" fn func1957() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1958
extern "C" fn func1958() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1959
extern "C" fn func1959() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1960
extern "C" fn func1960() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1961
extern "C" fn func1961() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1962
extern "C" fn func1962() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1963
extern "C" fn func1963() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1964
extern "C" fn func1964() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1965
extern "C" fn func1965() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1966
extern "C" fn func1966() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1967
extern "C" fn func1967() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1968
extern "C" fn func1968() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1969
extern "C" fn func1969() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1970
extern "C" fn func1970() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1971
extern "C" fn func1971() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1972
extern "C" fn func1972() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1973
extern "C" fn func1973() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1974
extern "C" fn func1974() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1975
extern "C" fn func1975() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1976
extern "C" fn func1976() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1977
extern "C" fn func1977() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1978
extern "C" fn func1978() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1979
extern "C" fn func1979() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1980
extern "C" fn func1980() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1981
extern "C" fn func1981() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1982
extern "C" fn func1982() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1983
extern "C" fn func1983() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1984
extern "C" fn func1984() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1985
extern "C" fn func1985() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1986
extern "C" fn func1986() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1987
extern "C" fn func1987() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1988
extern "C" fn func1988() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1989
extern "C" fn func1989() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1990
extern "C" fn func1990() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1991
extern "C" fn func1991() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1992
extern "C" fn func1992() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1993
extern "C" fn func1993() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1994
extern "C" fn func1994() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1995
extern "C" fn func1995() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1996
extern "C" fn func1996() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1997
extern "C" fn func1997() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1998
extern "C" fn func1998() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func1999
extern "C" fn func1999() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2000
extern "C" fn func2000() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2001
extern "C" fn func2001() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2002
extern "C" fn func2002() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2003
extern "C" fn func2003() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2004
extern "C" fn func2004() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2005
extern "C" fn func2005() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2006
extern "C" fn func2006() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2007
extern "C" fn func2007() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2008
extern "C" fn func2008() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2009
extern "C" fn func2009() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2010
extern "C" fn func2010() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2011
extern "C" fn func2011() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2012
extern "C" fn func2012() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2013
extern "C" fn func2013() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2014
extern "C" fn func2014() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2015
extern "C" fn func2015() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2016
extern "C" fn func2016() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2017
extern "C" fn func2017() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2018
extern "C" fn func2018() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2019
extern "C" fn func2019() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2020
extern "C" fn func2020() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2021
extern "C" fn func2021() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2022
extern "C" fn func2022() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2023
extern "C" fn func2023() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2024
extern "C" fn func2024() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2025
extern "C" fn func2025() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2026
extern "C" fn func2026() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2027
extern "C" fn func2027() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2028
extern "C" fn func2028() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2029
extern "C" fn func2029() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2030
extern "C" fn func2030() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2031
extern "C" fn func2031() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2032
extern "C" fn func2032() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2033
extern "C" fn func2033() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2034
extern "C" fn func2034() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2035
extern "C" fn func2035() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2036
extern "C" fn func2036() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2037
extern "C" fn func2037() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2038
extern "C" fn func2038() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2039
extern "C" fn func2039() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2040
extern "C" fn func2040() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2041
extern "C" fn func2041() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2042
extern "C" fn func2042() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2043
extern "C" fn func2043() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2044
extern "C" fn func2044() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2045
extern "C" fn func2045() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2046
extern "C" fn func2046() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2047
extern "C" fn func2047() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2048
extern "C" fn func2048() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2049
extern "C" fn func2049() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2050
extern "C" fn func2050() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2051
extern "C" fn func2051() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2052
extern "C" fn func2052() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2053
extern "C" fn func2053() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2054
extern "C" fn func2054() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2055
extern "C" fn func2055() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2056
extern "C" fn func2056() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2057
extern "C" fn func2057() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2058
extern "C" fn func2058() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2059
extern "C" fn func2059() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2060
extern "C" fn func2060() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2061
extern "C" fn func2061() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2062
extern "C" fn func2062() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2063
extern "C" fn func2063() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2064
extern "C" fn func2064() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2065
extern "C" fn func2065() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2066
extern "C" fn func2066() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2067
extern "C" fn func2067() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2068
extern "C" fn func2068() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2069
extern "C" fn func2069() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2070
extern "C" fn func2070() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2071
extern "C" fn func2071() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2072
extern "C" fn func2072() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2073
extern "C" fn func2073() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2074
extern "C" fn func2074() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2075
extern "C" fn func2075() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2076
extern "C" fn func2076() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2077
extern "C" fn func2077() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2078
extern "C" fn func2078() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2079
extern "C" fn func2079() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2080
extern "C" fn func2080() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2081
extern "C" fn func2081() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2082
extern "C" fn func2082() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2083
extern "C" fn func2083() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2084
extern "C" fn func2084() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2085
extern "C" fn func2085() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2086
extern "C" fn func2086() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2087
extern "C" fn func2087() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2088
extern "C" fn func2088() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2089
extern "C" fn func2089() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2090
extern "C" fn func2090() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2091
extern "C" fn func2091() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2092
extern "C" fn func2092() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2093
extern "C" fn func2093() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2094
extern "C" fn func2094() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2095
extern "C" fn func2095() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2096
extern "C" fn func2096() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2097
extern "C" fn func2097() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2098
extern "C" fn func2098() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: func2099
extern "C" fn func2099() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += 1;",
            "r2 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprogs_1100
extern "C" fn subprogs_1100() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = r0;",
            "call {func1000};",
            "r1 = r0;",
            "call {func1001};",
            "r1 = r0;",
            "call {func1002};",
            "r1 = r0;",
            "call {func1003};",
            "r1 = r0;",
            "call {func1004};",
            "r1 = r0;",
            "call {func1005};",
            "r1 = r0;",
            "call {func1006};",
            "r1 = r0;",
            "call {func1007};",
            "r1 = r0;",
            "call {func1008};",
            "r1 = r0;",
            "call {func1009};",
            "r1 = r0;",
            "call {func1010};",
            "r1 = r0;",
            "call {func1011};",
            "r1 = r0;",
            "call {func1012};",
            "r1 = r0;",
            "call {func1013};",
            "r1 = r0;",
            "call {func1014};",
            "r1 = r0;",
            "call {func1015};",
            "r1 = r0;",
            "call {func1016};",
            "r1 = r0;",
            "call {func1017};",
            "r1 = r0;",
            "call {func1018};",
            "r1 = r0;",
            "call {func1019};",
            "r1 = r0;",
            "call {func1020};",
            "r1 = r0;",
            "call {func1021};",
            "r1 = r0;",
            "call {func1022};",
            "r1 = r0;",
            "call {func1023};",
            "r1 = r0;",
            "call {func1024};",
            "r1 = r0;",
            "call {func1025};",
            "r1 = r0;",
            "call {func1026};",
            "r1 = r0;",
            "call {func1027};",
            "r1 = r0;",
            "call {func1028};",
            "r1 = r0;",
            "call {func1029};",
            "r1 = r0;",
            "call {func1030};",
            "r1 = r0;",
            "call {func1031};",
            "r1 = r0;",
            "call {func1032};",
            "r1 = r0;",
            "call {func1033};",
            "r1 = r0;",
            "call {func1034};",
            "r1 = r0;",
            "call {func1035};",
            "r1 = r0;",
            "call {func1036};",
            "r1 = r0;",
            "call {func1037};",
            "r1 = r0;",
            "call {func1038};",
            "r1 = r0;",
            "call {func1039};",
            "r1 = r0;",
            "call {func1040};",
            "r1 = r0;",
            "call {func1041};",
            "r1 = r0;",
            "call {func1042};",
            "r1 = r0;",
            "call {func1043};",
            "r1 = r0;",
            "call {func1044};",
            "r1 = r0;",
            "call {func1045};",
            "r1 = r0;",
            "call {func1046};",
            "r1 = r0;",
            "call {func1047};",
            "r1 = r0;",
            "call {func1048};",
            "r1 = r0;",
            "call {func1049};",
            "r1 = r0;",
            "call {func1050};",
            "r1 = r0;",
            "call {func1051};",
            "r1 = r0;",
            "call {func1052};",
            "r1 = r0;",
            "call {func1053};",
            "r1 = r0;",
            "call {func1054};",
            "r1 = r0;",
            "call {func1055};",
            "r1 = r0;",
            "call {func1056};",
            "r1 = r0;",
            "call {func1057};",
            "r1 = r0;",
            "call {func1058};",
            "r1 = r0;",
            "call {func1059};",
            "r1 = r0;",
            "call {func1060};",
            "r1 = r0;",
            "call {func1061};",
            "r1 = r0;",
            "call {func1062};",
            "r1 = r0;",
            "call {func1063};",
            "r1 = r0;",
            "call {func1064};",
            "r1 = r0;",
            "call {func1065};",
            "r1 = r0;",
            "call {func1066};",
            "r1 = r0;",
            "call {func1067};",
            "r1 = r0;",
            "call {func1068};",
            "r1 = r0;",
            "call {func1069};",
            "r1 = r0;",
            "call {func1070};",
            "r1 = r0;",
            "call {func1071};",
            "r1 = r0;",
            "call {func1072};",
            "r1 = r0;",
            "call {func1073};",
            "r1 = r0;",
            "call {func1074};",
            "r1 = r0;",
            "call {func1075};",
            "r1 = r0;",
            "call {func1076};",
            "r1 = r0;",
            "call {func1077};",
            "r1 = r0;",
            "call {func1078};",
            "r1 = r0;",
            "call {func1079};",
            "r1 = r0;",
            "call {func1080};",
            "r1 = r0;",
            "call {func1081};",
            "r1 = r0;",
            "call {func1082};",
            "r1 = r0;",
            "call {func1083};",
            "r1 = r0;",
            "call {func1084};",
            "r1 = r0;",
            "call {func1085};",
            "r1 = r0;",
            "call {func1086};",
            "r1 = r0;",
            "call {func1087};",
            "r1 = r0;",
            "call {func1088};",
            "r1 = r0;",
            "call {func1089};",
            "r1 = r0;",
            "call {func1090};",
            "r1 = r0;",
            "call {func1091};",
            "r1 = r0;",
            "call {func1092};",
            "r1 = r0;",
            "call {func1093};",
            "r1 = r0;",
            "call {func1094};",
            "r1 = r0;",
            "call {func1095};",
            "r1 = r0;",
            "call {func1096};",
            "r1 = r0;",
            "call {func1097};",
            "r1 = r0;",
            "call {func1098};",
            "r1 = r0;",
            "call {func1099};",
            "r1 = r0;",
            "call {func1100};",
            "r1 = r0;",
            "call {func1101};",
            "r1 = r0;",
            "call {func1102};",
            "r1 = r0;",
            "call {func1103};",
            "r1 = r0;",
            "call {func1104};",
            "r1 = r0;",
            "call {func1105};",
            "r1 = r0;",
            "call {func1106};",
            "r1 = r0;",
            "call {func1107};",
            "r1 = r0;",
            "call {func1108};",
            "r1 = r0;",
            "call {func1109};",
            "r1 = r0;",
            "call {func1110};",
            "r1 = r0;",
            "call {func1111};",
            "r1 = r0;",
            "call {func1112};",
            "r1 = r0;",
            "call {func1113};",
            "r1 = r0;",
            "call {func1114};",
            "r1 = r0;",
            "call {func1115};",
            "r1 = r0;",
            "call {func1116};",
            "r1 = r0;",
            "call {func1117};",
            "r1 = r0;",
            "call {func1118};",
            "r1 = r0;",
            "call {func1119};",
            "r1 = r0;",
            "call {func1120};",
            "r1 = r0;",
            "call {func1121};",
            "r1 = r0;",
            "call {func1122};",
            "r1 = r0;",
            "call {func1123};",
            "r1 = r0;",
            "call {func1124};",
            "r1 = r0;",
            "call {func1125};",
            "r1 = r0;",
            "call {func1126};",
            "r1 = r0;",
            "call {func1127};",
            "r1 = r0;",
            "call {func1128};",
            "r1 = r0;",
            "call {func1129};",
            "r1 = r0;",
            "call {func1130};",
            "r1 = r0;",
            "call {func1131};",
            "r1 = r0;",
            "call {func1132};",
            "r1 = r0;",
            "call {func1133};",
            "r1 = r0;",
            "call {func1134};",
            "r1 = r0;",
            "call {func1135};",
            "r1 = r0;",
            "call {func1136};",
            "r1 = r0;",
            "call {func1137};",
            "r1 = r0;",
            "call {func1138};",
            "r1 = r0;",
            "call {func1139};",
            "r1 = r0;",
            "call {func1140};",
            "r1 = r0;",
            "call {func1141};",
            "r1 = r0;",
            "call {func1142};",
            "r1 = r0;",
            "call {func1143};",
            "r1 = r0;",
            "call {func1144};",
            "r1 = r0;",
            "call {func1145};",
            "r1 = r0;",
            "call {func1146};",
            "r1 = r0;",
            "call {func1147};",
            "r1 = r0;",
            "call {func1148};",
            "r1 = r0;",
            "call {func1149};",
            "r1 = r0;",
            "call {func1150};",
            "r1 = r0;",
            "call {func1151};",
            "r1 = r0;",
            "call {func1152};",
            "r1 = r0;",
            "call {func1153};",
            "r1 = r0;",
            "call {func1154};",
            "r1 = r0;",
            "call {func1155};",
            "r1 = r0;",
            "call {func1156};",
            "r1 = r0;",
            "call {func1157};",
            "r1 = r0;",
            "call {func1158};",
            "r1 = r0;",
            "call {func1159};",
            "r1 = r0;",
            "call {func1160};",
            "r1 = r0;",
            "call {func1161};",
            "r1 = r0;",
            "call {func1162};",
            "r1 = r0;",
            "call {func1163};",
            "r1 = r0;",
            "call {func1164};",
            "r1 = r0;",
            "call {func1165};",
            "r1 = r0;",
            "call {func1166};",
            "r1 = r0;",
            "call {func1167};",
            "r1 = r0;",
            "call {func1168};",
            "r1 = r0;",
            "call {func1169};",
            "r1 = r0;",
            "call {func1170};",
            "r1 = r0;",
            "call {func1171};",
            "r1 = r0;",
            "call {func1172};",
            "r1 = r0;",
            "call {func1173};",
            "r1 = r0;",
            "call {func1174};",
            "r1 = r0;",
            "call {func1175};",
            "r1 = r0;",
            "call {func1176};",
            "r1 = r0;",
            "call {func1177};",
            "r1 = r0;",
            "call {func1178};",
            "r1 = r0;",
            "call {func1179};",
            "r1 = r0;",
            "call {func1180};",
            "r1 = r0;",
            "call {func1181};",
            "r1 = r0;",
            "call {func1182};",
            "r1 = r0;",
            "call {func1183};",
            "r1 = r0;",
            "call {func1184};",
            "r1 = r0;",
            "call {func1185};",
            "r1 = r0;",
            "call {func1186};",
            "r1 = r0;",
            "call {func1187};",
            "r1 = r0;",
            "call {func1188};",
            "r1 = r0;",
            "call {func1189};",
            "r1 = r0;",
            "call {func1190};",
            "r1 = r0;",
            "call {func1191};",
            "r1 = r0;",
            "call {func1192};",
            "r1 = r0;",
            "call {func1193};",
            "r1 = r0;",
            "call {func1194};",
            "r1 = r0;",
            "call {func1195};",
            "r1 = r0;",
            "call {func1196};",
            "r1 = r0;",
            "call {func1197};",
            "r1 = r0;",
            "call {func1198};",
            "r1 = r0;",
            "call {func1199};",
            "r1 = r0;",
            "call {func1200};",
            "r1 = r0;",
            "call {func1201};",
            "r1 = r0;",
            "call {func1202};",
            "r1 = r0;",
            "call {func1203};",
            "r1 = r0;",
            "call {func1204};",
            "r1 = r0;",
            "call {func1205};",
            "r1 = r0;",
            "call {func1206};",
            "r1 = r0;",
            "call {func1207};",
            "r1 = r0;",
            "call {func1208};",
            "r1 = r0;",
            "call {func1209};",
            "r1 = r0;",
            "call {func1210};",
            "r1 = r0;",
            "call {func1211};",
            "r1 = r0;",
            "call {func1212};",
            "r1 = r0;",
            "call {func1213};",
            "r1 = r0;",
            "call {func1214};",
            "r1 = r0;",
            "call {func1215};",
            "r1 = r0;",
            "call {func1216};",
            "r1 = r0;",
            "call {func1217};",
            "r1 = r0;",
            "call {func1218};",
            "r1 = r0;",
            "call {func1219};",
            "r1 = r0;",
            "call {func1220};",
            "r1 = r0;",
            "call {func1221};",
            "r1 = r0;",
            "call {func1222};",
            "r1 = r0;",
            "call {func1223};",
            "r1 = r0;",
            "call {func1224};",
            "r1 = r0;",
            "call {func1225};",
            "r1 = r0;",
            "call {func1226};",
            "r1 = r0;",
            "call {func1227};",
            "r1 = r0;",
            "call {func1228};",
            "r1 = r0;",
            "call {func1229};",
            "r1 = r0;",
            "call {func1230};",
            "r1 = r0;",
            "call {func1231};",
            "r1 = r0;",
            "call {func1232};",
            "r1 = r0;",
            "call {func1233};",
            "r1 = r0;",
            "call {func1234};",
            "r1 = r0;",
            "call {func1235};",
            "r1 = r0;",
            "call {func1236};",
            "r1 = r0;",
            "call {func1237};",
            "r1 = r0;",
            "call {func1238};",
            "r1 = r0;",
            "call {func1239};",
            "r1 = r0;",
            "call {func1240};",
            "r1 = r0;",
            "call {func1241};",
            "r1 = r0;",
            "call {func1242};",
            "r1 = r0;",
            "call {func1243};",
            "r1 = r0;",
            "call {func1244};",
            "r1 = r0;",
            "call {func1245};",
            "r1 = r0;",
            "call {func1246};",
            "r1 = r0;",
            "call {func1247};",
            "r1 = r0;",
            "call {func1248};",
            "r1 = r0;",
            "call {func1249};",
            "r1 = r0;",
            "call {func1250};",
            "r1 = r0;",
            "call {func1251};",
            "r1 = r0;",
            "call {func1252};",
            "r1 = r0;",
            "call {func1253};",
            "r1 = r0;",
            "call {func1254};",
            "r1 = r0;",
            "call {func1255};",
            "r1 = r0;",
            "call {func1256};",
            "r1 = r0;",
            "call {func1257};",
            "r1 = r0;",
            "call {func1258};",
            "r1 = r0;",
            "call {func1259};",
            "r1 = r0;",
            "call {func1260};",
            "r1 = r0;",
            "call {func1261};",
            "r1 = r0;",
            "call {func1262};",
            "r1 = r0;",
            "call {func1263};",
            "r1 = r0;",
            "call {func1264};",
            "r1 = r0;",
            "call {func1265};",
            "r1 = r0;",
            "call {func1266};",
            "r1 = r0;",
            "call {func1267};",
            "r1 = r0;",
            "call {func1268};",
            "r1 = r0;",
            "call {func1269};",
            "r1 = r0;",
            "call {func1270};",
            "r1 = r0;",
            "call {func1271};",
            "r1 = r0;",
            "call {func1272};",
            "r1 = r0;",
            "call {func1273};",
            "r1 = r0;",
            "call {func1274};",
            "r1 = r0;",
            "call {func1275};",
            "r1 = r0;",
            "call {func1276};",
            "r1 = r0;",
            "call {func1277};",
            "r1 = r0;",
            "call {func1278};",
            "r1 = r0;",
            "call {func1279};",
            "r1 = r0;",
            "call {func1280};",
            "r1 = r0;",
            "call {func1281};",
            "r1 = r0;",
            "call {func1282};",
            "r1 = r0;",
            "call {func1283};",
            "r1 = r0;",
            "call {func1284};",
            "r1 = r0;",
            "call {func1285};",
            "r1 = r0;",
            "call {func1286};",
            "r1 = r0;",
            "call {func1287};",
            "r1 = r0;",
            "call {func1288};",
            "r1 = r0;",
            "call {func1289};",
            "r1 = r0;",
            "call {func1290};",
            "r1 = r0;",
            "call {func1291};",
            "r1 = r0;",
            "call {func1292};",
            "r1 = r0;",
            "call {func1293};",
            "r1 = r0;",
            "call {func1294};",
            "r1 = r0;",
            "call {func1295};",
            "r1 = r0;",
            "call {func1296};",
            "r1 = r0;",
            "call {func1297};",
            "r1 = r0;",
            "call {func1298};",
            "r1 = r0;",
            "call {func1299};",
            "r1 = r0;",
            "call {func1300};",
            "r1 = r0;",
            "call {func1301};",
            "r1 = r0;",
            "call {func1302};",
            "r1 = r0;",
            "call {func1303};",
            "r1 = r0;",
            "call {func1304};",
            "r1 = r0;",
            "call {func1305};",
            "r1 = r0;",
            "call {func1306};",
            "r1 = r0;",
            "call {func1307};",
            "r1 = r0;",
            "call {func1308};",
            "r1 = r0;",
            "call {func1309};",
            "r1 = r0;",
            "call {func1310};",
            "r1 = r0;",
            "call {func1311};",
            "r1 = r0;",
            "call {func1312};",
            "r1 = r0;",
            "call {func1313};",
            "r1 = r0;",
            "call {func1314};",
            "r1 = r0;",
            "call {func1315};",
            "r1 = r0;",
            "call {func1316};",
            "r1 = r0;",
            "call {func1317};",
            "r1 = r0;",
            "call {func1318};",
            "r1 = r0;",
            "call {func1319};",
            "r1 = r0;",
            "call {func1320};",
            "r1 = r0;",
            "call {func1321};",
            "r1 = r0;",
            "call {func1322};",
            "r1 = r0;",
            "call {func1323};",
            "r1 = r0;",
            "call {func1324};",
            "r1 = r0;",
            "call {func1325};",
            "r1 = r0;",
            "call {func1326};",
            "r1 = r0;",
            "call {func1327};",
            "r1 = r0;",
            "call {func1328};",
            "r1 = r0;",
            "call {func1329};",
            "r1 = r0;",
            "call {func1330};",
            "r1 = r0;",
            "call {func1331};",
            "r1 = r0;",
            "call {func1332};",
            "r1 = r0;",
            "call {func1333};",
            "r1 = r0;",
            "call {func1334};",
            "r1 = r0;",
            "call {func1335};",
            "r1 = r0;",
            "call {func1336};",
            "r1 = r0;",
            "call {func1337};",
            "r1 = r0;",
            "call {func1338};",
            "r1 = r0;",
            "call {func1339};",
            "r1 = r0;",
            "call {func1340};",
            "r1 = r0;",
            "call {func1341};",
            "r1 = r0;",
            "call {func1342};",
            "r1 = r0;",
            "call {func1343};",
            "r1 = r0;",
            "call {func1344};",
            "r1 = r0;",
            "call {func1345};",
            "r1 = r0;",
            "call {func1346};",
            "r1 = r0;",
            "call {func1347};",
            "r1 = r0;",
            "call {func1348};",
            "r1 = r0;",
            "call {func1349};",
            "r1 = r0;",
            "call {func1350};",
            "r1 = r0;",
            "call {func1351};",
            "r1 = r0;",
            "call {func1352};",
            "r1 = r0;",
            "call {func1353};",
            "r1 = r0;",
            "call {func1354};",
            "r1 = r0;",
            "call {func1355};",
            "r1 = r0;",
            "call {func1356};",
            "r1 = r0;",
            "call {func1357};",
            "r1 = r0;",
            "call {func1358};",
            "r1 = r0;",
            "call {func1359};",
            "r1 = r0;",
            "call {func1360};",
            "r1 = r0;",
            "call {func1361};",
            "r1 = r0;",
            "call {func1362};",
            "r1 = r0;",
            "call {func1363};",
            "r1 = r0;",
            "call {func1364};",
            "r1 = r0;",
            "call {func1365};",
            "r1 = r0;",
            "call {func1366};",
            "r1 = r0;",
            "call {func1367};",
            "r1 = r0;",
            "call {func1368};",
            "r1 = r0;",
            "call {func1369};",
            "r1 = r0;",
            "call {func1370};",
            "r1 = r0;",
            "call {func1371};",
            "r1 = r0;",
            "call {func1372};",
            "r1 = r0;",
            "call {func1373};",
            "r1 = r0;",
            "call {func1374};",
            "r1 = r0;",
            "call {func1375};",
            "r1 = r0;",
            "call {func1376};",
            "r1 = r0;",
            "call {func1377};",
            "r1 = r0;",
            "call {func1378};",
            "r1 = r0;",
            "call {func1379};",
            "r1 = r0;",
            "call {func1380};",
            "r1 = r0;",
            "call {func1381};",
            "r1 = r0;",
            "call {func1382};",
            "r1 = r0;",
            "call {func1383};",
            "r1 = r0;",
            "call {func1384};",
            "r1 = r0;",
            "call {func1385};",
            "r1 = r0;",
            "call {func1386};",
            "r1 = r0;",
            "call {func1387};",
            "r1 = r0;",
            "call {func1388};",
            "r1 = r0;",
            "call {func1389};",
            "r1 = r0;",
            "call {func1390};",
            "r1 = r0;",
            "call {func1391};",
            "r1 = r0;",
            "call {func1392};",
            "r1 = r0;",
            "call {func1393};",
            "r1 = r0;",
            "call {func1394};",
            "r1 = r0;",
            "call {func1395};",
            "r1 = r0;",
            "call {func1396};",
            "r1 = r0;",
            "call {func1397};",
            "r1 = r0;",
            "call {func1398};",
            "r1 = r0;",
            "call {func1399};",
            "r1 = r0;",
            "call {func1400};",
            "r1 = r0;",
            "call {func1401};",
            "r1 = r0;",
            "call {func1402};",
            "r1 = r0;",
            "call {func1403};",
            "r1 = r0;",
            "call {func1404};",
            "r1 = r0;",
            "call {func1405};",
            "r1 = r0;",
            "call {func1406};",
            "r1 = r0;",
            "call {func1407};",
            "r1 = r0;",
            "call {func1408};",
            "r1 = r0;",
            "call {func1409};",
            "r1 = r0;",
            "call {func1410};",
            "r1 = r0;",
            "call {func1411};",
            "r1 = r0;",
            "call {func1412};",
            "r1 = r0;",
            "call {func1413};",
            "r1 = r0;",
            "call {func1414};",
            "r1 = r0;",
            "call {func1415};",
            "r1 = r0;",
            "call {func1416};",
            "r1 = r0;",
            "call {func1417};",
            "r1 = r0;",
            "call {func1418};",
            "r1 = r0;",
            "call {func1419};",
            "r1 = r0;",
            "call {func1420};",
            "r1 = r0;",
            "call {func1421};",
            "r1 = r0;",
            "call {func1422};",
            "r1 = r0;",
            "call {func1423};",
            "r1 = r0;",
            "call {func1424};",
            "r1 = r0;",
            "call {func1425};",
            "r1 = r0;",
            "call {func1426};",
            "r1 = r0;",
            "call {func1427};",
            "r1 = r0;",
            "call {func1428};",
            "r1 = r0;",
            "call {func1429};",
            "r1 = r0;",
            "call {func1430};",
            "r1 = r0;",
            "call {func1431};",
            "r1 = r0;",
            "call {func1432};",
            "r1 = r0;",
            "call {func1433};",
            "r1 = r0;",
            "call {func1434};",
            "r1 = r0;",
            "call {func1435};",
            "r1 = r0;",
            "call {func1436};",
            "r1 = r0;",
            "call {func1437};",
            "r1 = r0;",
            "call {func1438};",
            "r1 = r0;",
            "call {func1439};",
            "r1 = r0;",
            "call {func1440};",
            "r1 = r0;",
            "call {func1441};",
            "r1 = r0;",
            "call {func1442};",
            "r1 = r0;",
            "call {func1443};",
            "r1 = r0;",
            "call {func1444};",
            "r1 = r0;",
            "call {func1445};",
            "r1 = r0;",
            "call {func1446};",
            "r1 = r0;",
            "call {func1447};",
            "r1 = r0;",
            "call {func1448};",
            "r1 = r0;",
            "call {func1449};",
            "r1 = r0;",
            "call {func1450};",
            "r1 = r0;",
            "call {func1451};",
            "r1 = r0;",
            "call {func1452};",
            "r1 = r0;",
            "call {func1453};",
            "r1 = r0;",
            "call {func1454};",
            "r1 = r0;",
            "call {func1455};",
            "r1 = r0;",
            "call {func1456};",
            "r1 = r0;",
            "call {func1457};",
            "r1 = r0;",
            "call {func1458};",
            "r1 = r0;",
            "call {func1459};",
            "r1 = r0;",
            "call {func1460};",
            "r1 = r0;",
            "call {func1461};",
            "r1 = r0;",
            "call {func1462};",
            "r1 = r0;",
            "call {func1463};",
            "r1 = r0;",
            "call {func1464};",
            "r1 = r0;",
            "call {func1465};",
            "r1 = r0;",
            "call {func1466};",
            "r1 = r0;",
            "call {func1467};",
            "r1 = r0;",
            "call {func1468};",
            "r1 = r0;",
            "call {func1469};",
            "r1 = r0;",
            "call {func1470};",
            "r1 = r0;",
            "call {func1471};",
            "r1 = r0;",
            "call {func1472};",
            "r1 = r0;",
            "call {func1473};",
            "r1 = r0;",
            "call {func1474};",
            "r1 = r0;",
            "call {func1475};",
            "r1 = r0;",
            "call {func1476};",
            "r1 = r0;",
            "call {func1477};",
            "r1 = r0;",
            "call {func1478};",
            "r1 = r0;",
            "call {func1479};",
            "r1 = r0;",
            "call {func1480};",
            "r1 = r0;",
            "call {func1481};",
            "r1 = r0;",
            "call {func1482};",
            "r1 = r0;",
            "call {func1483};",
            "r1 = r0;",
            "call {func1484};",
            "r1 = r0;",
            "call {func1485};",
            "r1 = r0;",
            "call {func1486};",
            "r1 = r0;",
            "call {func1487};",
            "r1 = r0;",
            "call {func1488};",
            "r1 = r0;",
            "call {func1489};",
            "r1 = r0;",
            "call {func1490};",
            "r1 = r0;",
            "call {func1491};",
            "r1 = r0;",
            "call {func1492};",
            "r1 = r0;",
            "call {func1493};",
            "r1 = r0;",
            "call {func1494};",
            "r1 = r0;",
            "call {func1495};",
            "r1 = r0;",
            "call {func1496};",
            "r1 = r0;",
            "call {func1497};",
            "r1 = r0;",
            "call {func1498};",
            "r1 = r0;",
            "call {func1499};",
            "r1 = r0;",
            "call {func1500};",
            "r1 = r0;",
            "call {func1501};",
            "r1 = r0;",
            "call {func1502};",
            "r1 = r0;",
            "call {func1503};",
            "r1 = r0;",
            "call {func1504};",
            "r1 = r0;",
            "call {func1505};",
            "r1 = r0;",
            "call {func1506};",
            "r1 = r0;",
            "call {func1507};",
            "r1 = r0;",
            "call {func1508};",
            "r1 = r0;",
            "call {func1509};",
            "r1 = r0;",
            "call {func1510};",
            "r1 = r0;",
            "call {func1511};",
            "r1 = r0;",
            "call {func1512};",
            "r1 = r0;",
            "call {func1513};",
            "r1 = r0;",
            "call {func1514};",
            "r1 = r0;",
            "call {func1515};",
            "r1 = r0;",
            "call {func1516};",
            "r1 = r0;",
            "call {func1517};",
            "r1 = r0;",
            "call {func1518};",
            "r1 = r0;",
            "call {func1519};",
            "r1 = r0;",
            "call {func1520};",
            "r1 = r0;",
            "call {func1521};",
            "r1 = r0;",
            "call {func1522};",
            "r1 = r0;",
            "call {func1523};",
            "r1 = r0;",
            "call {func1524};",
            "r1 = r0;",
            "call {func1525};",
            "r1 = r0;",
            "call {func1526};",
            "r1 = r0;",
            "call {func1527};",
            "r1 = r0;",
            "call {func1528};",
            "r1 = r0;",
            "call {func1529};",
            "r1 = r0;",
            "call {func1530};",
            "r1 = r0;",
            "call {func1531};",
            "r1 = r0;",
            "call {func1532};",
            "r1 = r0;",
            "call {func1533};",
            "r1 = r0;",
            "call {func1534};",
            "r1 = r0;",
            "call {func1535};",
            "r1 = r0;",
            "call {func1536};",
            "r1 = r0;",
            "call {func1537};",
            "r1 = r0;",
            "call {func1538};",
            "r1 = r0;",
            "call {func1539};",
            "r1 = r0;",
            "call {func1540};",
            "r1 = r0;",
            "call {func1541};",
            "r1 = r0;",
            "call {func1542};",
            "r1 = r0;",
            "call {func1543};",
            "r1 = r0;",
            "call {func1544};",
            "r1 = r0;",
            "call {func1545};",
            "r1 = r0;",
            "call {func1546};",
            "r1 = r0;",
            "call {func1547};",
            "r1 = r0;",
            "call {func1548};",
            "r1 = r0;",
            "call {func1549};",
            "r1 = r0;",
            "call {func1550};",
            "r1 = r0;",
            "call {func1551};",
            "r1 = r0;",
            "call {func1552};",
            "r1 = r0;",
            "call {func1553};",
            "r1 = r0;",
            "call {func1554};",
            "r1 = r0;",
            "call {func1555};",
            "r1 = r0;",
            "call {func1556};",
            "r1 = r0;",
            "call {func1557};",
            "r1 = r0;",
            "call {func1558};",
            "r1 = r0;",
            "call {func1559};",
            "r1 = r0;",
            "call {func1560};",
            "r1 = r0;",
            "call {func1561};",
            "r1 = r0;",
            "call {func1562};",
            "r1 = r0;",
            "call {func1563};",
            "r1 = r0;",
            "call {func1564};",
            "r1 = r0;",
            "call {func1565};",
            "r1 = r0;",
            "call {func1566};",
            "r1 = r0;",
            "call {func1567};",
            "r1 = r0;",
            "call {func1568};",
            "r1 = r0;",
            "call {func1569};",
            "r1 = r0;",
            "call {func1570};",
            "r1 = r0;",
            "call {func1571};",
            "r1 = r0;",
            "call {func1572};",
            "r1 = r0;",
            "call {func1573};",
            "r1 = r0;",
            "call {func1574};",
            "r1 = r0;",
            "call {func1575};",
            "r1 = r0;",
            "call {func1576};",
            "r1 = r0;",
            "call {func1577};",
            "r1 = r0;",
            "call {func1578};",
            "r1 = r0;",
            "call {func1579};",
            "r1 = r0;",
            "call {func1580};",
            "r1 = r0;",
            "call {func1581};",
            "r1 = r0;",
            "call {func1582};",
            "r1 = r0;",
            "call {func1583};",
            "r1 = r0;",
            "call {func1584};",
            "r1 = r0;",
            "call {func1585};",
            "r1 = r0;",
            "call {func1586};",
            "r1 = r0;",
            "call {func1587};",
            "r1 = r0;",
            "call {func1588};",
            "r1 = r0;",
            "call {func1589};",
            "r1 = r0;",
            "call {func1590};",
            "r1 = r0;",
            "call {func1591};",
            "r1 = r0;",
            "call {func1592};",
            "r1 = r0;",
            "call {func1593};",
            "r1 = r0;",
            "call {func1594};",
            "r1 = r0;",
            "call {func1595};",
            "r1 = r0;",
            "call {func1596};",
            "r1 = r0;",
            "call {func1597};",
            "r1 = r0;",
            "call {func1598};",
            "r1 = r0;",
            "call {func1599};",
            "r1 = r0;",
            "call {func1600};",
            "r1 = r0;",
            "call {func1601};",
            "r1 = r0;",
            "call {func1602};",
            "r1 = r0;",
            "call {func1603};",
            "r1 = r0;",
            "call {func1604};",
            "r1 = r0;",
            "call {func1605};",
            "r1 = r0;",
            "call {func1606};",
            "r1 = r0;",
            "call {func1607};",
            "r1 = r0;",
            "call {func1608};",
            "r1 = r0;",
            "call {func1609};",
            "r1 = r0;",
            "call {func1610};",
            "r1 = r0;",
            "call {func1611};",
            "r1 = r0;",
            "call {func1612};",
            "r1 = r0;",
            "call {func1613};",
            "r1 = r0;",
            "call {func1614};",
            "r1 = r0;",
            "call {func1615};",
            "r1 = r0;",
            "call {func1616};",
            "r1 = r0;",
            "call {func1617};",
            "r1 = r0;",
            "call {func1618};",
            "r1 = r0;",
            "call {func1619};",
            "r1 = r0;",
            "call {func1620};",
            "r1 = r0;",
            "call {func1621};",
            "r1 = r0;",
            "call {func1622};",
            "r1 = r0;",
            "call {func1623};",
            "r1 = r0;",
            "call {func1624};",
            "r1 = r0;",
            "call {func1625};",
            "r1 = r0;",
            "call {func1626};",
            "r1 = r0;",
            "call {func1627};",
            "r1 = r0;",
            "call {func1628};",
            "r1 = r0;",
            "call {func1629};",
            "r1 = r0;",
            "call {func1630};",
            "r1 = r0;",
            "call {func1631};",
            "r1 = r0;",
            "call {func1632};",
            "r1 = r0;",
            "call {func1633};",
            "r1 = r0;",
            "call {func1634};",
            "r1 = r0;",
            "call {func1635};",
            "r1 = r0;",
            "call {func1636};",
            "r1 = r0;",
            "call {func1637};",
            "r1 = r0;",
            "call {func1638};",
            "r1 = r0;",
            "call {func1639};",
            "r1 = r0;",
            "call {func1640};",
            "r1 = r0;",
            "call {func1641};",
            "r1 = r0;",
            "call {func1642};",
            "r1 = r0;",
            "call {func1643};",
            "r1 = r0;",
            "call {func1644};",
            "r1 = r0;",
            "call {func1645};",
            "r1 = r0;",
            "call {func1646};",
            "r1 = r0;",
            "call {func1647};",
            "r1 = r0;",
            "call {func1648};",
            "r1 = r0;",
            "call {func1649};",
            "r1 = r0;",
            "call {func1650};",
            "r1 = r0;",
            "call {func1651};",
            "r1 = r0;",
            "call {func1652};",
            "r1 = r0;",
            "call {func1653};",
            "r1 = r0;",
            "call {func1654};",
            "r1 = r0;",
            "call {func1655};",
            "r1 = r0;",
            "call {func1656};",
            "r1 = r0;",
            "call {func1657};",
            "r1 = r0;",
            "call {func1658};",
            "r1 = r0;",
            "call {func1659};",
            "r1 = r0;",
            "call {func1660};",
            "r1 = r0;",
            "call {func1661};",
            "r1 = r0;",
            "call {func1662};",
            "r1 = r0;",
            "call {func1663};",
            "r1 = r0;",
            "call {func1664};",
            "r1 = r0;",
            "call {func1665};",
            "r1 = r0;",
            "call {func1666};",
            "r1 = r0;",
            "call {func1667};",
            "r1 = r0;",
            "call {func1668};",
            "r1 = r0;",
            "call {func1669};",
            "r1 = r0;",
            "call {func1670};",
            "r1 = r0;",
            "call {func1671};",
            "r1 = r0;",
            "call {func1672};",
            "r1 = r0;",
            "call {func1673};",
            "r1 = r0;",
            "call {func1674};",
            "r1 = r0;",
            "call {func1675};",
            "r1 = r0;",
            "call {func1676};",
            "r1 = r0;",
            "call {func1677};",
            "r1 = r0;",
            "call {func1678};",
            "r1 = r0;",
            "call {func1679};",
            "r1 = r0;",
            "call {func1680};",
            "r1 = r0;",
            "call {func1681};",
            "r1 = r0;",
            "call {func1682};",
            "r1 = r0;",
            "call {func1683};",
            "r1 = r0;",
            "call {func1684};",
            "r1 = r0;",
            "call {func1685};",
            "r1 = r0;",
            "call {func1686};",
            "r1 = r0;",
            "call {func1687};",
            "r1 = r0;",
            "call {func1688};",
            "r1 = r0;",
            "call {func1689};",
            "r1 = r0;",
            "call {func1690};",
            "r1 = r0;",
            "call {func1691};",
            "r1 = r0;",
            "call {func1692};",
            "r1 = r0;",
            "call {func1693};",
            "r1 = r0;",
            "call {func1694};",
            "r1 = r0;",
            "call {func1695};",
            "r1 = r0;",
            "call {func1696};",
            "r1 = r0;",
            "call {func1697};",
            "r1 = r0;",
            "call {func1698};",
            "r1 = r0;",
            "call {func1699};",
            "r1 = r0;",
            "call {func1700};",
            "r1 = r0;",
            "call {func1701};",
            "r1 = r0;",
            "call {func1702};",
            "r1 = r0;",
            "call {func1703};",
            "r1 = r0;",
            "call {func1704};",
            "r1 = r0;",
            "call {func1705};",
            "r1 = r0;",
            "call {func1706};",
            "r1 = r0;",
            "call {func1707};",
            "r1 = r0;",
            "call {func1708};",
            "r1 = r0;",
            "call {func1709};",
            "r1 = r0;",
            "call {func1710};",
            "r1 = r0;",
            "call {func1711};",
            "r1 = r0;",
            "call {func1712};",
            "r1 = r0;",
            "call {func1713};",
            "r1 = r0;",
            "call {func1714};",
            "r1 = r0;",
            "call {func1715};",
            "r1 = r0;",
            "call {func1716};",
            "r1 = r0;",
            "call {func1717};",
            "r1 = r0;",
            "call {func1718};",
            "r1 = r0;",
            "call {func1719};",
            "r1 = r0;",
            "call {func1720};",
            "r1 = r0;",
            "call {func1721};",
            "r1 = r0;",
            "call {func1722};",
            "r1 = r0;",
            "call {func1723};",
            "r1 = r0;",
            "call {func1724};",
            "r1 = r0;",
            "call {func1725};",
            "r1 = r0;",
            "call {func1726};",
            "r1 = r0;",
            "call {func1727};",
            "r1 = r0;",
            "call {func1728};",
            "r1 = r0;",
            "call {func1729};",
            "r1 = r0;",
            "call {func1730};",
            "r1 = r0;",
            "call {func1731};",
            "r1 = r0;",
            "call {func1732};",
            "r1 = r0;",
            "call {func1733};",
            "r1 = r0;",
            "call {func1734};",
            "r1 = r0;",
            "call {func1735};",
            "r1 = r0;",
            "call {func1736};",
            "r1 = r0;",
            "call {func1737};",
            "r1 = r0;",
            "call {func1738};",
            "r1 = r0;",
            "call {func1739};",
            "r1 = r0;",
            "call {func1740};",
            "r1 = r0;",
            "call {func1741};",
            "r1 = r0;",
            "call {func1742};",
            "r1 = r0;",
            "call {func1743};",
            "r1 = r0;",
            "call {func1744};",
            "r1 = r0;",
            "call {func1745};",
            "r1 = r0;",
            "call {func1746};",
            "r1 = r0;",
            "call {func1747};",
            "r1 = r0;",
            "call {func1748};",
            "r1 = r0;",
            "call {func1749};",
            "r1 = r0;",
            "call {func1750};",
            "r1 = r0;",
            "call {func1751};",
            "r1 = r0;",
            "call {func1752};",
            "r1 = r0;",
            "call {func1753};",
            "r1 = r0;",
            "call {func1754};",
            "r1 = r0;",
            "call {func1755};",
            "r1 = r0;",
            "call {func1756};",
            "r1 = r0;",
            "call {func1757};",
            "r1 = r0;",
            "call {func1758};",
            "r1 = r0;",
            "call {func1759};",
            "r1 = r0;",
            "call {func1760};",
            "r1 = r0;",
            "call {func1761};",
            "r1 = r0;",
            "call {func1762};",
            "r1 = r0;",
            "call {func1763};",
            "r1 = r0;",
            "call {func1764};",
            "r1 = r0;",
            "call {func1765};",
            "r1 = r0;",
            "call {func1766};",
            "r1 = r0;",
            "call {func1767};",
            "r1 = r0;",
            "call {func1768};",
            "r1 = r0;",
            "call {func1769};",
            "r1 = r0;",
            "call {func1770};",
            "r1 = r0;",
            "call {func1771};",
            "r1 = r0;",
            "call {func1772};",
            "r1 = r0;",
            "call {func1773};",
            "r1 = r0;",
            "call {func1774};",
            "r1 = r0;",
            "call {func1775};",
            "r1 = r0;",
            "call {func1776};",
            "r1 = r0;",
            "call {func1777};",
            "r1 = r0;",
            "call {func1778};",
            "r1 = r0;",
            "call {func1779};",
            "r1 = r0;",
            "call {func1780};",
            "r1 = r0;",
            "call {func1781};",
            "r1 = r0;",
            "call {func1782};",
            "r1 = r0;",
            "call {func1783};",
            "r1 = r0;",
            "call {func1784};",
            "r1 = r0;",
            "call {func1785};",
            "r1 = r0;",
            "call {func1786};",
            "r1 = r0;",
            "call {func1787};",
            "r1 = r0;",
            "call {func1788};",
            "r1 = r0;",
            "call {func1789};",
            "r1 = r0;",
            "call {func1790};",
            "r1 = r0;",
            "call {func1791};",
            "r1 = r0;",
            "call {func1792};",
            "r1 = r0;",
            "call {func1793};",
            "r1 = r0;",
            "call {func1794};",
            "r1 = r0;",
            "call {func1795};",
            "r1 = r0;",
            "call {func1796};",
            "r1 = r0;",
            "call {func1797};",
            "r1 = r0;",
            "call {func1798};",
            "r1 = r0;",
            "call {func1799};",
            "r1 = r0;",
            "call {func1800};",
            "r1 = r0;",
            "call {func1801};",
            "r1 = r0;",
            "call {func1802};",
            "r1 = r0;",
            "call {func1803};",
            "r1 = r0;",
            "call {func1804};",
            "r1 = r0;",
            "call {func1805};",
            "r1 = r0;",
            "call {func1806};",
            "r1 = r0;",
            "call {func1807};",
            "r1 = r0;",
            "call {func1808};",
            "r1 = r0;",
            "call {func1809};",
            "r1 = r0;",
            "call {func1810};",
            "r1 = r0;",
            "call {func1811};",
            "r1 = r0;",
            "call {func1812};",
            "r1 = r0;",
            "call {func1813};",
            "r1 = r0;",
            "call {func1814};",
            "r1 = r0;",
            "call {func1815};",
            "r1 = r0;",
            "call {func1816};",
            "r1 = r0;",
            "call {func1817};",
            "r1 = r0;",
            "call {func1818};",
            "r1 = r0;",
            "call {func1819};",
            "r1 = r0;",
            "call {func1820};",
            "r1 = r0;",
            "call {func1821};",
            "r1 = r0;",
            "call {func1822};",
            "r1 = r0;",
            "call {func1823};",
            "r1 = r0;",
            "call {func1824};",
            "r1 = r0;",
            "call {func1825};",
            "r1 = r0;",
            "call {func1826};",
            "r1 = r0;",
            "call {func1827};",
            "r1 = r0;",
            "call {func1828};",
            "r1 = r0;",
            "call {func1829};",
            "r1 = r0;",
            "call {func1830};",
            "r1 = r0;",
            "call {func1831};",
            "r1 = r0;",
            "call {func1832};",
            "r1 = r0;",
            "call {func1833};",
            "r1 = r0;",
            "call {func1834};",
            "r1 = r0;",
            "call {func1835};",
            "r1 = r0;",
            "call {func1836};",
            "r1 = r0;",
            "call {func1837};",
            "r1 = r0;",
            "call {func1838};",
            "r1 = r0;",
            "call {func1839};",
            "r1 = r0;",
            "call {func1840};",
            "r1 = r0;",
            "call {func1841};",
            "r1 = r0;",
            "call {func1842};",
            "r1 = r0;",
            "call {func1843};",
            "r1 = r0;",
            "call {func1844};",
            "r1 = r0;",
            "call {func1845};",
            "r1 = r0;",
            "call {func1846};",
            "r1 = r0;",
            "call {func1847};",
            "r1 = r0;",
            "call {func1848};",
            "r1 = r0;",
            "call {func1849};",
            "r1 = r0;",
            "call {func1850};",
            "r1 = r0;",
            "call {func1851};",
            "r1 = r0;",
            "call {func1852};",
            "r1 = r0;",
            "call {func1853};",
            "r1 = r0;",
            "call {func1854};",
            "r1 = r0;",
            "call {func1855};",
            "r1 = r0;",
            "call {func1856};",
            "r1 = r0;",
            "call {func1857};",
            "r1 = r0;",
            "call {func1858};",
            "r1 = r0;",
            "call {func1859};",
            "r1 = r0;",
            "call {func1860};",
            "r1 = r0;",
            "call {func1861};",
            "r1 = r0;",
            "call {func1862};",
            "r1 = r0;",
            "call {func1863};",
            "r1 = r0;",
            "call {func1864};",
            "r1 = r0;",
            "call {func1865};",
            "r1 = r0;",
            "call {func1866};",
            "r1 = r0;",
            "call {func1867};",
            "r1 = r0;",
            "call {func1868};",
            "r1 = r0;",
            "call {func1869};",
            "r1 = r0;",
            "call {func1870};",
            "r1 = r0;",
            "call {func1871};",
            "r1 = r0;",
            "call {func1872};",
            "r1 = r0;",
            "call {func1873};",
            "r1 = r0;",
            "call {func1874};",
            "r1 = r0;",
            "call {func1875};",
            "r1 = r0;",
            "call {func1876};",
            "r1 = r0;",
            "call {func1877};",
            "r1 = r0;",
            "call {func1878};",
            "r1 = r0;",
            "call {func1879};",
            "r1 = r0;",
            "call {func1880};",
            "r1 = r0;",
            "call {func1881};",
            "r1 = r0;",
            "call {func1882};",
            "r1 = r0;",
            "call {func1883};",
            "r1 = r0;",
            "call {func1884};",
            "r1 = r0;",
            "call {func1885};",
            "r1 = r0;",
            "call {func1886};",
            "r1 = r0;",
            "call {func1887};",
            "r1 = r0;",
            "call {func1888};",
            "r1 = r0;",
            "call {func1889};",
            "r1 = r0;",
            "call {func1890};",
            "r1 = r0;",
            "call {func1891};",
            "r1 = r0;",
            "call {func1892};",
            "r1 = r0;",
            "call {func1893};",
            "r1 = r0;",
            "call {func1894};",
            "r1 = r0;",
            "call {func1895};",
            "r1 = r0;",
            "call {func1896};",
            "r1 = r0;",
            "call {func1897};",
            "r1 = r0;",
            "call {func1898};",
            "r1 = r0;",
            "call {func1899};",
            "r1 = r0;",
            "call {func1900};",
            "r1 = r0;",
            "call {func1901};",
            "r1 = r0;",
            "call {func1902};",
            "r1 = r0;",
            "call {func1903};",
            "r1 = r0;",
            "call {func1904};",
            "r1 = r0;",
            "call {func1905};",
            "r1 = r0;",
            "call {func1906};",
            "r1 = r0;",
            "call {func1907};",
            "r1 = r0;",
            "call {func1908};",
            "r1 = r0;",
            "call {func1909};",
            "r1 = r0;",
            "call {func1910};",
            "r1 = r0;",
            "call {func1911};",
            "r1 = r0;",
            "call {func1912};",
            "r1 = r0;",
            "call {func1913};",
            "r1 = r0;",
            "call {func1914};",
            "r1 = r0;",
            "call {func1915};",
            "r1 = r0;",
            "call {func1916};",
            "r1 = r0;",
            "call {func1917};",
            "r1 = r0;",
            "call {func1918};",
            "r1 = r0;",
            "call {func1919};",
            "r1 = r0;",
            "call {func1920};",
            "r1 = r0;",
            "call {func1921};",
            "r1 = r0;",
            "call {func1922};",
            "r1 = r0;",
            "call {func1923};",
            "r1 = r0;",
            "call {func1924};",
            "r1 = r0;",
            "call {func1925};",
            "r1 = r0;",
            "call {func1926};",
            "r1 = r0;",
            "call {func1927};",
            "r1 = r0;",
            "call {func1928};",
            "r1 = r0;",
            "call {func1929};",
            "r1 = r0;",
            "call {func1930};",
            "r1 = r0;",
            "call {func1931};",
            "r1 = r0;",
            "call {func1932};",
            "r1 = r0;",
            "call {func1933};",
            "r1 = r0;",
            "call {func1934};",
            "r1 = r0;",
            "call {func1935};",
            "r1 = r0;",
            "call {func1936};",
            "r1 = r0;",
            "call {func1937};",
            "r1 = r0;",
            "call {func1938};",
            "r1 = r0;",
            "call {func1939};",
            "r1 = r0;",
            "call {func1940};",
            "r1 = r0;",
            "call {func1941};",
            "r1 = r0;",
            "call {func1942};",
            "r1 = r0;",
            "call {func1943};",
            "r1 = r0;",
            "call {func1944};",
            "r1 = r0;",
            "call {func1945};",
            "r1 = r0;",
            "call {func1946};",
            "r1 = r0;",
            "call {func1947};",
            "r1 = r0;",
            "call {func1948};",
            "r1 = r0;",
            "call {func1949};",
            "r1 = r0;",
            "call {func1950};",
            "r1 = r0;",
            "call {func1951};",
            "r1 = r0;",
            "call {func1952};",
            "r1 = r0;",
            "call {func1953};",
            "r1 = r0;",
            "call {func1954};",
            "r1 = r0;",
            "call {func1955};",
            "r1 = r0;",
            "call {func1956};",
            "r1 = r0;",
            "call {func1957};",
            "r1 = r0;",
            "call {func1958};",
            "r1 = r0;",
            "call {func1959};",
            "r1 = r0;",
            "call {func1960};",
            "r1 = r0;",
            "call {func1961};",
            "r1 = r0;",
            "call {func1962};",
            "r1 = r0;",
            "call {func1963};",
            "r1 = r0;",
            "call {func1964};",
            "r1 = r0;",
            "call {func1965};",
            "r1 = r0;",
            "call {func1966};",
            "r1 = r0;",
            "call {func1967};",
            "r1 = r0;",
            "call {func1968};",
            "r1 = r0;",
            "call {func1969};",
            "r1 = r0;",
            "call {func1970};",
            "r1 = r0;",
            "call {func1971};",
            "r1 = r0;",
            "call {func1972};",
            "r1 = r0;",
            "call {func1973};",
            "r1 = r0;",
            "call {func1974};",
            "r1 = r0;",
            "call {func1975};",
            "r1 = r0;",
            "call {func1976};",
            "r1 = r0;",
            "call {func1977};",
            "r1 = r0;",
            "call {func1978};",
            "r1 = r0;",
            "call {func1979};",
            "r1 = r0;",
            "call {func1980};",
            "r1 = r0;",
            "call {func1981};",
            "r1 = r0;",
            "call {func1982};",
            "r1 = r0;",
            "call {func1983};",
            "r1 = r0;",
            "call {func1984};",
            "r1 = r0;",
            "call {func1985};",
            "r1 = r0;",
            "call {func1986};",
            "r1 = r0;",
            "call {func1987};",
            "r1 = r0;",
            "call {func1988};",
            "r1 = r0;",
            "call {func1989};",
            "r1 = r0;",
            "call {func1990};",
            "r1 = r0;",
            "call {func1991};",
            "r1 = r0;",
            "call {func1992};",
            "r1 = r0;",
            "call {func1993};",
            "r1 = r0;",
            "call {func1994};",
            "r1 = r0;",
            "call {func1995};",
            "r1 = r0;",
            "call {func1996};",
            "r1 = r0;",
            "call {func1997};",
            "r1 = r0;",
            "call {func1998};",
            "r1 = r0;",
            "call {func1999};",
            "r1 = r0;",
            "call {func2000};",
            "r1 = r0;",
            "call {func2001};",
            "r1 = r0;",
            "call {func2002};",
            "r1 = r0;",
            "call {func2003};",
            "r1 = r0;",
            "call {func2004};",
            "r1 = r0;",
            "call {func2005};",
            "r1 = r0;",
            "call {func2006};",
            "r1 = r0;",
            "call {func2007};",
            "r1 = r0;",
            "call {func2008};",
            "r1 = r0;",
            "call {func2009};",
            "r1 = r0;",
            "call {func2010};",
            "r1 = r0;",
            "call {func2011};",
            "r1 = r0;",
            "call {func2012};",
            "r1 = r0;",
            "call {func2013};",
            "r1 = r0;",
            "call {func2014};",
            "r1 = r0;",
            "call {func2015};",
            "r1 = r0;",
            "call {func2016};",
            "r1 = r0;",
            "call {func2017};",
            "r1 = r0;",
            "call {func2018};",
            "r1 = r0;",
            "call {func2019};",
            "r1 = r0;",
            "call {func2020};",
            "r1 = r0;",
            "call {func2021};",
            "r1 = r0;",
            "call {func2022};",
            "r1 = r0;",
            "call {func2023};",
            "r1 = r0;",
            "call {func2024};",
            "r1 = r0;",
            "call {func2025};",
            "r1 = r0;",
            "call {func2026};",
            "r1 = r0;",
            "call {func2027};",
            "r1 = r0;",
            "call {func2028};",
            "r1 = r0;",
            "call {func2029};",
            "r1 = r0;",
            "call {func2030};",
            "r1 = r0;",
            "call {func2031};",
            "r1 = r0;",
            "call {func2032};",
            "r1 = r0;",
            "call {func2033};",
            "r1 = r0;",
            "call {func2034};",
            "r1 = r0;",
            "call {func2035};",
            "r1 = r0;",
            "call {func2036};",
            "r1 = r0;",
            "call {func2037};",
            "r1 = r0;",
            "call {func2038};",
            "r1 = r0;",
            "call {func2039};",
            "r1 = r0;",
            "call {func2040};",
            "r1 = r0;",
            "call {func2041};",
            "r1 = r0;",
            "call {func2042};",
            "r1 = r0;",
            "call {func2043};",
            "r1 = r0;",
            "call {func2044};",
            "r1 = r0;",
            "call {func2045};",
            "r1 = r0;",
            "call {func2046};",
            "r1 = r0;",
            "call {func2047};",
            "r1 = r0;",
            "call {func2048};",
            "r1 = r0;",
            "call {func2049};",
            "r1 = r0;",
            "call {func2050};",
            "r1 = r0;",
            "call {func2051};",
            "r1 = r0;",
            "call {func2052};",
            "r1 = r0;",
            "call {func2053};",
            "r1 = r0;",
            "call {func2054};",
            "r1 = r0;",
            "call {func2055};",
            "r1 = r0;",
            "call {func2056};",
            "r1 = r0;",
            "call {func2057};",
            "r1 = r0;",
            "call {func2058};",
            "r1 = r0;",
            "call {func2059};",
            "r1 = r0;",
            "call {func2060};",
            "r1 = r0;",
            "call {func2061};",
            "r1 = r0;",
            "call {func2062};",
            "r1 = r0;",
            "call {func2063};",
            "r1 = r0;",
            "call {func2064};",
            "r1 = r0;",
            "call {func2065};",
            "r1 = r0;",
            "call {func2066};",
            "r1 = r0;",
            "call {func2067};",
            "r1 = r0;",
            "call {func2068};",
            "r1 = r0;",
            "call {func2069};",
            "r1 = r0;",
            "call {func2070};",
            "r1 = r0;",
            "call {func2071};",
            "r1 = r0;",
            "call {func2072};",
            "r1 = r0;",
            "call {func2073};",
            "r1 = r0;",
            "call {func2074};",
            "r1 = r0;",
            "call {func2075};",
            "r1 = r0;",
            "call {func2076};",
            "r1 = r0;",
            "call {func2077};",
            "r1 = r0;",
            "call {func2078};",
            "r1 = r0;",
            "call {func2079};",
            "r1 = r0;",
            "call {func2080};",
            "r1 = r0;",
            "call {func2081};",
            "r1 = r0;",
            "call {func2082};",
            "r1 = r0;",
            "call {func2083};",
            "r1 = r0;",
            "call {func2084};",
            "r1 = r0;",
            "call {func2085};",
            "r1 = r0;",
            "call {func2086};",
            "r1 = r0;",
            "call {func2087};",
            "r1 = r0;",
            "call {func2088};",
            "r1 = r0;",
            "call {func2089};",
            "r1 = r0;",
            "call {func2090};",
            "r1 = r0;",
            "call {func2091};",
            "r1 = r0;",
            "call {func2092};",
            "r1 = r0;",
            "call {func2093};",
            "r1 = r0;",
            "call {func2094};",
            "r1 = r0;",
            "call {func2095};",
            "r1 = r0;",
            "call {func2096};",
            "r1 = r0;",
            "call {func2097};",
            "r1 = r0;",
            "call {func2098};",
            "r1 = r0;",
            "call {func2099};",
            "exit;",
            func1000 = sym func1000,
            func1001 = sym func1001,
            func1002 = sym func1002,
            func1003 = sym func1003,
            func1004 = sym func1004,
            func1005 = sym func1005,
            func1006 = sym func1006,
            func1007 = sym func1007,
            func1008 = sym func1008,
            func1009 = sym func1009,
            func1010 = sym func1010,
            func1011 = sym func1011,
            func1012 = sym func1012,
            func1013 = sym func1013,
            func1014 = sym func1014,
            func1015 = sym func1015,
            func1016 = sym func1016,
            func1017 = sym func1017,
            func1018 = sym func1018,
            func1019 = sym func1019,
            func1020 = sym func1020,
            func1021 = sym func1021,
            func1022 = sym func1022,
            func1023 = sym func1023,
            func1024 = sym func1024,
            func1025 = sym func1025,
            func1026 = sym func1026,
            func1027 = sym func1027,
            func1028 = sym func1028,
            func1029 = sym func1029,
            func1030 = sym func1030,
            func1031 = sym func1031,
            func1032 = sym func1032,
            func1033 = sym func1033,
            func1034 = sym func1034,
            func1035 = sym func1035,
            func1036 = sym func1036,
            func1037 = sym func1037,
            func1038 = sym func1038,
            func1039 = sym func1039,
            func1040 = sym func1040,
            func1041 = sym func1041,
            func1042 = sym func1042,
            func1043 = sym func1043,
            func1044 = sym func1044,
            func1045 = sym func1045,
            func1046 = sym func1046,
            func1047 = sym func1047,
            func1048 = sym func1048,
            func1049 = sym func1049,
            func1050 = sym func1050,
            func1051 = sym func1051,
            func1052 = sym func1052,
            func1053 = sym func1053,
            func1054 = sym func1054,
            func1055 = sym func1055,
            func1056 = sym func1056,
            func1057 = sym func1057,
            func1058 = sym func1058,
            func1059 = sym func1059,
            func1060 = sym func1060,
            func1061 = sym func1061,
            func1062 = sym func1062,
            func1063 = sym func1063,
            func1064 = sym func1064,
            func1065 = sym func1065,
            func1066 = sym func1066,
            func1067 = sym func1067,
            func1068 = sym func1068,
            func1069 = sym func1069,
            func1070 = sym func1070,
            func1071 = sym func1071,
            func1072 = sym func1072,
            func1073 = sym func1073,
            func1074 = sym func1074,
            func1075 = sym func1075,
            func1076 = sym func1076,
            func1077 = sym func1077,
            func1078 = sym func1078,
            func1079 = sym func1079,
            func1080 = sym func1080,
            func1081 = sym func1081,
            func1082 = sym func1082,
            func1083 = sym func1083,
            func1084 = sym func1084,
            func1085 = sym func1085,
            func1086 = sym func1086,
            func1087 = sym func1087,
            func1088 = sym func1088,
            func1089 = sym func1089,
            func1090 = sym func1090,
            func1091 = sym func1091,
            func1092 = sym func1092,
            func1093 = sym func1093,
            func1094 = sym func1094,
            func1095 = sym func1095,
            func1096 = sym func1096,
            func1097 = sym func1097,
            func1098 = sym func1098,
            func1099 = sym func1099,
            func1100 = sym func1100,
            func1101 = sym func1101,
            func1102 = sym func1102,
            func1103 = sym func1103,
            func1104 = sym func1104,
            func1105 = sym func1105,
            func1106 = sym func1106,
            func1107 = sym func1107,
            func1108 = sym func1108,
            func1109 = sym func1109,
            func1110 = sym func1110,
            func1111 = sym func1111,
            func1112 = sym func1112,
            func1113 = sym func1113,
            func1114 = sym func1114,
            func1115 = sym func1115,
            func1116 = sym func1116,
            func1117 = sym func1117,
            func1118 = sym func1118,
            func1119 = sym func1119,
            func1120 = sym func1120,
            func1121 = sym func1121,
            func1122 = sym func1122,
            func1123 = sym func1123,
            func1124 = sym func1124,
            func1125 = sym func1125,
            func1126 = sym func1126,
            func1127 = sym func1127,
            func1128 = sym func1128,
            func1129 = sym func1129,
            func1130 = sym func1130,
            func1131 = sym func1131,
            func1132 = sym func1132,
            func1133 = sym func1133,
            func1134 = sym func1134,
            func1135 = sym func1135,
            func1136 = sym func1136,
            func1137 = sym func1137,
            func1138 = sym func1138,
            func1139 = sym func1139,
            func1140 = sym func1140,
            func1141 = sym func1141,
            func1142 = sym func1142,
            func1143 = sym func1143,
            func1144 = sym func1144,
            func1145 = sym func1145,
            func1146 = sym func1146,
            func1147 = sym func1147,
            func1148 = sym func1148,
            func1149 = sym func1149,
            func1150 = sym func1150,
            func1151 = sym func1151,
            func1152 = sym func1152,
            func1153 = sym func1153,
            func1154 = sym func1154,
            func1155 = sym func1155,
            func1156 = sym func1156,
            func1157 = sym func1157,
            func1158 = sym func1158,
            func1159 = sym func1159,
            func1160 = sym func1160,
            func1161 = sym func1161,
            func1162 = sym func1162,
            func1163 = sym func1163,
            func1164 = sym func1164,
            func1165 = sym func1165,
            func1166 = sym func1166,
            func1167 = sym func1167,
            func1168 = sym func1168,
            func1169 = sym func1169,
            func1170 = sym func1170,
            func1171 = sym func1171,
            func1172 = sym func1172,
            func1173 = sym func1173,
            func1174 = sym func1174,
            func1175 = sym func1175,
            func1176 = sym func1176,
            func1177 = sym func1177,
            func1178 = sym func1178,
            func1179 = sym func1179,
            func1180 = sym func1180,
            func1181 = sym func1181,
            func1182 = sym func1182,
            func1183 = sym func1183,
            func1184 = sym func1184,
            func1185 = sym func1185,
            func1186 = sym func1186,
            func1187 = sym func1187,
            func1188 = sym func1188,
            func1189 = sym func1189,
            func1190 = sym func1190,
            func1191 = sym func1191,
            func1192 = sym func1192,
            func1193 = sym func1193,
            func1194 = sym func1194,
            func1195 = sym func1195,
            func1196 = sym func1196,
            func1197 = sym func1197,
            func1198 = sym func1198,
            func1199 = sym func1199,
            func1200 = sym func1200,
            func1201 = sym func1201,
            func1202 = sym func1202,
            func1203 = sym func1203,
            func1204 = sym func1204,
            func1205 = sym func1205,
            func1206 = sym func1206,
            func1207 = sym func1207,
            func1208 = sym func1208,
            func1209 = sym func1209,
            func1210 = sym func1210,
            func1211 = sym func1211,
            func1212 = sym func1212,
            func1213 = sym func1213,
            func1214 = sym func1214,
            func1215 = sym func1215,
            func1216 = sym func1216,
            func1217 = sym func1217,
            func1218 = sym func1218,
            func1219 = sym func1219,
            func1220 = sym func1220,
            func1221 = sym func1221,
            func1222 = sym func1222,
            func1223 = sym func1223,
            func1224 = sym func1224,
            func1225 = sym func1225,
            func1226 = sym func1226,
            func1227 = sym func1227,
            func1228 = sym func1228,
            func1229 = sym func1229,
            func1230 = sym func1230,
            func1231 = sym func1231,
            func1232 = sym func1232,
            func1233 = sym func1233,
            func1234 = sym func1234,
            func1235 = sym func1235,
            func1236 = sym func1236,
            func1237 = sym func1237,
            func1238 = sym func1238,
            func1239 = sym func1239,
            func1240 = sym func1240,
            func1241 = sym func1241,
            func1242 = sym func1242,
            func1243 = sym func1243,
            func1244 = sym func1244,
            func1245 = sym func1245,
            func1246 = sym func1246,
            func1247 = sym func1247,
            func1248 = sym func1248,
            func1249 = sym func1249,
            func1250 = sym func1250,
            func1251 = sym func1251,
            func1252 = sym func1252,
            func1253 = sym func1253,
            func1254 = sym func1254,
            func1255 = sym func1255,
            func1256 = sym func1256,
            func1257 = sym func1257,
            func1258 = sym func1258,
            func1259 = sym func1259,
            func1260 = sym func1260,
            func1261 = sym func1261,
            func1262 = sym func1262,
            func1263 = sym func1263,
            func1264 = sym func1264,
            func1265 = sym func1265,
            func1266 = sym func1266,
            func1267 = sym func1267,
            func1268 = sym func1268,
            func1269 = sym func1269,
            func1270 = sym func1270,
            func1271 = sym func1271,
            func1272 = sym func1272,
            func1273 = sym func1273,
            func1274 = sym func1274,
            func1275 = sym func1275,
            func1276 = sym func1276,
            func1277 = sym func1277,
            func1278 = sym func1278,
            func1279 = sym func1279,
            func1280 = sym func1280,
            func1281 = sym func1281,
            func1282 = sym func1282,
            func1283 = sym func1283,
            func1284 = sym func1284,
            func1285 = sym func1285,
            func1286 = sym func1286,
            func1287 = sym func1287,
            func1288 = sym func1288,
            func1289 = sym func1289,
            func1290 = sym func1290,
            func1291 = sym func1291,
            func1292 = sym func1292,
            func1293 = sym func1293,
            func1294 = sym func1294,
            func1295 = sym func1295,
            func1296 = sym func1296,
            func1297 = sym func1297,
            func1298 = sym func1298,
            func1299 = sym func1299,
            func1300 = sym func1300,
            func1301 = sym func1301,
            func1302 = sym func1302,
            func1303 = sym func1303,
            func1304 = sym func1304,
            func1305 = sym func1305,
            func1306 = sym func1306,
            func1307 = sym func1307,
            func1308 = sym func1308,
            func1309 = sym func1309,
            func1310 = sym func1310,
            func1311 = sym func1311,
            func1312 = sym func1312,
            func1313 = sym func1313,
            func1314 = sym func1314,
            func1315 = sym func1315,
            func1316 = sym func1316,
            func1317 = sym func1317,
            func1318 = sym func1318,
            func1319 = sym func1319,
            func1320 = sym func1320,
            func1321 = sym func1321,
            func1322 = sym func1322,
            func1323 = sym func1323,
            func1324 = sym func1324,
            func1325 = sym func1325,
            func1326 = sym func1326,
            func1327 = sym func1327,
            func1328 = sym func1328,
            func1329 = sym func1329,
            func1330 = sym func1330,
            func1331 = sym func1331,
            func1332 = sym func1332,
            func1333 = sym func1333,
            func1334 = sym func1334,
            func1335 = sym func1335,
            func1336 = sym func1336,
            func1337 = sym func1337,
            func1338 = sym func1338,
            func1339 = sym func1339,
            func1340 = sym func1340,
            func1341 = sym func1341,
            func1342 = sym func1342,
            func1343 = sym func1343,
            func1344 = sym func1344,
            func1345 = sym func1345,
            func1346 = sym func1346,
            func1347 = sym func1347,
            func1348 = sym func1348,
            func1349 = sym func1349,
            func1350 = sym func1350,
            func1351 = sym func1351,
            func1352 = sym func1352,
            func1353 = sym func1353,
            func1354 = sym func1354,
            func1355 = sym func1355,
            func1356 = sym func1356,
            func1357 = sym func1357,
            func1358 = sym func1358,
            func1359 = sym func1359,
            func1360 = sym func1360,
            func1361 = sym func1361,
            func1362 = sym func1362,
            func1363 = sym func1363,
            func1364 = sym func1364,
            func1365 = sym func1365,
            func1366 = sym func1366,
            func1367 = sym func1367,
            func1368 = sym func1368,
            func1369 = sym func1369,
            func1370 = sym func1370,
            func1371 = sym func1371,
            func1372 = sym func1372,
            func1373 = sym func1373,
            func1374 = sym func1374,
            func1375 = sym func1375,
            func1376 = sym func1376,
            func1377 = sym func1377,
            func1378 = sym func1378,
            func1379 = sym func1379,
            func1380 = sym func1380,
            func1381 = sym func1381,
            func1382 = sym func1382,
            func1383 = sym func1383,
            func1384 = sym func1384,
            func1385 = sym func1385,
            func1386 = sym func1386,
            func1387 = sym func1387,
            func1388 = sym func1388,
            func1389 = sym func1389,
            func1390 = sym func1390,
            func1391 = sym func1391,
            func1392 = sym func1392,
            func1393 = sym func1393,
            func1394 = sym func1394,
            func1395 = sym func1395,
            func1396 = sym func1396,
            func1397 = sym func1397,
            func1398 = sym func1398,
            func1399 = sym func1399,
            func1400 = sym func1400,
            func1401 = sym func1401,
            func1402 = sym func1402,
            func1403 = sym func1403,
            func1404 = sym func1404,
            func1405 = sym func1405,
            func1406 = sym func1406,
            func1407 = sym func1407,
            func1408 = sym func1408,
            func1409 = sym func1409,
            func1410 = sym func1410,
            func1411 = sym func1411,
            func1412 = sym func1412,
            func1413 = sym func1413,
            func1414 = sym func1414,
            func1415 = sym func1415,
            func1416 = sym func1416,
            func1417 = sym func1417,
            func1418 = sym func1418,
            func1419 = sym func1419,
            func1420 = sym func1420,
            func1421 = sym func1421,
            func1422 = sym func1422,
            func1423 = sym func1423,
            func1424 = sym func1424,
            func1425 = sym func1425,
            func1426 = sym func1426,
            func1427 = sym func1427,
            func1428 = sym func1428,
            func1429 = sym func1429,
            func1430 = sym func1430,
            func1431 = sym func1431,
            func1432 = sym func1432,
            func1433 = sym func1433,
            func1434 = sym func1434,
            func1435 = sym func1435,
            func1436 = sym func1436,
            func1437 = sym func1437,
            func1438 = sym func1438,
            func1439 = sym func1439,
            func1440 = sym func1440,
            func1441 = sym func1441,
            func1442 = sym func1442,
            func1443 = sym func1443,
            func1444 = sym func1444,
            func1445 = sym func1445,
            func1446 = sym func1446,
            func1447 = sym func1447,
            func1448 = sym func1448,
            func1449 = sym func1449,
            func1450 = sym func1450,
            func1451 = sym func1451,
            func1452 = sym func1452,
            func1453 = sym func1453,
            func1454 = sym func1454,
            func1455 = sym func1455,
            func1456 = sym func1456,
            func1457 = sym func1457,
            func1458 = sym func1458,
            func1459 = sym func1459,
            func1460 = sym func1460,
            func1461 = sym func1461,
            func1462 = sym func1462,
            func1463 = sym func1463,
            func1464 = sym func1464,
            func1465 = sym func1465,
            func1466 = sym func1466,
            func1467 = sym func1467,
            func1468 = sym func1468,
            func1469 = sym func1469,
            func1470 = sym func1470,
            func1471 = sym func1471,
            func1472 = sym func1472,
            func1473 = sym func1473,
            func1474 = sym func1474,
            func1475 = sym func1475,
            func1476 = sym func1476,
            func1477 = sym func1477,
            func1478 = sym func1478,
            func1479 = sym func1479,
            func1480 = sym func1480,
            func1481 = sym func1481,
            func1482 = sym func1482,
            func1483 = sym func1483,
            func1484 = sym func1484,
            func1485 = sym func1485,
            func1486 = sym func1486,
            func1487 = sym func1487,
            func1488 = sym func1488,
            func1489 = sym func1489,
            func1490 = sym func1490,
            func1491 = sym func1491,
            func1492 = sym func1492,
            func1493 = sym func1493,
            func1494 = sym func1494,
            func1495 = sym func1495,
            func1496 = sym func1496,
            func1497 = sym func1497,
            func1498 = sym func1498,
            func1499 = sym func1499,
            func1500 = sym func1500,
            func1501 = sym func1501,
            func1502 = sym func1502,
            func1503 = sym func1503,
            func1504 = sym func1504,
            func1505 = sym func1505,
            func1506 = sym func1506,
            func1507 = sym func1507,
            func1508 = sym func1508,
            func1509 = sym func1509,
            func1510 = sym func1510,
            func1511 = sym func1511,
            func1512 = sym func1512,
            func1513 = sym func1513,
            func1514 = sym func1514,
            func1515 = sym func1515,
            func1516 = sym func1516,
            func1517 = sym func1517,
            func1518 = sym func1518,
            func1519 = sym func1519,
            func1520 = sym func1520,
            func1521 = sym func1521,
            func1522 = sym func1522,
            func1523 = sym func1523,
            func1524 = sym func1524,
            func1525 = sym func1525,
            func1526 = sym func1526,
            func1527 = sym func1527,
            func1528 = sym func1528,
            func1529 = sym func1529,
            func1530 = sym func1530,
            func1531 = sym func1531,
            func1532 = sym func1532,
            func1533 = sym func1533,
            func1534 = sym func1534,
            func1535 = sym func1535,
            func1536 = sym func1536,
            func1537 = sym func1537,
            func1538 = sym func1538,
            func1539 = sym func1539,
            func1540 = sym func1540,
            func1541 = sym func1541,
            func1542 = sym func1542,
            func1543 = sym func1543,
            func1544 = sym func1544,
            func1545 = sym func1545,
            func1546 = sym func1546,
            func1547 = sym func1547,
            func1548 = sym func1548,
            func1549 = sym func1549,
            func1550 = sym func1550,
            func1551 = sym func1551,
            func1552 = sym func1552,
            func1553 = sym func1553,
            func1554 = sym func1554,
            func1555 = sym func1555,
            func1556 = sym func1556,
            func1557 = sym func1557,
            func1558 = sym func1558,
            func1559 = sym func1559,
            func1560 = sym func1560,
            func1561 = sym func1561,
            func1562 = sym func1562,
            func1563 = sym func1563,
            func1564 = sym func1564,
            func1565 = sym func1565,
            func1566 = sym func1566,
            func1567 = sym func1567,
            func1568 = sym func1568,
            func1569 = sym func1569,
            func1570 = sym func1570,
            func1571 = sym func1571,
            func1572 = sym func1572,
            func1573 = sym func1573,
            func1574 = sym func1574,
            func1575 = sym func1575,
            func1576 = sym func1576,
            func1577 = sym func1577,
            func1578 = sym func1578,
            func1579 = sym func1579,
            func1580 = sym func1580,
            func1581 = sym func1581,
            func1582 = sym func1582,
            func1583 = sym func1583,
            func1584 = sym func1584,
            func1585 = sym func1585,
            func1586 = sym func1586,
            func1587 = sym func1587,
            func1588 = sym func1588,
            func1589 = sym func1589,
            func1590 = sym func1590,
            func1591 = sym func1591,
            func1592 = sym func1592,
            func1593 = sym func1593,
            func1594 = sym func1594,
            func1595 = sym func1595,
            func1596 = sym func1596,
            func1597 = sym func1597,
            func1598 = sym func1598,
            func1599 = sym func1599,
            func1600 = sym func1600,
            func1601 = sym func1601,
            func1602 = sym func1602,
            func1603 = sym func1603,
            func1604 = sym func1604,
            func1605 = sym func1605,
            func1606 = sym func1606,
            func1607 = sym func1607,
            func1608 = sym func1608,
            func1609 = sym func1609,
            func1610 = sym func1610,
            func1611 = sym func1611,
            func1612 = sym func1612,
            func1613 = sym func1613,
            func1614 = sym func1614,
            func1615 = sym func1615,
            func1616 = sym func1616,
            func1617 = sym func1617,
            func1618 = sym func1618,
            func1619 = sym func1619,
            func1620 = sym func1620,
            func1621 = sym func1621,
            func1622 = sym func1622,
            func1623 = sym func1623,
            func1624 = sym func1624,
            func1625 = sym func1625,
            func1626 = sym func1626,
            func1627 = sym func1627,
            func1628 = sym func1628,
            func1629 = sym func1629,
            func1630 = sym func1630,
            func1631 = sym func1631,
            func1632 = sym func1632,
            func1633 = sym func1633,
            func1634 = sym func1634,
            func1635 = sym func1635,
            func1636 = sym func1636,
            func1637 = sym func1637,
            func1638 = sym func1638,
            func1639 = sym func1639,
            func1640 = sym func1640,
            func1641 = sym func1641,
            func1642 = sym func1642,
            func1643 = sym func1643,
            func1644 = sym func1644,
            func1645 = sym func1645,
            func1646 = sym func1646,
            func1647 = sym func1647,
            func1648 = sym func1648,
            func1649 = sym func1649,
            func1650 = sym func1650,
            func1651 = sym func1651,
            func1652 = sym func1652,
            func1653 = sym func1653,
            func1654 = sym func1654,
            func1655 = sym func1655,
            func1656 = sym func1656,
            func1657 = sym func1657,
            func1658 = sym func1658,
            func1659 = sym func1659,
            func1660 = sym func1660,
            func1661 = sym func1661,
            func1662 = sym func1662,
            func1663 = sym func1663,
            func1664 = sym func1664,
            func1665 = sym func1665,
            func1666 = sym func1666,
            func1667 = sym func1667,
            func1668 = sym func1668,
            func1669 = sym func1669,
            func1670 = sym func1670,
            func1671 = sym func1671,
            func1672 = sym func1672,
            func1673 = sym func1673,
            func1674 = sym func1674,
            func1675 = sym func1675,
            func1676 = sym func1676,
            func1677 = sym func1677,
            func1678 = sym func1678,
            func1679 = sym func1679,
            func1680 = sym func1680,
            func1681 = sym func1681,
            func1682 = sym func1682,
            func1683 = sym func1683,
            func1684 = sym func1684,
            func1685 = sym func1685,
            func1686 = sym func1686,
            func1687 = sym func1687,
            func1688 = sym func1688,
            func1689 = sym func1689,
            func1690 = sym func1690,
            func1691 = sym func1691,
            func1692 = sym func1692,
            func1693 = sym func1693,
            func1694 = sym func1694,
            func1695 = sym func1695,
            func1696 = sym func1696,
            func1697 = sym func1697,
            func1698 = sym func1698,
            func1699 = sym func1699,
            func1700 = sym func1700,
            func1701 = sym func1701,
            func1702 = sym func1702,
            func1703 = sym func1703,
            func1704 = sym func1704,
            func1705 = sym func1705,
            func1706 = sym func1706,
            func1707 = sym func1707,
            func1708 = sym func1708,
            func1709 = sym func1709,
            func1710 = sym func1710,
            func1711 = sym func1711,
            func1712 = sym func1712,
            func1713 = sym func1713,
            func1714 = sym func1714,
            func1715 = sym func1715,
            func1716 = sym func1716,
            func1717 = sym func1717,
            func1718 = sym func1718,
            func1719 = sym func1719,
            func1720 = sym func1720,
            func1721 = sym func1721,
            func1722 = sym func1722,
            func1723 = sym func1723,
            func1724 = sym func1724,
            func1725 = sym func1725,
            func1726 = sym func1726,
            func1727 = sym func1727,
            func1728 = sym func1728,
            func1729 = sym func1729,
            func1730 = sym func1730,
            func1731 = sym func1731,
            func1732 = sym func1732,
            func1733 = sym func1733,
            func1734 = sym func1734,
            func1735 = sym func1735,
            func1736 = sym func1736,
            func1737 = sym func1737,
            func1738 = sym func1738,
            func1739 = sym func1739,
            func1740 = sym func1740,
            func1741 = sym func1741,
            func1742 = sym func1742,
            func1743 = sym func1743,
            func1744 = sym func1744,
            func1745 = sym func1745,
            func1746 = sym func1746,
            func1747 = sym func1747,
            func1748 = sym func1748,
            func1749 = sym func1749,
            func1750 = sym func1750,
            func1751 = sym func1751,
            func1752 = sym func1752,
            func1753 = sym func1753,
            func1754 = sym func1754,
            func1755 = sym func1755,
            func1756 = sym func1756,
            func1757 = sym func1757,
            func1758 = sym func1758,
            func1759 = sym func1759,
            func1760 = sym func1760,
            func1761 = sym func1761,
            func1762 = sym func1762,
            func1763 = sym func1763,
            func1764 = sym func1764,
            func1765 = sym func1765,
            func1766 = sym func1766,
            func1767 = sym func1767,
            func1768 = sym func1768,
            func1769 = sym func1769,
            func1770 = sym func1770,
            func1771 = sym func1771,
            func1772 = sym func1772,
            func1773 = sym func1773,
            func1774 = sym func1774,
            func1775 = sym func1775,
            func1776 = sym func1776,
            func1777 = sym func1777,
            func1778 = sym func1778,
            func1779 = sym func1779,
            func1780 = sym func1780,
            func1781 = sym func1781,
            func1782 = sym func1782,
            func1783 = sym func1783,
            func1784 = sym func1784,
            func1785 = sym func1785,
            func1786 = sym func1786,
            func1787 = sym func1787,
            func1788 = sym func1788,
            func1789 = sym func1789,
            func1790 = sym func1790,
            func1791 = sym func1791,
            func1792 = sym func1792,
            func1793 = sym func1793,
            func1794 = sym func1794,
            func1795 = sym func1795,
            func1796 = sym func1796,
            func1797 = sym func1797,
            func1798 = sym func1798,
            func1799 = sym func1799,
            func1800 = sym func1800,
            func1801 = sym func1801,
            func1802 = sym func1802,
            func1803 = sym func1803,
            func1804 = sym func1804,
            func1805 = sym func1805,
            func1806 = sym func1806,
            func1807 = sym func1807,
            func1808 = sym func1808,
            func1809 = sym func1809,
            func1810 = sym func1810,
            func1811 = sym func1811,
            func1812 = sym func1812,
            func1813 = sym func1813,
            func1814 = sym func1814,
            func1815 = sym func1815,
            func1816 = sym func1816,
            func1817 = sym func1817,
            func1818 = sym func1818,
            func1819 = sym func1819,
            func1820 = sym func1820,
            func1821 = sym func1821,
            func1822 = sym func1822,
            func1823 = sym func1823,
            func1824 = sym func1824,
            func1825 = sym func1825,
            func1826 = sym func1826,
            func1827 = sym func1827,
            func1828 = sym func1828,
            func1829 = sym func1829,
            func1830 = sym func1830,
            func1831 = sym func1831,
            func1832 = sym func1832,
            func1833 = sym func1833,
            func1834 = sym func1834,
            func1835 = sym func1835,
            func1836 = sym func1836,
            func1837 = sym func1837,
            func1838 = sym func1838,
            func1839 = sym func1839,
            func1840 = sym func1840,
            func1841 = sym func1841,
            func1842 = sym func1842,
            func1843 = sym func1843,
            func1844 = sym func1844,
            func1845 = sym func1845,
            func1846 = sym func1846,
            func1847 = sym func1847,
            func1848 = sym func1848,
            func1849 = sym func1849,
            func1850 = sym func1850,
            func1851 = sym func1851,
            func1852 = sym func1852,
            func1853 = sym func1853,
            func1854 = sym func1854,
            func1855 = sym func1855,
            func1856 = sym func1856,
            func1857 = sym func1857,
            func1858 = sym func1858,
            func1859 = sym func1859,
            func1860 = sym func1860,
            func1861 = sym func1861,
            func1862 = sym func1862,
            func1863 = sym func1863,
            func1864 = sym func1864,
            func1865 = sym func1865,
            func1866 = sym func1866,
            func1867 = sym func1867,
            func1868 = sym func1868,
            func1869 = sym func1869,
            func1870 = sym func1870,
            func1871 = sym func1871,
            func1872 = sym func1872,
            func1873 = sym func1873,
            func1874 = sym func1874,
            func1875 = sym func1875,
            func1876 = sym func1876,
            func1877 = sym func1877,
            func1878 = sym func1878,
            func1879 = sym func1879,
            func1880 = sym func1880,
            func1881 = sym func1881,
            func1882 = sym func1882,
            func1883 = sym func1883,
            func1884 = sym func1884,
            func1885 = sym func1885,
            func1886 = sym func1886,
            func1887 = sym func1887,
            func1888 = sym func1888,
            func1889 = sym func1889,
            func1890 = sym func1890,
            func1891 = sym func1891,
            func1892 = sym func1892,
            func1893 = sym func1893,
            func1894 = sym func1894,
            func1895 = sym func1895,
            func1896 = sym func1896,
            func1897 = sym func1897,
            func1898 = sym func1898,
            func1899 = sym func1899,
            func1900 = sym func1900,
            func1901 = sym func1901,
            func1902 = sym func1902,
            func1903 = sym func1903,
            func1904 = sym func1904,
            func1905 = sym func1905,
            func1906 = sym func1906,
            func1907 = sym func1907,
            func1908 = sym func1908,
            func1909 = sym func1909,
            func1910 = sym func1910,
            func1911 = sym func1911,
            func1912 = sym func1912,
            func1913 = sym func1913,
            func1914 = sym func1914,
            func1915 = sym func1915,
            func1916 = sym func1916,
            func1917 = sym func1917,
            func1918 = sym func1918,
            func1919 = sym func1919,
            func1920 = sym func1920,
            func1921 = sym func1921,
            func1922 = sym func1922,
            func1923 = sym func1923,
            func1924 = sym func1924,
            func1925 = sym func1925,
            func1926 = sym func1926,
            func1927 = sym func1927,
            func1928 = sym func1928,
            func1929 = sym func1929,
            func1930 = sym func1930,
            func1931 = sym func1931,
            func1932 = sym func1932,
            func1933 = sym func1933,
            func1934 = sym func1934,
            func1935 = sym func1935,
            func1936 = sym func1936,
            func1937 = sym func1937,
            func1938 = sym func1938,
            func1939 = sym func1939,
            func1940 = sym func1940,
            func1941 = sym func1941,
            func1942 = sym func1942,
            func1943 = sym func1943,
            func1944 = sym func1944,
            func1945 = sym func1945,
            func1946 = sym func1946,
            func1947 = sym func1947,
            func1948 = sym func1948,
            func1949 = sym func1949,
            func1950 = sym func1950,
            func1951 = sym func1951,
            func1952 = sym func1952,
            func1953 = sym func1953,
            func1954 = sym func1954,
            func1955 = sym func1955,
            func1956 = sym func1956,
            func1957 = sym func1957,
            func1958 = sym func1958,
            func1959 = sym func1959,
            func1960 = sym func1960,
            func1961 = sym func1961,
            func1962 = sym func1962,
            func1963 = sym func1963,
            func1964 = sym func1964,
            func1965 = sym func1965,
            func1966 = sym func1966,
            func1967 = sym func1967,
            func1968 = sym func1968,
            func1969 = sym func1969,
            func1970 = sym func1970,
            func1971 = sym func1971,
            func1972 = sym func1972,
            func1973 = sym func1973,
            func1974 = sym func1974,
            func1975 = sym func1975,
            func1976 = sym func1976,
            func1977 = sym func1977,
            func1978 = sym func1978,
            func1979 = sym func1979,
            func1980 = sym func1980,
            func1981 = sym func1981,
            func1982 = sym func1982,
            func1983 = sym func1983,
            func1984 = sym func1984,
            func1985 = sym func1985,
            func1986 = sym func1986,
            func1987 = sym func1987,
            func1988 = sym func1988,
            func1989 = sym func1989,
            func1990 = sym func1990,
            func1991 = sym func1991,
            func1992 = sym func1992,
            func1993 = sym func1993,
            func1994 = sym func1994,
            func1995 = sym func1995,
            func1996 = sym func1996,
            func1997 = sym func1997,
            func1998 = sym func1998,
            func1999 = sym func1999,
            func2000 = sym func2000,
            func2001 = sym func2001,
            func2002 = sym func2002,
            func2003 = sym func2003,
            func2004 = sym func2004,
            func2005 = sym func2005,
            func2006 = sym func2006,
            func2007 = sym func2007,
            func2008 = sym func2008,
            func2009 = sym func2009,
            func2010 = sym func2010,
            func2011 = sym func2011,
            func2012 = sym func2012,
            func2013 = sym func2013,
            func2014 = sym func2014,
            func2015 = sym func2015,
            func2016 = sym func2016,
            func2017 = sym func2017,
            func2018 = sym func2018,
            func2019 = sym func2019,
            func2020 = sym func2020,
            func2021 = sym func2021,
            func2022 = sym func2022,
            func2023 = sym func2023,
            func2024 = sym func2024,
            func2025 = sym func2025,
            func2026 = sym func2026,
            func2027 = sym func2027,
            func2028 = sym func2028,
            func2029 = sym func2029,
            func2030 = sym func2030,
            func2031 = sym func2031,
            func2032 = sym func2032,
            func2033 = sym func2033,
            func2034 = sym func2034,
            func2035 = sym func2035,
            func2036 = sym func2036,
            func2037 = sym func2037,
            func2038 = sym func2038,
            func2039 = sym func2039,
            func2040 = sym func2040,
            func2041 = sym func2041,
            func2042 = sym func2042,
            func2043 = sym func2043,
            func2044 = sym func2044,
            func2045 = sym func2045,
            func2046 = sym func2046,
            func2047 = sym func2047,
            func2048 = sym func2048,
            func2049 = sym func2049,
            func2050 = sym func2050,
            func2051 = sym func2051,
            func2052 = sym func2052,
            func2053 = sym func2053,
            func2054 = sym func2054,
            func2055 = sym func2055,
            func2056 = sym func2056,
            func2057 = sym func2057,
            func2058 = sym func2058,
            func2059 = sym func2059,
            func2060 = sym func2060,
            func2061 = sym func2061,
            func2062 = sym func2062,
            func2063 = sym func2063,
            func2064 = sym func2064,
            func2065 = sym func2065,
            func2066 = sym func2066,
            func2067 = sym func2067,
            func2068 = sym func2068,
            func2069 = sym func2069,
            func2070 = sym func2070,
            func2071 = sym func2071,
            func2072 = sym func2072,
            func2073 = sym func2073,
            func2074 = sym func2074,
            func2075 = sym func2075,
            func2076 = sym func2076,
            func2077 = sym func2077,
            func2078 = sym func2078,
            func2079 = sym func2079,
            func2080 = sym func2080,
            func2081 = sym func2081,
            func2082 = sym func2082,
            func2083 = sym func2083,
            func2084 = sym func2084,
            func2085 = sym func2085,
            func2086 = sym func2086,
            func2087 = sym func2087,
            func2088 = sym func2088,
            func2089 = sym func2089,
            func2090 = sym func2090,
            func2091 = sym func2091,
            func2092 = sym func2092,
            func2093 = sym func2093,
            func2094 = sym func2094,
            func2095 = sym func2095,
            func2096 = sym func2096,
            func2097 = sym func2097,
            func2098 = sym func2098,
            func2099 = sym func2099,
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprogs_1100_bad
extern "C" fn subprogs_1100_bad() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = r0;",
            "call {func1000};",
            "r1 = r0;",
            "call {func1001};",
            "r1 = r0;",
            "call {func1002};",
            "r1 = r0;",
            "call {func1003};",
            "r1 = r0;",
            "call {func1004};",
            "r1 = r0;",
            "call {func1005};",
            "r1 = r0;",
            "call {func1006};",
            "r1 = r0;",
            "call {func1007};",
            "r1 = r0;",
            "call {func1008};",
            "r1 = r0;",
            "call {func1009};",
            "r1 = r0;",
            "call {func1010};",
            "r1 = r0;",
            "call {func1011};",
            "r1 = r0;",
            "call {func1012};",
            "r1 = r0;",
            "call {func1013};",
            "r1 = r0;",
            "call {func1014};",
            "r1 = r0;",
            "call {func1015};",
            "r1 = r0;",
            "call {func1016};",
            "r1 = r0;",
            "call {func1017};",
            "r1 = r0;",
            "call {func1018};",
            "r1 = r0;",
            "call {func1019};",
            "r1 = r0;",
            "call {func1020};",
            "r1 = r0;",
            "call {func1021};",
            "r1 = r0;",
            "call {func1022};",
            "r1 = r0;",
            "call {func1023};",
            "r1 = r0;",
            "call {func1024};",
            "r1 = r0;",
            "call {func1025};",
            "r1 = r0;",
            "call {func1026};",
            "r1 = r0;",
            "call {func1027};",
            "r1 = r0;",
            "call {func1028};",
            "r1 = r0;",
            "call {func1029};",
            "r1 = r0;",
            "call {func1030};",
            "r1 = r0;",
            "call {func1031};",
            "r1 = r0;",
            "call {func1032};",
            "r1 = r0;",
            "call {func1033};",
            "r1 = r0;",
            "call {func1034};",
            "r1 = r0;",
            "call {func1035};",
            "r1 = r0;",
            "call {func1036};",
            "r1 = r0;",
            "call {func1037};",
            "r1 = r0;",
            "call {func1038};",
            "r1 = r0;",
            "call {func1039};",
            "r1 = r0;",
            "call {func1040};",
            "r1 = r0;",
            "call {func1041};",
            "r1 = r0;",
            "call {func1042};",
            "r1 = r0;",
            "call {func1043};",
            "r1 = r0;",
            "call {func1044};",
            "r1 = r0;",
            "call {func1045};",
            "r1 = r0;",
            "call {func1046};",
            "r1 = r0;",
            "call {func1047};",
            "r1 = r0;",
            "call {func1048};",
            "r1 = r0;",
            "call {func1049};",
            "r1 = r0;",
            "call {func1050};",
            "r1 = r0;",
            "call {func1051};",
            "r1 = r0;",
            "call {func1052};",
            "r1 = r0;",
            "call {func1053};",
            "r1 = r0;",
            "call {func1054};",
            "r1 = r0;",
            "call {func1055};",
            "r1 = r0;",
            "call {func1056};",
            "r1 = r0;",
            "call {func1057};",
            "r1 = r0;",
            "call {func1058};",
            "r1 = r0;",
            "call {func1059};",
            "r1 = r0;",
            "call {func1060};",
            "r1 = r0;",
            "call {func1061};",
            "r1 = r0;",
            "call {func1062};",
            "r1 = r0;",
            "call {func1063};",
            "r1 = r0;",
            "call {func1064};",
            "r1 = r0;",
            "call {func1065};",
            "r1 = r0;",
            "call {func1066};",
            "r1 = r0;",
            "call {func1067};",
            "r1 = r0;",
            "call {func1068};",
            "r1 = r0;",
            "call {func1069};",
            "r1 = r0;",
            "call {func1070};",
            "r1 = r0;",
            "call {func1071};",
            "r1 = r0;",
            "call {func1072};",
            "r1 = r0;",
            "call {func1073};",
            "r1 = r0;",
            "call {func1074};",
            "r1 = r0;",
            "call {func1075};",
            "r1 = r0;",
            "call {func1076};",
            "r1 = r0;",
            "call {func1077};",
            "r1 = r0;",
            "call {func1078};",
            "r1 = r0;",
            "call {func1079};",
            "r1 = r0;",
            "call {func1080};",
            "r1 = r0;",
            "call {func1081};",
            "r1 = r0;",
            "call {func1082};",
            "r1 = r0;",
            "call {func1083};",
            "r1 = r0;",
            "call {func1084};",
            "r1 = r0;",
            "call {func1085};",
            "r1 = r0;",
            "call {func1086};",
            "r1 = r0;",
            "call {func1087};",
            "r1 = r0;",
            "call {func1088};",
            "r1 = r0;",
            "call {func1089};",
            "r1 = r0;",
            "call {func1090};",
            "r1 = r0;",
            "call {func1091};",
            "r1 = r0;",
            "call {func1092};",
            "r1 = r0;",
            "call {func1093};",
            "r1 = r0;",
            "call {func1094};",
            "r1 = r0;",
            "call {func1095};",
            "r1 = r0;",
            "call {func1096};",
            "r1 = r0;",
            "call {func1097};",
            "r1 = r0;",
            "call {func1098};",
            "r1 = r0;",
            "call {func1099};",
            "r1 = r0;",
            "call {func1100};",
            "r1 = r0;",
            "call {func1101};",
            "r1 = r0;",
            "call {func1102};",
            "r1 = r0;",
            "call {func1103};",
            "r1 = r0;",
            "call {func1104};",
            "r1 = r0;",
            "call {func1105};",
            "r1 = r0;",
            "call {func1106};",
            "r1 = r0;",
            "call {func1107};",
            "r1 = r0;",
            "call {func1108};",
            "r1 = r0;",
            "call {func1109};",
            "r1 = r0;",
            "call {func1110};",
            "r1 = r0;",
            "call {func1111};",
            "r1 = r0;",
            "call {func1112};",
            "r1 = r0;",
            "call {func1113};",
            "r1 = r0;",
            "call {func1114};",
            "r1 = r0;",
            "call {func1115};",
            "r1 = r0;",
            "call {func1116};",
            "r1 = r0;",
            "call {func1117};",
            "r1 = r0;",
            "call {func1118};",
            "r1 = r0;",
            "call {func1119};",
            "r1 = r0;",
            "call {func1120};",
            "r1 = r0;",
            "call {func1121};",
            "r1 = r0;",
            "call {func1122};",
            "r1 = r0;",
            "call {func1123};",
            "r1 = r0;",
            "call {func1124};",
            "r1 = r0;",
            "call {func1125};",
            "r1 = r0;",
            "call {func1126};",
            "r1 = r0;",
            "call {func1127};",
            "r1 = r0;",
            "call {func1128};",
            "r1 = r0;",
            "call {func1129};",
            "r1 = r0;",
            "call {func1130};",
            "r1 = r0;",
            "call {func1131};",
            "r1 = r0;",
            "call {func1132};",
            "r1 = r0;",
            "call {func1133};",
            "r1 = r0;",
            "call {func1134};",
            "r1 = r0;",
            "call {func1135};",
            "r1 = r0;",
            "call {func1136};",
            "r1 = r0;",
            "call {func1137};",
            "r1 = r0;",
            "call {func1138};",
            "r1 = r0;",
            "call {func1139};",
            "r1 = r0;",
            "call {func1140};",
            "r1 = r0;",
            "call {func1141};",
            "r1 = r0;",
            "call {func1142};",
            "r1 = r0;",
            "call {func1143};",
            "r1 = r0;",
            "call {func1144};",
            "r1 = r0;",
            "call {func1145};",
            "r1 = r0;",
            "call {func1146};",
            "r1 = r0;",
            "call {func1147};",
            "r1 = r0;",
            "call {func1148};",
            "r1 = r0;",
            "call {func1149};",
            "r1 = r0;",
            "call {func1150};",
            "r1 = r0;",
            "call {func1151};",
            "r1 = r0;",
            "call {func1152};",
            "r1 = r0;",
            "call {func1153};",
            "r1 = r0;",
            "call {func1154};",
            "r1 = r0;",
            "call {func1155};",
            "r1 = r0;",
            "call {func1156};",
            "r1 = r0;",
            "call {func1157};",
            "r1 = r0;",
            "call {func1158};",
            "r1 = r0;",
            "call {func1159};",
            "r1 = r0;",
            "call {func1160};",
            "r1 = r0;",
            "call {func1161};",
            "r1 = r0;",
            "call {func1162};",
            "r1 = r0;",
            "call {func1163};",
            "r1 = r0;",
            "call {func1164};",
            "r1 = r0;",
            "call {func1165};",
            "r1 = r0;",
            "call {func1166};",
            "r1 = r0;",
            "call {func1167};",
            "r1 = r0;",
            "call {func1168};",
            "r1 = r0;",
            "call {func1169};",
            "r1 = r0;",
            "call {func1170};",
            "r1 = r0;",
            "call {func1171};",
            "r1 = r0;",
            "call {func1172};",
            "r1 = r0;",
            "call {func1173};",
            "r1 = r0;",
            "call {func1174};",
            "r1 = r0;",
            "call {func1175};",
            "r1 = r0;",
            "call {func1176};",
            "r1 = r0;",
            "call {func1177};",
            "r1 = r0;",
            "call {func1178};",
            "r1 = r0;",
            "call {func1179};",
            "r1 = r0;",
            "call {func1180};",
            "r1 = r0;",
            "call {func1181};",
            "r1 = r0;",
            "call {func1182};",
            "r1 = r0;",
            "call {func1183};",
            "r1 = r0;",
            "call {func1184};",
            "r1 = r0;",
            "call {func1185};",
            "r1 = r0;",
            "call {func1186};",
            "r1 = r0;",
            "call {func1187};",
            "r1 = r0;",
            "call {func1188};",
            "r1 = r0;",
            "call {func1189};",
            "r1 = r0;",
            "call {func1190};",
            "r1 = r0;",
            "call {func1191};",
            "r1 = r0;",
            "call {func1192};",
            "r1 = r0;",
            "call {func1193};",
            "r1 = r0;",
            "call {func1194};",
            "r1 = r0;",
            "call {func1195};",
            "r1 = r0;",
            "call {func1196};",
            "r1 = r0;",
            "call {func1197};",
            "r1 = r0;",
            "call {func1198};",
            "r1 = r0;",
            "call {func1199};",
            "r1 = r0;",
            "call {func1200};",
            "r1 = r0;",
            "call {func1201};",
            "r1 = r0;",
            "call {func1202};",
            "r1 = r0;",
            "call {func1203};",
            "r1 = r0;",
            "call {func1204};",
            "r1 = r0;",
            "call {func1205};",
            "r1 = r0;",
            "call {func1206};",
            "r1 = r0;",
            "call {func1207};",
            "r1 = r0;",
            "call {func1208};",
            "r1 = r0;",
            "call {func1209};",
            "r1 = r0;",
            "call {func1210};",
            "r1 = r0;",
            "call {func1211};",
            "r1 = r0;",
            "call {func1212};",
            "r1 = r0;",
            "call {func1213};",
            "r1 = r0;",
            "call {func1214};",
            "r1 = r0;",
            "call {func1215};",
            "r1 = r0;",
            "call {func1216};",
            "r1 = r0;",
            "call {func1217};",
            "r1 = r0;",
            "call {func1218};",
            "r1 = r0;",
            "call {func1219};",
            "r1 = r0;",
            "call {func1220};",
            "r1 = r0;",
            "call {func1221};",
            "r1 = r0;",
            "call {func1222};",
            "r1 = r0;",
            "call {func1223};",
            "r1 = r0;",
            "call {func1224};",
            "r1 = r0;",
            "call {func1225};",
            "r1 = r0;",
            "call {func1226};",
            "r1 = r0;",
            "call {func1227};",
            "r1 = r0;",
            "call {func1228};",
            "r1 = r0;",
            "call {func1229};",
            "r1 = r0;",
            "call {func1230};",
            "r1 = r0;",
            "call {func1231};",
            "r1 = r0;",
            "call {func1232};",
            "r1 = r0;",
            "call {func1233};",
            "r1 = r0;",
            "call {func1234};",
            "r1 = r0;",
            "call {func1235};",
            "r1 = r0;",
            "call {func1236};",
            "r1 = r0;",
            "call {func1237};",
            "r1 = r0;",
            "call {func1238};",
            "r1 = r0;",
            "call {func1239};",
            "r1 = r0;",
            "call {func1240};",
            "r1 = r0;",
            "call {func1241};",
            "r1 = r0;",
            "call {func1242};",
            "r1 = r0;",
            "call {func1243};",
            "r1 = r0;",
            "call {func1244};",
            "r1 = r0;",
            "call {func1245};",
            "r1 = r0;",
            "call {func1246};",
            "r1 = r0;",
            "call {func1247};",
            "r1 = r0;",
            "call {func1248};",
            "r1 = r0;",
            "call {func1249};",
            "r1 = r0;",
            "call {func1250};",
            "r1 = r0;",
            "call {func1251};",
            "r1 = r0;",
            "call {func1252};",
            "r1 = r0;",
            "call {func1253};",
            "r1 = r0;",
            "call {func1254};",
            "r1 = r0;",
            "call {func1255};",
            "r1 = r0;",
            "call {func1256};",
            "r1 = r0;",
            "call {func1257};",
            "r1 = r0;",
            "call {func1258};",
            "r1 = r0;",
            "call {func1259};",
            "r1 = r0;",
            "call {func1260};",
            "r1 = r0;",
            "call {func1261};",
            "r1 = r0;",
            "call {func1262};",
            "r1 = r0;",
            "call {func1263};",
            "r1 = r0;",
            "call {func1264};",
            "r1 = r0;",
            "call {func1265};",
            "r1 = r0;",
            "call {func1266};",
            "r1 = r0;",
            "call {func1267};",
            "r1 = r0;",
            "call {func1268};",
            "r1 = r0;",
            "call {func1269};",
            "r1 = r0;",
            "call {func1270};",
            "r1 = r0;",
            "call {func1271};",
            "r1 = r0;",
            "call {func1272};",
            "r1 = r0;",
            "call {func1273};",
            "r1 = r0;",
            "call {func1274};",
            "r1 = r0;",
            "call {func1275};",
            "r1 = r0;",
            "call {func1276};",
            "r1 = r0;",
            "call {func1277};",
            "r1 = r0;",
            "call {func1278};",
            "r1 = r0;",
            "call {func1279};",
            "r1 = r0;",
            "call {func1280};",
            "r1 = r0;",
            "call {func1281};",
            "r1 = r0;",
            "call {func1282};",
            "r1 = r0;",
            "call {func1283};",
            "r1 = r0;",
            "call {func1284};",
            "r1 = r0;",
            "call {func1285};",
            "r1 = r0;",
            "call {func1286};",
            "r1 = r0;",
            "call {func1287};",
            "r1 = r0;",
            "call {func1288};",
            "r1 = r0;",
            "call {func1289};",
            "r1 = r0;",
            "call {func1290};",
            "r1 = r0;",
            "call {func1291};",
            "r1 = r0;",
            "call {func1292};",
            "r1 = r0;",
            "call {func1293};",
            "r1 = r0;",
            "call {func1294};",
            "r1 = r0;",
            "call {func1295};",
            "r1 = r0;",
            "call {func1296};",
            "r1 = r0;",
            "call {func1297};",
            "r1 = r0;",
            "call {func1298};",
            "r1 = r0;",
            "call {func1299};",
            "r1 = r0;",
            "call {func1300};",
            "r1 = r0;",
            "call {func1301};",
            "r1 = r0;",
            "call {func1302};",
            "r1 = r0;",
            "call {func1303};",
            "r1 = r0;",
            "call {func1304};",
            "r1 = r0;",
            "call {func1305};",
            "r1 = r0;",
            "call {func1306};",
            "r1 = r0;",
            "call {func1307};",
            "r1 = r0;",
            "call {func1308};",
            "r1 = r0;",
            "call {func1309};",
            "r1 = r0;",
            "call {func1310};",
            "r1 = r0;",
            "call {func1311};",
            "r1 = r0;",
            "call {func1312};",
            "r1 = r0;",
            "call {func1313};",
            "r1 = r0;",
            "call {func1314};",
            "r1 = r0;",
            "call {func1315};",
            "r1 = r0;",
            "call {func1316};",
            "r1 = r0;",
            "call {func1317};",
            "r1 = r0;",
            "call {func1318};",
            "r1 = r0;",
            "call {func1319};",
            "r1 = r0;",
            "call {func1320};",
            "r1 = r0;",
            "call {func1321};",
            "r1 = r0;",
            "call {func1322};",
            "r1 = r0;",
            "call {func1323};",
            "r1 = r0;",
            "call {func1324};",
            "r1 = r0;",
            "call {func1325};",
            "r1 = r0;",
            "call {func1326};",
            "r1 = r0;",
            "call {func1327};",
            "r1 = r0;",
            "call {func1328};",
            "r1 = r0;",
            "call {func1329};",
            "r1 = r0;",
            "call {func1330};",
            "r1 = r0;",
            "call {func1331};",
            "r1 = r0;",
            "call {func1332};",
            "r1 = r0;",
            "call {func1333};",
            "r1 = r0;",
            "call {func1334};",
            "r1 = r0;",
            "call {func1335};",
            "r1 = r0;",
            "call {func1336};",
            "r1 = r0;",
            "call {func1337};",
            "r1 = r0;",
            "call {func1338};",
            "r1 = r0;",
            "call {func1339};",
            "r1 = r0;",
            "call {func1340};",
            "r1 = r0;",
            "call {func1341};",
            "r1 = r0;",
            "call {func1342};",
            "r1 = r0;",
            "call {func1343};",
            "r1 = r0;",
            "call {func1344};",
            "r1 = r0;",
            "call {func1345};",
            "r1 = r0;",
            "call {func1346};",
            "r1 = r0;",
            "call {func1347};",
            "r1 = r0;",
            "call {func1348};",
            "r1 = r0;",
            "call {func1349};",
            "r1 = r0;",
            "call {func1350};",
            "r1 = r0;",
            "call {func1351};",
            "r1 = r0;",
            "call {func1352};",
            "r1 = r0;",
            "call {func1353};",
            "r1 = r0;",
            "call {func1354};",
            "r1 = r0;",
            "call {func1355};",
            "r1 = r0;",
            "call {func1356};",
            "r1 = r0;",
            "call {func1357};",
            "r1 = r0;",
            "call {func1358};",
            "r1 = r0;",
            "call {func1359};",
            "r1 = r0;",
            "call {func1360};",
            "r1 = r0;",
            "call {func1361};",
            "r1 = r0;",
            "call {func1362};",
            "r1 = r0;",
            "call {func1363};",
            "r1 = r0;",
            "call {func1364};",
            "r1 = r0;",
            "call {func1365};",
            "r1 = r0;",
            "call {func1366};",
            "r1 = r0;",
            "call {func1367};",
            "r1 = r0;",
            "call {func1368};",
            "r1 = r0;",
            "call {func1369};",
            "r1 = r0;",
            "call {func1370};",
            "r1 = r0;",
            "call {func1371};",
            "r1 = r0;",
            "call {func1372};",
            "r1 = r0;",
            "call {func1373};",
            "r1 = r0;",
            "call {func1374};",
            "r1 = r0;",
            "call {func1375};",
            "r1 = r0;",
            "call {func1376};",
            "r1 = r0;",
            "call {func1377};",
            "r1 = r0;",
            "call {func1378};",
            "r1 = r0;",
            "call {func1379};",
            "r1 = r0;",
            "call {func1380};",
            "r1 = r0;",
            "call {func1381};",
            "r1 = r0;",
            "call {func1382};",
            "r1 = r0;",
            "call {func1383};",
            "r1 = r0;",
            "call {func1384};",
            "r1 = r0;",
            "call {func1385};",
            "r1 = r0;",
            "call {func1386};",
            "r1 = r0;",
            "call {func1387};",
            "r1 = r0;",
            "call {func1388};",
            "r1 = r0;",
            "call {func1389};",
            "r1 = r0;",
            "call {func1390};",
            "r1 = r0;",
            "call {func1391};",
            "r1 = r0;",
            "call {func1392};",
            "r1 = r0;",
            "call {func1393};",
            "r1 = r0;",
            "call {func1394};",
            "r1 = r0;",
            "call {func1395};",
            "r1 = r0;",
            "call {func1396};",
            "r1 = r0;",
            "call {func1397};",
            "r1 = r0;",
            "call {func1398};",
            "r1 = r0;",
            "call {func1399};",
            "r1 = r0;",
            "call {func1400};",
            "r1 = r0;",
            "call {func1401};",
            "r1 = r0;",
            "call {func1402};",
            "r1 = r0;",
            "call {func1403};",
            "r1 = r0;",
            "call {func1404};",
            "r1 = r0;",
            "call {func1405};",
            "r1 = r0;",
            "call {func1406};",
            "r1 = r0;",
            "call {func1407};",
            "r1 = r0;",
            "call {func1408};",
            "r1 = r0;",
            "call {func1409};",
            "r1 = r0;",
            "call {func1410};",
            "r1 = r0;",
            "call {func1411};",
            "r1 = r0;",
            "call {func1412};",
            "r1 = r0;",
            "call {func1413};",
            "r1 = r0;",
            "call {func1414};",
            "r1 = r0;",
            "call {func1415};",
            "r1 = r0;",
            "call {func1416};",
            "r1 = r0;",
            "call {func1417};",
            "r1 = r0;",
            "call {func1418};",
            "r1 = r0;",
            "call {func1419};",
            "r1 = r0;",
            "call {func1420};",
            "r1 = r0;",
            "call {func1421};",
            "r1 = r0;",
            "call {func1422};",
            "r1 = r0;",
            "call {func1423};",
            "r1 = r0;",
            "call {func1424};",
            "r1 = r0;",
            "call {func1425};",
            "r1 = r0;",
            "call {func1426};",
            "r1 = r0;",
            "call {func1427};",
            "r1 = r0;",
            "call {func1428};",
            "r1 = r0;",
            "call {func1429};",
            "r1 = r0;",
            "call {func1430};",
            "r1 = r0;",
            "call {func1431};",
            "r1 = r0;",
            "call {func1432};",
            "r1 = r0;",
            "call {func1433};",
            "r1 = r0;",
            "call {func1434};",
            "r1 = r0;",
            "call {func1435};",
            "r1 = r0;",
            "call {func1436};",
            "r1 = r0;",
            "call {func1437};",
            "r1 = r0;",
            "call {func1438};",
            "r1 = r0;",
            "call {func1439};",
            "r1 = r0;",
            "call {func1440};",
            "r1 = r0;",
            "call {func1441};",
            "r1 = r0;",
            "call {func1442};",
            "r1 = r0;",
            "call {func1443};",
            "r1 = r0;",
            "call {func1444};",
            "r1 = r0;",
            "call {func1445};",
            "r1 = r0;",
            "call {func1446};",
            "r1 = r0;",
            "call {func1447};",
            "r1 = r0;",
            "call {func1448};",
            "r1 = r0;",
            "call {func1449};",
            "r1 = r0;",
            "call {func1450};",
            "r1 = r0;",
            "call {func1451};",
            "r1 = r0;",
            "call {func1452};",
            "r1 = r0;",
            "call {func1453};",
            "r1 = r0;",
            "call {func1454};",
            "r1 = r0;",
            "call {func1455};",
            "r1 = r0;",
            "call {func1456};",
            "r1 = r0;",
            "call {func1457};",
            "r1 = r0;",
            "call {func1458};",
            "r1 = r0;",
            "call {func1459};",
            "r1 = r0;",
            "call {func1460};",
            "r1 = r0;",
            "call {func1461};",
            "r1 = r0;",
            "call {func1462};",
            "r1 = r0;",
            "call {func1463};",
            "r1 = r0;",
            "call {func1464};",
            "r1 = r0;",
            "call {func1465};",
            "r1 = r0;",
            "call {func1466};",
            "r1 = r0;",
            "call {func1467};",
            "r1 = r0;",
            "call {func1468};",
            "r1 = r0;",
            "call {func1469};",
            "r1 = r0;",
            "call {func1470};",
            "r1 = r0;",
            "call {func1471};",
            "r1 = r0;",
            "call {func1472};",
            "r1 = r0;",
            "call {func1473};",
            "r1 = r0;",
            "call {func1474};",
            "r1 = r0;",
            "call {func1475};",
            "r1 = r0;",
            "call {func1476};",
            "r1 = r0;",
            "call {func1477};",
            "r1 = r0;",
            "call {func1478};",
            "r1 = r0;",
            "call {func1479};",
            "r1 = r0;",
            "call {func1480};",
            "r1 = r0;",
            "call {func1481};",
            "r1 = r0;",
            "call {func1482};",
            "r1 = r0;",
            "call {func1483};",
            "r1 = r0;",
            "call {func1484};",
            "r1 = r0;",
            "call {func1485};",
            "r1 = r0;",
            "call {func1486};",
            "r1 = r0;",
            "call {func1487};",
            "r1 = r0;",
            "call {func1488};",
            "r1 = r0;",
            "call {func1489};",
            "r1 = r0;",
            "call {func1490};",
            "r1 = r0;",
            "call {func1491};",
            "r1 = r0;",
            "call {func1492};",
            "r1 = r0;",
            "call {func1493};",
            "r1 = r0;",
            "call {func1494};",
            "r1 = r0;",
            "call {func1495};",
            "r1 = r0;",
            "call {func1496};",
            "r1 = r0;",
            "call {func1497};",
            "r1 = r0;",
            "call {func1498};",
            "r1 = r0;",
            "call {func1499};",
            "r1 = r0;",
            "call {func1500};",
            "r1 = r0;",
            "call {func1501};",
            "r1 = r0;",
            "call {func1502};",
            "r1 = r0;",
            "call {func1503};",
            "r1 = r0;",
            "call {func1504};",
            "r1 = r0;",
            "call {func1505};",
            "r1 = r0;",
            "call {func1506};",
            "r1 = r0;",
            "call {func1507};",
            "r1 = r0;",
            "call {func1508};",
            "r1 = r0;",
            "call {func1509};",
            "r1 = r0;",
            "call {func1510};",
            "r1 = r0;",
            "call {func1511};",
            "r1 = r0;",
            "call {func1512};",
            "r1 = r0;",
            "call {func1513};",
            "r1 = r0;",
            "call {func1514};",
            "r1 = r0;",
            "call {func1515};",
            "r1 = r0;",
            "call {func1516};",
            "r1 = r0;",
            "call {func1517};",
            "r1 = r0;",
            "call {func1518};",
            "r1 = r0;",
            "call {func1519};",
            "r1 = r0;",
            "call {func1520};",
            "r1 = r0;",
            "call {func1521};",
            "r1 = r0;",
            "call {func1522};",
            "r1 = r0;",
            "call {func1523};",
            "r1 = r0;",
            "call {func1524};",
            "r1 = r0;",
            "call {func1525};",
            "r1 = r0;",
            "call {func1526};",
            "r1 = r0;",
            "call {func1527};",
            "r1 = r0;",
            "call {func1528};",
            "r1 = r0;",
            "call {func1529};",
            "r1 = r0;",
            "call {func1530};",
            "r1 = r0;",
            "call {func1531};",
            "r1 = r0;",
            "call {func1532};",
            "r1 = r0;",
            "call {func1533};",
            "r1 = r0;",
            "call {func1534};",
            "r1 = r0;",
            "call {func1535};",
            "r1 = r0;",
            "call {func1536};",
            "r1 = r0;",
            "call {func1537};",
            "r1 = r0;",
            "call {func1538};",
            "r1 = r0;",
            "call {func1539};",
            "r1 = r0;",
            "call {func1540};",
            "r1 = r0;",
            "call {func1541};",
            "r1 = r0;",
            "call {func1542};",
            "r1 = r0;",
            "call {func1543};",
            "r1 = r0;",
            "call {func1544};",
            "r1 = r0;",
            "call {func1545};",
            "r1 = r0;",
            "call {func1546};",
            "r1 = r0;",
            "call {func1547};",
            "r1 = r0;",
            "call {func1548};",
            "r1 = r0;",
            "call {func1549};",
            "r1 = r0;",
            "call {func1550};",
            "r1 = r0;",
            "call {func1551};",
            "r1 = r0;",
            "call {func1552};",
            "r1 = r0;",
            "call {func1553};",
            "r1 = r0;",
            "call {func1554};",
            "r1 = r0;",
            "call {func1555};",
            "r1 = r0;",
            "call {func1556};",
            "r1 = r0;",
            "call {func1557};",
            "r1 = r0;",
            "call {func1558};",
            "r1 = r0;",
            "call {func1559};",
            "r1 = r0;",
            "call {func1560};",
            "r1 = r0;",
            "call {func1561};",
            "r1 = r0;",
            "call {func1562};",
            "r1 = r0;",
            "call {func1563};",
            "r1 = r0;",
            "call {func1564};",
            "r1 = r0;",
            "call {func1565};",
            "r1 = r0;",
            "call {func1566};",
            "r1 = r0;",
            "call {func1567};",
            "r1 = r0;",
            "call {func1568};",
            "r1 = r0;",
            "call {func1569};",
            "r1 = r0;",
            "call {func1570};",
            "r1 = r0;",
            "call {func1571};",
            "r1 = r0;",
            "call {func1572};",
            "r1 = r0;",
            "call {func1573};",
            "r1 = r0;",
            "call {func1574};",
            "r1 = r0;",
            "call {func1575};",
            "r1 = r0;",
            "call {func1576};",
            "r1 = r0;",
            "call {func1577};",
            "r1 = r0;",
            "call {func1578};",
            "r1 = r0;",
            "call {func1579};",
            "r1 = r0;",
            "call {func1580};",
            "r1 = r0;",
            "call {func1581};",
            "r1 = r0;",
            "call {func1582};",
            "r1 = r0;",
            "call {func1583};",
            "r1 = r0;",
            "call {func1584};",
            "r1 = r0;",
            "call {func1585};",
            "r1 = r0;",
            "call {func1586};",
            "r1 = r0;",
            "call {func1587};",
            "r1 = r0;",
            "call {func1588};",
            "r1 = r0;",
            "call {func1589};",
            "r1 = r0;",
            "call {func1590};",
            "r1 = r0;",
            "call {func1591};",
            "r1 = r0;",
            "call {func1592};",
            "r1 = r0;",
            "call {func1593};",
            "r1 = r0;",
            "call {func1594};",
            "r1 = r0;",
            "call {func1595};",
            "r1 = r0;",
            "call {func1596};",
            "r1 = r0;",
            "call {func1597};",
            "r1 = r0;",
            "call {func1598};",
            "r1 = r0;",
            "call {func1599};",
            "r1 = r0;",
            "call {func1600};",
            "r1 = r0;",
            "call {func1601};",
            "r1 = r0;",
            "call {func1602};",
            "r1 = r0;",
            "call {func1603};",
            "r1 = r0;",
            "call {func1604};",
            "r1 = r0;",
            "call {func1605};",
            "r1 = r0;",
            "call {func1606};",
            "r1 = r0;",
            "call {func1607};",
            "r1 = r0;",
            "call {func1608};",
            "r1 = r0;",
            "call {func1609};",
            "r1 = r0;",
            "call {func1610};",
            "r1 = r0;",
            "call {func1611};",
            "r1 = r0;",
            "call {func1612};",
            "r1 = r0;",
            "call {func1613};",
            "r1 = r0;",
            "call {func1614};",
            "r1 = r0;",
            "call {func1615};",
            "r1 = r0;",
            "call {func1616};",
            "r1 = r0;",
            "call {func1617};",
            "r1 = r0;",
            "call {func1618};",
            "r1 = r0;",
            "call {func1619};",
            "r1 = r0;",
            "call {func1620};",
            "r1 = r0;",
            "call {func1621};",
            "r1 = r0;",
            "call {func1622};",
            "r1 = r0;",
            "call {func1623};",
            "r1 = r0;",
            "call {func1624};",
            "r1 = r0;",
            "call {func1625};",
            "r1 = r0;",
            "call {func1626};",
            "r1 = r0;",
            "call {func1627};",
            "r1 = r0;",
            "call {func1628};",
            "r1 = r0;",
            "call {func1629};",
            "r1 = r0;",
            "call {func1630};",
            "r1 = r0;",
            "call {func1631};",
            "r1 = r0;",
            "call {func1632};",
            "r1 = r0;",
            "call {func1633};",
            "r1 = r0;",
            "call {func1634};",
            "r1 = r0;",
            "call {func1635};",
            "r1 = r0;",
            "call {func1636};",
            "r1 = r0;",
            "call {func1637};",
            "r1 = r0;",
            "call {func1638};",
            "r1 = r0;",
            "call {func1639};",
            "r1 = r0;",
            "call {func1640};",
            "r1 = r0;",
            "call {func1641};",
            "r1 = r0;",
            "call {func1642};",
            "r1 = r0;",
            "call {func1643};",
            "r1 = r0;",
            "call {func1644};",
            "r1 = r0;",
            "call {func1645};",
            "r1 = r0;",
            "call {func1646};",
            "r1 = r0;",
            "call {func1647};",
            "r1 = r0;",
            "call {func1648};",
            "r1 = r0;",
            "call {func1649};",
            "r1 = r0;",
            "call {func1650};",
            "r1 = r0;",
            "call {func1651};",
            "r1 = r0;",
            "call {func1652};",
            "r1 = r0;",
            "call {func1653};",
            "r1 = r0;",
            "call {func1654};",
            "r1 = r0;",
            "call {func1655};",
            "r1 = r0;",
            "call {func1656};",
            "r1 = r0;",
            "call {func1657};",
            "r1 = r0;",
            "call {func1658};",
            "r1 = r0;",
            "call {func1659};",
            "r1 = r0;",
            "call {func1660};",
            "r1 = r0;",
            "call {func1661};",
            "r1 = r0;",
            "call {func1662};",
            "r1 = r0;",
            "call {func1663};",
            "r1 = r0;",
            "call {func1664};",
            "r1 = r0;",
            "call {func1665};",
            "r1 = r0;",
            "call {func1666};",
            "r1 = r0;",
            "call {func1667};",
            "r1 = r0;",
            "call {func1668};",
            "r1 = r0;",
            "call {func1669};",
            "r1 = r0;",
            "call {func1670};",
            "r1 = r0;",
            "call {func1671};",
            "r1 = r0;",
            "call {func1672};",
            "r1 = r0;",
            "call {func1673};",
            "r1 = r0;",
            "call {func1674};",
            "r1 = r0;",
            "call {func1675};",
            "r1 = r0;",
            "call {func1676};",
            "r1 = r0;",
            "call {func1677};",
            "r1 = r0;",
            "call {func1678};",
            "r1 = r0;",
            "call {func1679};",
            "r1 = r0;",
            "call {func1680};",
            "r1 = r0;",
            "call {func1681};",
            "r1 = r0;",
            "call {func1682};",
            "r1 = r0;",
            "call {func1683};",
            "r1 = r0;",
            "call {func1684};",
            "r1 = r0;",
            "call {func1685};",
            "r1 = r0;",
            "call {func1686};",
            "r1 = r0;",
            "call {func1687};",
            "r1 = r0;",
            "call {func1688};",
            "r1 = r0;",
            "call {func1689};",
            "r1 = r0;",
            "call {func1690};",
            "r1 = r0;",
            "call {func1691};",
            "r1 = r0;",
            "call {func1692};",
            "r1 = r0;",
            "call {func1693};",
            "r1 = r0;",
            "call {func1694};",
            "r1 = r0;",
            "call {func1695};",
            "r1 = r0;",
            "call {func1696};",
            "r1 = r0;",
            "call {func1697};",
            "r1 = r0;",
            "call {func1698};",
            "r1 = r0;",
            "call {func1699};",
            "r1 = r0;",
            "call {func1700};",
            "r1 = r0;",
            "call {func1701};",
            "r1 = r0;",
            "call {func1702};",
            "r1 = r0;",
            "call {func1703};",
            "r1 = r0;",
            "call {func1704};",
            "r1 = r0;",
            "call {func1705};",
            "r1 = r0;",
            "call {func1706};",
            "r1 = r0;",
            "call {func1707};",
            "r1 = r0;",
            "call {func1708};",
            "r1 = r0;",
            "call {func1709};",
            "r1 = r0;",
            "call {func1710};",
            "r1 = r0;",
            "call {func1711};",
            "r1 = r0;",
            "call {func1712};",
            "r1 = r0;",
            "call {func1713};",
            "r1 = r0;",
            "call {func1714};",
            "r1 = r0;",
            "call {func1715};",
            "r1 = r0;",
            "call {func1716};",
            "r1 = r0;",
            "call {func1717};",
            "r1 = r0;",
            "call {func1718};",
            "r1 = r0;",
            "call {func1719};",
            "r1 = r0;",
            "call {func1720};",
            "r1 = r0;",
            "call {func1721};",
            "r1 = r0;",
            "call {func1722};",
            "r1 = r0;",
            "call {func1723};",
            "r1 = r0;",
            "call {func1724};",
            "r1 = r0;",
            "call {func1725};",
            "r1 = r0;",
            "call {func1726};",
            "r1 = r0;",
            "call {func1727};",
            "r1 = r0;",
            "call {func1728};",
            "r1 = r0;",
            "call {func1729};",
            "r1 = r0;",
            "call {func1730};",
            "r1 = r0;",
            "call {func1731};",
            "r1 = r0;",
            "call {func1732};",
            "r1 = r0;",
            "call {func1733};",
            "r1 = r0;",
            "call {func1734};",
            "r1 = r0;",
            "call {func1735};",
            "r1 = r0;",
            "call {func1736};",
            "r1 = r0;",
            "call {func1737};",
            "r1 = r0;",
            "call {func1738};",
            "r1 = r0;",
            "call {func1739};",
            "r1 = r0;",
            "call {func1740};",
            "r1 = r0;",
            "call {func1741};",
            "r1 = r0;",
            "call {func1742};",
            "r1 = r0;",
            "call {func1743};",
            "r1 = r0;",
            "call {func1744};",
            "r1 = r0;",
            "call {func1745};",
            "r1 = r0;",
            "call {func1746};",
            "r1 = r0;",
            "call {func1747};",
            "r1 = r0;",
            "call {func1748};",
            "r1 = r0;",
            "call {func1749};",
            "r1 = r0;",
            "call {func1750};",
            "r1 = r0;",
            "call {func1751};",
            "r1 = r0;",
            "call {func1752};",
            "r1 = r0;",
            "call {func1753};",
            "r1 = r0;",
            "call {func1754};",
            "r1 = r0;",
            "call {func1755};",
            "r1 = r0;",
            "call {func1756};",
            "r1 = r0;",
            "call {func1757};",
            "r1 = r0;",
            "call {func1758};",
            "r1 = r0;",
            "call {func1759};",
            "r1 = r0;",
            "call {func1760};",
            "r1 = r0;",
            "call {func1761};",
            "r1 = r0;",
            "call {func1762};",
            "r1 = r0;",
            "call {func1763};",
            "r1 = r0;",
            "call {func1764};",
            "r1 = r0;",
            "call {func1765};",
            "r1 = r0;",
            "call {func1766};",
            "r1 = r0;",
            "call {func1767};",
            "r1 = r0;",
            "call {func1768};",
            "r1 = r0;",
            "call {func1769};",
            "r1 = r0;",
            "call {func1770};",
            "r1 = r0;",
            "call {func1771};",
            "r1 = r0;",
            "call {func1772};",
            "r1 = r0;",
            "call {func1773};",
            "r1 = r0;",
            "call {func1774};",
            "r1 = r0;",
            "call {func1775};",
            "r1 = r0;",
            "call {func1776};",
            "r1 = r0;",
            "call {func1777};",
            "r1 = r0;",
            "call {func1778};",
            "r1 = r0;",
            "call {func1779};",
            "r1 = r0;",
            "call {func1780};",
            "r1 = r0;",
            "call {func1781};",
            "r1 = r0;",
            "call {func1782};",
            "r1 = r0;",
            "call {func1783};",
            "r1 = r0;",
            "call {func1784};",
            "r1 = r0;",
            "call {func1785};",
            "r1 = r0;",
            "call {func1786};",
            "r1 = r0;",
            "call {func1787};",
            "r1 = r0;",
            "call {func1788};",
            "r1 = r0;",
            "call {func1789};",
            "r1 = r0;",
            "call {func1790};",
            "r1 = r0;",
            "call {func1791};",
            "r1 = r0;",
            "call {func1792};",
            "r1 = r0;",
            "call {func1793};",
            "r1 = r0;",
            "call {func1794};",
            "r1 = r0;",
            "call {func1795};",
            "r1 = r0;",
            "call {func1796};",
            "r1 = r0;",
            "call {func1797};",
            "r1 = r0;",
            "call {func1798};",
            "r1 = r0;",
            "call {func1799};",
            "r1 = r0;",
            "call {func1800};",
            "r1 = r0;",
            "call {func1801};",
            "r1 = r0;",
            "call {func1802};",
            "r1 = r0;",
            "call {func1803};",
            "r1 = r0;",
            "call {func1804};",
            "r1 = r0;",
            "call {func1805};",
            "r1 = r0;",
            "call {func1806};",
            "r1 = r0;",
            "call {func1807};",
            "r1 = r0;",
            "call {func1808};",
            "r1 = r0;",
            "call {func1809};",
            "r1 = r0;",
            "call {func1810};",
            "r1 = r0;",
            "call {func1811};",
            "r1 = r0;",
            "call {func1812};",
            "r1 = r0;",
            "call {func1813};",
            "r1 = r0;",
            "call {func1814};",
            "r1 = r0;",
            "call {func1815};",
            "r1 = r0;",
            "call {func1816};",
            "r1 = r0;",
            "call {func1817};",
            "r1 = r0;",
            "call {func1818};",
            "r1 = r0;",
            "call {func1819};",
            "r1 = r0;",
            "call {func1820};",
            "r1 = r0;",
            "call {func1821};",
            "r1 = r0;",
            "call {func1822};",
            "r1 = r0;",
            "call {func1823};",
            "r1 = r0;",
            "call {func1824};",
            "r1 = r0;",
            "call {func1825};",
            "r1 = r0;",
            "call {func1826};",
            "r1 = r0;",
            "call {func1827};",
            "r1 = r0;",
            "call {func1828};",
            "r1 = r0;",
            "call {func1829};",
            "r1 = r0;",
            "call {func1830};",
            "r1 = r0;",
            "call {func1831};",
            "r1 = r0;",
            "call {func1832};",
            "r1 = r0;",
            "call {func1833};",
            "r1 = r0;",
            "call {func1834};",
            "r1 = r0;",
            "call {func1835};",
            "r1 = r0;",
            "call {func1836};",
            "r1 = r0;",
            "call {func1837};",
            "r1 = r0;",
            "call {func1838};",
            "r1 = r0;",
            "call {func1839};",
            "r1 = r0;",
            "call {func1840};",
            "r1 = r0;",
            "call {func1841};",
            "r1 = r0;",
            "call {func1842};",
            "r1 = r0;",
            "call {func1843};",
            "r1 = r0;",
            "call {func1844};",
            "r1 = r0;",
            "call {func1845};",
            "r1 = r0;",
            "call {func1846};",
            "r1 = r0;",
            "call {func1847};",
            "r1 = r0;",
            "call {func1848};",
            "r1 = r0;",
            "call {func1849};",
            "r1 = r0;",
            "call {func1850};",
            "r1 = r0;",
            "call {func1851};",
            "r1 = r0;",
            "call {func1852};",
            "r1 = r0;",
            "call {func1853};",
            "r1 = r0;",
            "call {func1854};",
            "r1 = r0;",
            "call {func1855};",
            "r1 = r0;",
            "call {func1856};",
            "r1 = r0;",
            "call {func1857};",
            "r1 = r0;",
            "call {func1858};",
            "r1 = r0;",
            "call {func1859};",
            "r1 = r0;",
            "call {func1860};",
            "r1 = r0;",
            "call {func1861};",
            "r1 = r0;",
            "call {func1862};",
            "r1 = r0;",
            "call {func1863};",
            "r1 = r0;",
            "call {func1864};",
            "r1 = r0;",
            "call {func1865};",
            "r1 = r0;",
            "call {func1866};",
            "r1 = r0;",
            "call {func1867};",
            "r1 = r0;",
            "call {func1868};",
            "r1 = r0;",
            "call {func1869};",
            "r1 = r0;",
            "call {func1870};",
            "r1 = r0;",
            "call {func1871};",
            "r1 = r0;",
            "call {func1872};",
            "r1 = r0;",
            "call {func1873};",
            "r1 = r0;",
            "call {func1874};",
            "r1 = r0;",
            "call {func1875};",
            "r1 = r0;",
            "call {func1876};",
            "r1 = r0;",
            "call {func1877};",
            "r1 = r0;",
            "call {func1878};",
            "r1 = r0;",
            "call {func1879};",
            "r1 = r0;",
            "call {func1880};",
            "r1 = r0;",
            "call {func1881};",
            "r1 = r0;",
            "call {func1882};",
            "r1 = r0;",
            "call {func1883};",
            "r1 = r0;",
            "call {func1884};",
            "r1 = r0;",
            "call {func1885};",
            "r1 = r0;",
            "call {func1886};",
            "r1 = r0;",
            "call {func1887};",
            "r1 = r0;",
            "call {func1888};",
            "r1 = r0;",
            "call {func1889};",
            "r1 = r0;",
            "call {func1890};",
            "r1 = r0;",
            "call {func1891};",
            "r1 = r0;",
            "call {func1892};",
            "r1 = r0;",
            "call {func1893};",
            "r1 = r0;",
            "call {func1894};",
            "r1 = r0;",
            "call {func1895};",
            "r1 = r0;",
            "call {func1896};",
            "r1 = r0;",
            "call {func1897};",
            "r1 = r0;",
            "call {func1898};",
            "r1 = r0;",
            "call {func1899};",
            "r1 = r0;",
            "call {func1900};",
            "r1 = r0;",
            "call {func1901};",
            "r1 = r0;",
            "call {func1902};",
            "r1 = r0;",
            "call {func1903};",
            "r1 = r0;",
            "call {func1904};",
            "r1 = r0;",
            "call {func1905};",
            "r1 = r0;",
            "call {func1906};",
            "r1 = r0;",
            "call {func1907};",
            "r1 = r0;",
            "call {func1908};",
            "r1 = r0;",
            "call {func1909};",
            "r1 = r0;",
            "call {func1910};",
            "r1 = r0;",
            "call {func1911};",
            "r1 = r0;",
            "call {func1912};",
            "r1 = r0;",
            "call {func1913};",
            "r1 = r0;",
            "call {func1914};",
            "r1 = r0;",
            "call {func1915};",
            "r1 = r0;",
            "call {func1916};",
            "r1 = r0;",
            "call {func1917};",
            "r1 = r0;",
            "call {func1918};",
            "r1 = r0;",
            "call {func1919};",
            "r1 = r0;",
            "call {func1920};",
            "r1 = r0;",
            "call {func1921};",
            "r1 = r0;",
            "call {func1922};",
            "r1 = r0;",
            "call {func1923};",
            "r1 = r0;",
            "call {func1924};",
            "r1 = r0;",
            "call {func1925};",
            "r1 = r0;",
            "call {func1926};",
            "r1 = r0;",
            "call {func1927};",
            "r1 = r0;",
            "call {func1928};",
            "r1 = r0;",
            "call {func1929};",
            "r1 = r0;",
            "call {func1930};",
            "r1 = r0;",
            "call {func1931};",
            "r1 = r0;",
            "call {func1932};",
            "r1 = r0;",
            "call {func1933};",
            "r1 = r0;",
            "call {func1934};",
            "r1 = r0;",
            "call {func1935};",
            "r1 = r0;",
            "call {func1936};",
            "r1 = r0;",
            "call {func1937};",
            "r1 = r0;",
            "call {func1938};",
            "r1 = r0;",
            "call {func1939};",
            "r1 = r0;",
            "call {func1940};",
            "r1 = r0;",
            "call {func1941};",
            "r1 = r0;",
            "call {func1942};",
            "r1 = r0;",
            "call {func1943};",
            "r1 = r0;",
            "call {func1944};",
            "r1 = r0;",
            "call {func1945};",
            "r1 = r0;",
            "call {func1946};",
            "r1 = r0;",
            "call {func1947};",
            "r1 = r0;",
            "call {func1948};",
            "r1 = r0;",
            "call {func1949};",
            "r1 = r0;",
            "call {func1950};",
            "r1 = r0;",
            "call {func1951};",
            "r1 = r0;",
            "call {func1952};",
            "r1 = r0;",
            "call {func1953};",
            "r1 = r0;",
            "call {func1954};",
            "r1 = r0;",
            "call {func1955};",
            "r1 = r0;",
            "call {func1956};",
            "r1 = r0;",
            "call {func1957};",
            "r1 = r0;",
            "call {func1958};",
            "r1 = r0;",
            "call {func1959};",
            "r1 = r0;",
            "call {func1960};",
            "r1 = r0;",
            "call {func1961};",
            "r1 = r0;",
            "call {func1962};",
            "r1 = r0;",
            "call {func1963};",
            "r1 = r0;",
            "call {func1964};",
            "r1 = r0;",
            "call {func1965};",
            "r1 = r0;",
            "call {func1966};",
            "r1 = r0;",
            "call {func1967};",
            "r1 = r0;",
            "call {func1968};",
            "r1 = r0;",
            "call {func1969};",
            "r1 = r0;",
            "call {func1970};",
            "r1 = r0;",
            "call {func1971};",
            "r1 = r0;",
            "call {func1972};",
            "r1 = r0;",
            "call {func1973};",
            "r1 = r0;",
            "call {func1974};",
            "r1 = r0;",
            "call {func1975};",
            "r1 = r0;",
            "call {func1976};",
            "r1 = r0;",
            "call {func1977};",
            "r1 = r0;",
            "call {func1978};",
            "r1 = r0;",
            "call {func1979};",
            "r1 = r0;",
            "call {func1980};",
            "r1 = r0;",
            "call {func1981};",
            "r1 = r0;",
            "call {func1982};",
            "r1 = r0;",
            "call {func1983};",
            "r1 = r0;",
            "call {func1984};",
            "r1 = r0;",
            "call {func1985};",
            "r1 = r0;",
            "call {func1986};",
            "r1 = r0;",
            "call {func1987};",
            "r1 = r0;",
            "call {func1988};",
            "r1 = r0;",
            "call {func1989};",
            "r1 = r0;",
            "call {func1990};",
            "r1 = r0;",
            "call {func1991};",
            "r1 = r0;",
            "call {func1992};",
            "r1 = r0;",
            "call {func1993};",
            "r1 = r0;",
            "call {func1994};",
            "r1 = r0;",
            "call {func1995};",
            "r1 = r0;",
            "call {func1996};",
            "r1 = r0;",
            "call {func1997};",
            "r1 = r0;",
            "call {func1998};",
            "r1 = r0;",
            "call {func1999};",
            "r1 = r0;",
            "call {func2000};",
            "r1 = r0;",
            "call {func2001};",
            "r1 = r0;",
            "call {func2002};",
            "r1 = r0;",
            "call {func2003};",
            "r1 = r0;",
            "call {func2004};",
            "r1 = r0;",
            "call {func2005};",
            "r1 = r0;",
            "call {func2006};",
            "r1 = r0;",
            "call {func2007};",
            "r1 = r0;",
            "call {func2008};",
            "r1 = r0;",
            "call {func2009};",
            "r1 = r0;",
            "call {func2010};",
            "r1 = r0;",
            "call {func2011};",
            "r1 = r0;",
            "call {func2012};",
            "r1 = r0;",
            "call {func2013};",
            "r1 = r0;",
            "call {func2014};",
            "r1 = r0;",
            "call {func2015};",
            "r1 = r0;",
            "call {func2016};",
            "r1 = r0;",
            "call {func2017};",
            "r1 = r0;",
            "call {func2018};",
            "r1 = r0;",
            "call {func2019};",
            "r1 = r0;",
            "call {func2020};",
            "r1 = r0;",
            "call {func2021};",
            "r1 = r0;",
            "call {func2022};",
            "r1 = r0;",
            "call {func2023};",
            "r1 = r0;",
            "call {func2024};",
            "r1 = r0;",
            "call {func2025};",
            "r1 = r0;",
            "call {func2026};",
            "r1 = r0;",
            "call {func2027};",
            "r1 = r0;",
            "call {func2028};",
            "r1 = r0;",
            "call {func2029};",
            "r1 = r0;",
            "call {func2030};",
            "r1 = r0;",
            "call {func2031};",
            "r1 = r0;",
            "call {func2032};",
            "r1 = r0;",
            "call {func2033};",
            "r1 = r0;",
            "call {func2034};",
            "r1 = r0;",
            "call {func2035};",
            "r1 = r0;",
            "call {func2036};",
            "r1 = r0;",
            "call {func2037};",
            "r1 = r0;",
            "call {func2038};",
            "r1 = r0;",
            "call {func2039};",
            "r1 = r0;",
            "call {func2040};",
            "r1 = r0;",
            "call {func2041};",
            "r1 = r0;",
            "call {func2042};",
            "r1 = r0;",
            "call {func2043};",
            "r1 = r0;",
            "call {func2044};",
            "r1 = r0;",
            "call {func2045};",
            "r1 = r0;",
            "call {func2046};",
            "r1 = r0;",
            "call {func2047};",
            "r1 = r0;",
            "call {func2048};",
            "r1 = r0;",
            "call {func2049};",
            "r1 = r0;",
            "call {func2050};",
            "r1 = r0;",
            "call {func2051};",
            "r1 = r0;",
            "call {func2052};",
            "r1 = r0;",
            "call {func2053};",
            "r1 = r0;",
            "call {func2054};",
            "r1 = r0;",
            "call {func2055};",
            "r1 = r0;",
            "call {func2056};",
            "r1 = r0;",
            "call {func2057};",
            "r1 = r0;",
            "call {func2058};",
            "r1 = r0;",
            "call {func2059};",
            "r1 = r0;",
            "call {func2060};",
            "r1 = r0;",
            "call {func2061};",
            "r1 = r0;",
            "call {func2062};",
            "r1 = r0;",
            "call {func2063};",
            "r1 = r0;",
            "call {func2064};",
            "r1 = r0;",
            "call {func2065};",
            "r1 = r0;",
            "call {func2066};",
            "r1 = r0;",
            "call {func2067};",
            "r1 = r0;",
            "call {func2068};",
            "r1 = r0;",
            "call {func2069};",
            "r1 = r0;",
            "call {func2070};",
            "r1 = r0;",
            "call {func2071};",
            "r1 = r0;",
            "call {func2072};",
            "r1 = r0;",
            "call {func2073};",
            "r1 = r0;",
            "call {func2074};",
            "r1 = r0;",
            "call {func2075};",
            "r1 = r0;",
            "call {func2076};",
            "r1 = r0;",
            "call {func2077};",
            "r1 = r0;",
            "call {func2078};",
            "r1 = r0;",
            "call {func2079};",
            "r1 = r0;",
            "call {func2080};",
            "r1 = r0;",
            "call {func2081};",
            "r1 = r0;",
            "call {func2082};",
            "r1 = r0;",
            "call {func2083};",
            "r1 = r0;",
            "call {func2084};",
            "r1 = r0;",
            "call {func2085};",
            "r1 = r0;",
            "call {func2086};",
            "r1 = r0;",
            "call {func2087};",
            "r1 = r0;",
            "call {func2088};",
            "r1 = r0;",
            "call {func2089};",
            "r1 = r0;",
            "call {func2090};",
            "r1 = r0;",
            "call {func2091};",
            "r1 = r0;",
            "call {func2092};",
            "r1 = r0;",
            "call {func2093};",
            "r1 = r0;",
            "call {func2094};",
            "r1 = r0;",
            "call {func2095};",
            "r1 = r0;",
            "call {func2096};",
            "r1 = r0;",
            "call {func2097};",
            "r1 = r0;",
            "call {func2098};",
            "r1 = r0;",
            "call {func2099};",
            "r0 = *(u8 *)(r0 + 0);",
            "exit;",
            func1000 = sym func1000,
            func1001 = sym func1001,
            func1002 = sym func1002,
            func1003 = sym func1003,
            func1004 = sym func1004,
            func1005 = sym func1005,
            func1006 = sym func1006,
            func1007 = sym func1007,
            func1008 = sym func1008,
            func1009 = sym func1009,
            func1010 = sym func1010,
            func1011 = sym func1011,
            func1012 = sym func1012,
            func1013 = sym func1013,
            func1014 = sym func1014,
            func1015 = sym func1015,
            func1016 = sym func1016,
            func1017 = sym func1017,
            func1018 = sym func1018,
            func1019 = sym func1019,
            func1020 = sym func1020,
            func1021 = sym func1021,
            func1022 = sym func1022,
            func1023 = sym func1023,
            func1024 = sym func1024,
            func1025 = sym func1025,
            func1026 = sym func1026,
            func1027 = sym func1027,
            func1028 = sym func1028,
            func1029 = sym func1029,
            func1030 = sym func1030,
            func1031 = sym func1031,
            func1032 = sym func1032,
            func1033 = sym func1033,
            func1034 = sym func1034,
            func1035 = sym func1035,
            func1036 = sym func1036,
            func1037 = sym func1037,
            func1038 = sym func1038,
            func1039 = sym func1039,
            func1040 = sym func1040,
            func1041 = sym func1041,
            func1042 = sym func1042,
            func1043 = sym func1043,
            func1044 = sym func1044,
            func1045 = sym func1045,
            func1046 = sym func1046,
            func1047 = sym func1047,
            func1048 = sym func1048,
            func1049 = sym func1049,
            func1050 = sym func1050,
            func1051 = sym func1051,
            func1052 = sym func1052,
            func1053 = sym func1053,
            func1054 = sym func1054,
            func1055 = sym func1055,
            func1056 = sym func1056,
            func1057 = sym func1057,
            func1058 = sym func1058,
            func1059 = sym func1059,
            func1060 = sym func1060,
            func1061 = sym func1061,
            func1062 = sym func1062,
            func1063 = sym func1063,
            func1064 = sym func1064,
            func1065 = sym func1065,
            func1066 = sym func1066,
            func1067 = sym func1067,
            func1068 = sym func1068,
            func1069 = sym func1069,
            func1070 = sym func1070,
            func1071 = sym func1071,
            func1072 = sym func1072,
            func1073 = sym func1073,
            func1074 = sym func1074,
            func1075 = sym func1075,
            func1076 = sym func1076,
            func1077 = sym func1077,
            func1078 = sym func1078,
            func1079 = sym func1079,
            func1080 = sym func1080,
            func1081 = sym func1081,
            func1082 = sym func1082,
            func1083 = sym func1083,
            func1084 = sym func1084,
            func1085 = sym func1085,
            func1086 = sym func1086,
            func1087 = sym func1087,
            func1088 = sym func1088,
            func1089 = sym func1089,
            func1090 = sym func1090,
            func1091 = sym func1091,
            func1092 = sym func1092,
            func1093 = sym func1093,
            func1094 = sym func1094,
            func1095 = sym func1095,
            func1096 = sym func1096,
            func1097 = sym func1097,
            func1098 = sym func1098,
            func1099 = sym func1099,
            func1100 = sym func1100,
            func1101 = sym func1101,
            func1102 = sym func1102,
            func1103 = sym func1103,
            func1104 = sym func1104,
            func1105 = sym func1105,
            func1106 = sym func1106,
            func1107 = sym func1107,
            func1108 = sym func1108,
            func1109 = sym func1109,
            func1110 = sym func1110,
            func1111 = sym func1111,
            func1112 = sym func1112,
            func1113 = sym func1113,
            func1114 = sym func1114,
            func1115 = sym func1115,
            func1116 = sym func1116,
            func1117 = sym func1117,
            func1118 = sym func1118,
            func1119 = sym func1119,
            func1120 = sym func1120,
            func1121 = sym func1121,
            func1122 = sym func1122,
            func1123 = sym func1123,
            func1124 = sym func1124,
            func1125 = sym func1125,
            func1126 = sym func1126,
            func1127 = sym func1127,
            func1128 = sym func1128,
            func1129 = sym func1129,
            func1130 = sym func1130,
            func1131 = sym func1131,
            func1132 = sym func1132,
            func1133 = sym func1133,
            func1134 = sym func1134,
            func1135 = sym func1135,
            func1136 = sym func1136,
            func1137 = sym func1137,
            func1138 = sym func1138,
            func1139 = sym func1139,
            func1140 = sym func1140,
            func1141 = sym func1141,
            func1142 = sym func1142,
            func1143 = sym func1143,
            func1144 = sym func1144,
            func1145 = sym func1145,
            func1146 = sym func1146,
            func1147 = sym func1147,
            func1148 = sym func1148,
            func1149 = sym func1149,
            func1150 = sym func1150,
            func1151 = sym func1151,
            func1152 = sym func1152,
            func1153 = sym func1153,
            func1154 = sym func1154,
            func1155 = sym func1155,
            func1156 = sym func1156,
            func1157 = sym func1157,
            func1158 = sym func1158,
            func1159 = sym func1159,
            func1160 = sym func1160,
            func1161 = sym func1161,
            func1162 = sym func1162,
            func1163 = sym func1163,
            func1164 = sym func1164,
            func1165 = sym func1165,
            func1166 = sym func1166,
            func1167 = sym func1167,
            func1168 = sym func1168,
            func1169 = sym func1169,
            func1170 = sym func1170,
            func1171 = sym func1171,
            func1172 = sym func1172,
            func1173 = sym func1173,
            func1174 = sym func1174,
            func1175 = sym func1175,
            func1176 = sym func1176,
            func1177 = sym func1177,
            func1178 = sym func1178,
            func1179 = sym func1179,
            func1180 = sym func1180,
            func1181 = sym func1181,
            func1182 = sym func1182,
            func1183 = sym func1183,
            func1184 = sym func1184,
            func1185 = sym func1185,
            func1186 = sym func1186,
            func1187 = sym func1187,
            func1188 = sym func1188,
            func1189 = sym func1189,
            func1190 = sym func1190,
            func1191 = sym func1191,
            func1192 = sym func1192,
            func1193 = sym func1193,
            func1194 = sym func1194,
            func1195 = sym func1195,
            func1196 = sym func1196,
            func1197 = sym func1197,
            func1198 = sym func1198,
            func1199 = sym func1199,
            func1200 = sym func1200,
            func1201 = sym func1201,
            func1202 = sym func1202,
            func1203 = sym func1203,
            func1204 = sym func1204,
            func1205 = sym func1205,
            func1206 = sym func1206,
            func1207 = sym func1207,
            func1208 = sym func1208,
            func1209 = sym func1209,
            func1210 = sym func1210,
            func1211 = sym func1211,
            func1212 = sym func1212,
            func1213 = sym func1213,
            func1214 = sym func1214,
            func1215 = sym func1215,
            func1216 = sym func1216,
            func1217 = sym func1217,
            func1218 = sym func1218,
            func1219 = sym func1219,
            func1220 = sym func1220,
            func1221 = sym func1221,
            func1222 = sym func1222,
            func1223 = sym func1223,
            func1224 = sym func1224,
            func1225 = sym func1225,
            func1226 = sym func1226,
            func1227 = sym func1227,
            func1228 = sym func1228,
            func1229 = sym func1229,
            func1230 = sym func1230,
            func1231 = sym func1231,
            func1232 = sym func1232,
            func1233 = sym func1233,
            func1234 = sym func1234,
            func1235 = sym func1235,
            func1236 = sym func1236,
            func1237 = sym func1237,
            func1238 = sym func1238,
            func1239 = sym func1239,
            func1240 = sym func1240,
            func1241 = sym func1241,
            func1242 = sym func1242,
            func1243 = sym func1243,
            func1244 = sym func1244,
            func1245 = sym func1245,
            func1246 = sym func1246,
            func1247 = sym func1247,
            func1248 = sym func1248,
            func1249 = sym func1249,
            func1250 = sym func1250,
            func1251 = sym func1251,
            func1252 = sym func1252,
            func1253 = sym func1253,
            func1254 = sym func1254,
            func1255 = sym func1255,
            func1256 = sym func1256,
            func1257 = sym func1257,
            func1258 = sym func1258,
            func1259 = sym func1259,
            func1260 = sym func1260,
            func1261 = sym func1261,
            func1262 = sym func1262,
            func1263 = sym func1263,
            func1264 = sym func1264,
            func1265 = sym func1265,
            func1266 = sym func1266,
            func1267 = sym func1267,
            func1268 = sym func1268,
            func1269 = sym func1269,
            func1270 = sym func1270,
            func1271 = sym func1271,
            func1272 = sym func1272,
            func1273 = sym func1273,
            func1274 = sym func1274,
            func1275 = sym func1275,
            func1276 = sym func1276,
            func1277 = sym func1277,
            func1278 = sym func1278,
            func1279 = sym func1279,
            func1280 = sym func1280,
            func1281 = sym func1281,
            func1282 = sym func1282,
            func1283 = sym func1283,
            func1284 = sym func1284,
            func1285 = sym func1285,
            func1286 = sym func1286,
            func1287 = sym func1287,
            func1288 = sym func1288,
            func1289 = sym func1289,
            func1290 = sym func1290,
            func1291 = sym func1291,
            func1292 = sym func1292,
            func1293 = sym func1293,
            func1294 = sym func1294,
            func1295 = sym func1295,
            func1296 = sym func1296,
            func1297 = sym func1297,
            func1298 = sym func1298,
            func1299 = sym func1299,
            func1300 = sym func1300,
            func1301 = sym func1301,
            func1302 = sym func1302,
            func1303 = sym func1303,
            func1304 = sym func1304,
            func1305 = sym func1305,
            func1306 = sym func1306,
            func1307 = sym func1307,
            func1308 = sym func1308,
            func1309 = sym func1309,
            func1310 = sym func1310,
            func1311 = sym func1311,
            func1312 = sym func1312,
            func1313 = sym func1313,
            func1314 = sym func1314,
            func1315 = sym func1315,
            func1316 = sym func1316,
            func1317 = sym func1317,
            func1318 = sym func1318,
            func1319 = sym func1319,
            func1320 = sym func1320,
            func1321 = sym func1321,
            func1322 = sym func1322,
            func1323 = sym func1323,
            func1324 = sym func1324,
            func1325 = sym func1325,
            func1326 = sym func1326,
            func1327 = sym func1327,
            func1328 = sym func1328,
            func1329 = sym func1329,
            func1330 = sym func1330,
            func1331 = sym func1331,
            func1332 = sym func1332,
            func1333 = sym func1333,
            func1334 = sym func1334,
            func1335 = sym func1335,
            func1336 = sym func1336,
            func1337 = sym func1337,
            func1338 = sym func1338,
            func1339 = sym func1339,
            func1340 = sym func1340,
            func1341 = sym func1341,
            func1342 = sym func1342,
            func1343 = sym func1343,
            func1344 = sym func1344,
            func1345 = sym func1345,
            func1346 = sym func1346,
            func1347 = sym func1347,
            func1348 = sym func1348,
            func1349 = sym func1349,
            func1350 = sym func1350,
            func1351 = sym func1351,
            func1352 = sym func1352,
            func1353 = sym func1353,
            func1354 = sym func1354,
            func1355 = sym func1355,
            func1356 = sym func1356,
            func1357 = sym func1357,
            func1358 = sym func1358,
            func1359 = sym func1359,
            func1360 = sym func1360,
            func1361 = sym func1361,
            func1362 = sym func1362,
            func1363 = sym func1363,
            func1364 = sym func1364,
            func1365 = sym func1365,
            func1366 = sym func1366,
            func1367 = sym func1367,
            func1368 = sym func1368,
            func1369 = sym func1369,
            func1370 = sym func1370,
            func1371 = sym func1371,
            func1372 = sym func1372,
            func1373 = sym func1373,
            func1374 = sym func1374,
            func1375 = sym func1375,
            func1376 = sym func1376,
            func1377 = sym func1377,
            func1378 = sym func1378,
            func1379 = sym func1379,
            func1380 = sym func1380,
            func1381 = sym func1381,
            func1382 = sym func1382,
            func1383 = sym func1383,
            func1384 = sym func1384,
            func1385 = sym func1385,
            func1386 = sym func1386,
            func1387 = sym func1387,
            func1388 = sym func1388,
            func1389 = sym func1389,
            func1390 = sym func1390,
            func1391 = sym func1391,
            func1392 = sym func1392,
            func1393 = sym func1393,
            func1394 = sym func1394,
            func1395 = sym func1395,
            func1396 = sym func1396,
            func1397 = sym func1397,
            func1398 = sym func1398,
            func1399 = sym func1399,
            func1400 = sym func1400,
            func1401 = sym func1401,
            func1402 = sym func1402,
            func1403 = sym func1403,
            func1404 = sym func1404,
            func1405 = sym func1405,
            func1406 = sym func1406,
            func1407 = sym func1407,
            func1408 = sym func1408,
            func1409 = sym func1409,
            func1410 = sym func1410,
            func1411 = sym func1411,
            func1412 = sym func1412,
            func1413 = sym func1413,
            func1414 = sym func1414,
            func1415 = sym func1415,
            func1416 = sym func1416,
            func1417 = sym func1417,
            func1418 = sym func1418,
            func1419 = sym func1419,
            func1420 = sym func1420,
            func1421 = sym func1421,
            func1422 = sym func1422,
            func1423 = sym func1423,
            func1424 = sym func1424,
            func1425 = sym func1425,
            func1426 = sym func1426,
            func1427 = sym func1427,
            func1428 = sym func1428,
            func1429 = sym func1429,
            func1430 = sym func1430,
            func1431 = sym func1431,
            func1432 = sym func1432,
            func1433 = sym func1433,
            func1434 = sym func1434,
            func1435 = sym func1435,
            func1436 = sym func1436,
            func1437 = sym func1437,
            func1438 = sym func1438,
            func1439 = sym func1439,
            func1440 = sym func1440,
            func1441 = sym func1441,
            func1442 = sym func1442,
            func1443 = sym func1443,
            func1444 = sym func1444,
            func1445 = sym func1445,
            func1446 = sym func1446,
            func1447 = sym func1447,
            func1448 = sym func1448,
            func1449 = sym func1449,
            func1450 = sym func1450,
            func1451 = sym func1451,
            func1452 = sym func1452,
            func1453 = sym func1453,
            func1454 = sym func1454,
            func1455 = sym func1455,
            func1456 = sym func1456,
            func1457 = sym func1457,
            func1458 = sym func1458,
            func1459 = sym func1459,
            func1460 = sym func1460,
            func1461 = sym func1461,
            func1462 = sym func1462,
            func1463 = sym func1463,
            func1464 = sym func1464,
            func1465 = sym func1465,
            func1466 = sym func1466,
            func1467 = sym func1467,
            func1468 = sym func1468,
            func1469 = sym func1469,
            func1470 = sym func1470,
            func1471 = sym func1471,
            func1472 = sym func1472,
            func1473 = sym func1473,
            func1474 = sym func1474,
            func1475 = sym func1475,
            func1476 = sym func1476,
            func1477 = sym func1477,
            func1478 = sym func1478,
            func1479 = sym func1479,
            func1480 = sym func1480,
            func1481 = sym func1481,
            func1482 = sym func1482,
            func1483 = sym func1483,
            func1484 = sym func1484,
            func1485 = sym func1485,
            func1486 = sym func1486,
            func1487 = sym func1487,
            func1488 = sym func1488,
            func1489 = sym func1489,
            func1490 = sym func1490,
            func1491 = sym func1491,
            func1492 = sym func1492,
            func1493 = sym func1493,
            func1494 = sym func1494,
            func1495 = sym func1495,
            func1496 = sym func1496,
            func1497 = sym func1497,
            func1498 = sym func1498,
            func1499 = sym func1499,
            func1500 = sym func1500,
            func1501 = sym func1501,
            func1502 = sym func1502,
            func1503 = sym func1503,
            func1504 = sym func1504,
            func1505 = sym func1505,
            func1506 = sym func1506,
            func1507 = sym func1507,
            func1508 = sym func1508,
            func1509 = sym func1509,
            func1510 = sym func1510,
            func1511 = sym func1511,
            func1512 = sym func1512,
            func1513 = sym func1513,
            func1514 = sym func1514,
            func1515 = sym func1515,
            func1516 = sym func1516,
            func1517 = sym func1517,
            func1518 = sym func1518,
            func1519 = sym func1519,
            func1520 = sym func1520,
            func1521 = sym func1521,
            func1522 = sym func1522,
            func1523 = sym func1523,
            func1524 = sym func1524,
            func1525 = sym func1525,
            func1526 = sym func1526,
            func1527 = sym func1527,
            func1528 = sym func1528,
            func1529 = sym func1529,
            func1530 = sym func1530,
            func1531 = sym func1531,
            func1532 = sym func1532,
            func1533 = sym func1533,
            func1534 = sym func1534,
            func1535 = sym func1535,
            func1536 = sym func1536,
            func1537 = sym func1537,
            func1538 = sym func1538,
            func1539 = sym func1539,
            func1540 = sym func1540,
            func1541 = sym func1541,
            func1542 = sym func1542,
            func1543 = sym func1543,
            func1544 = sym func1544,
            func1545 = sym func1545,
            func1546 = sym func1546,
            func1547 = sym func1547,
            func1548 = sym func1548,
            func1549 = sym func1549,
            func1550 = sym func1550,
            func1551 = sym func1551,
            func1552 = sym func1552,
            func1553 = sym func1553,
            func1554 = sym func1554,
            func1555 = sym func1555,
            func1556 = sym func1556,
            func1557 = sym func1557,
            func1558 = sym func1558,
            func1559 = sym func1559,
            func1560 = sym func1560,
            func1561 = sym func1561,
            func1562 = sym func1562,
            func1563 = sym func1563,
            func1564 = sym func1564,
            func1565 = sym func1565,
            func1566 = sym func1566,
            func1567 = sym func1567,
            func1568 = sym func1568,
            func1569 = sym func1569,
            func1570 = sym func1570,
            func1571 = sym func1571,
            func1572 = sym func1572,
            func1573 = sym func1573,
            func1574 = sym func1574,
            func1575 = sym func1575,
            func1576 = sym func1576,
            func1577 = sym func1577,
            func1578 = sym func1578,
            func1579 = sym func1579,
            func1580 = sym func1580,
            func1581 = sym func1581,
            func1582 = sym func1582,
            func1583 = sym func1583,
            func1584 = sym func1584,
            func1585 = sym func1585,
            func1586 = sym func1586,
            func1587 = sym func1587,
            func1588 = sym func1588,
            func1589 = sym func1589,
            func1590 = sym func1590,
            func1591 = sym func1591,
            func1592 = sym func1592,
            func1593 = sym func1593,
            func1594 = sym func1594,
            func1595 = sym func1595,
            func1596 = sym func1596,
            func1597 = sym func1597,
            func1598 = sym func1598,
            func1599 = sym func1599,
            func1600 = sym func1600,
            func1601 = sym func1601,
            func1602 = sym func1602,
            func1603 = sym func1603,
            func1604 = sym func1604,
            func1605 = sym func1605,
            func1606 = sym func1606,
            func1607 = sym func1607,
            func1608 = sym func1608,
            func1609 = sym func1609,
            func1610 = sym func1610,
            func1611 = sym func1611,
            func1612 = sym func1612,
            func1613 = sym func1613,
            func1614 = sym func1614,
            func1615 = sym func1615,
            func1616 = sym func1616,
            func1617 = sym func1617,
            func1618 = sym func1618,
            func1619 = sym func1619,
            func1620 = sym func1620,
            func1621 = sym func1621,
            func1622 = sym func1622,
            func1623 = sym func1623,
            func1624 = sym func1624,
            func1625 = sym func1625,
            func1626 = sym func1626,
            func1627 = sym func1627,
            func1628 = sym func1628,
            func1629 = sym func1629,
            func1630 = sym func1630,
            func1631 = sym func1631,
            func1632 = sym func1632,
            func1633 = sym func1633,
            func1634 = sym func1634,
            func1635 = sym func1635,
            func1636 = sym func1636,
            func1637 = sym func1637,
            func1638 = sym func1638,
            func1639 = sym func1639,
            func1640 = sym func1640,
            func1641 = sym func1641,
            func1642 = sym func1642,
            func1643 = sym func1643,
            func1644 = sym func1644,
            func1645 = sym func1645,
            func1646 = sym func1646,
            func1647 = sym func1647,
            func1648 = sym func1648,
            func1649 = sym func1649,
            func1650 = sym func1650,
            func1651 = sym func1651,
            func1652 = sym func1652,
            func1653 = sym func1653,
            func1654 = sym func1654,
            func1655 = sym func1655,
            func1656 = sym func1656,
            func1657 = sym func1657,
            func1658 = sym func1658,
            func1659 = sym func1659,
            func1660 = sym func1660,
            func1661 = sym func1661,
            func1662 = sym func1662,
            func1663 = sym func1663,
            func1664 = sym func1664,
            func1665 = sym func1665,
            func1666 = sym func1666,
            func1667 = sym func1667,
            func1668 = sym func1668,
            func1669 = sym func1669,
            func1670 = sym func1670,
            func1671 = sym func1671,
            func1672 = sym func1672,
            func1673 = sym func1673,
            func1674 = sym func1674,
            func1675 = sym func1675,
            func1676 = sym func1676,
            func1677 = sym func1677,
            func1678 = sym func1678,
            func1679 = sym func1679,
            func1680 = sym func1680,
            func1681 = sym func1681,
            func1682 = sym func1682,
            func1683 = sym func1683,
            func1684 = sym func1684,
            func1685 = sym func1685,
            func1686 = sym func1686,
            func1687 = sym func1687,
            func1688 = sym func1688,
            func1689 = sym func1689,
            func1690 = sym func1690,
            func1691 = sym func1691,
            func1692 = sym func1692,
            func1693 = sym func1693,
            func1694 = sym func1694,
            func1695 = sym func1695,
            func1696 = sym func1696,
            func1697 = sym func1697,
            func1698 = sym func1698,
            func1699 = sym func1699,
            func1700 = sym func1700,
            func1701 = sym func1701,
            func1702 = sym func1702,
            func1703 = sym func1703,
            func1704 = sym func1704,
            func1705 = sym func1705,
            func1706 = sym func1706,
            func1707 = sym func1707,
            func1708 = sym func1708,
            func1709 = sym func1709,
            func1710 = sym func1710,
            func1711 = sym func1711,
            func1712 = sym func1712,
            func1713 = sym func1713,
            func1714 = sym func1714,
            func1715 = sym func1715,
            func1716 = sym func1716,
            func1717 = sym func1717,
            func1718 = sym func1718,
            func1719 = sym func1719,
            func1720 = sym func1720,
            func1721 = sym func1721,
            func1722 = sym func1722,
            func1723 = sym func1723,
            func1724 = sym func1724,
            func1725 = sym func1725,
            func1726 = sym func1726,
            func1727 = sym func1727,
            func1728 = sym func1728,
            func1729 = sym func1729,
            func1730 = sym func1730,
            func1731 = sym func1731,
            func1732 = sym func1732,
            func1733 = sym func1733,
            func1734 = sym func1734,
            func1735 = sym func1735,
            func1736 = sym func1736,
            func1737 = sym func1737,
            func1738 = sym func1738,
            func1739 = sym func1739,
            func1740 = sym func1740,
            func1741 = sym func1741,
            func1742 = sym func1742,
            func1743 = sym func1743,
            func1744 = sym func1744,
            func1745 = sym func1745,
            func1746 = sym func1746,
            func1747 = sym func1747,
            func1748 = sym func1748,
            func1749 = sym func1749,
            func1750 = sym func1750,
            func1751 = sym func1751,
            func1752 = sym func1752,
            func1753 = sym func1753,
            func1754 = sym func1754,
            func1755 = sym func1755,
            func1756 = sym func1756,
            func1757 = sym func1757,
            func1758 = sym func1758,
            func1759 = sym func1759,
            func1760 = sym func1760,
            func1761 = sym func1761,
            func1762 = sym func1762,
            func1763 = sym func1763,
            func1764 = sym func1764,
            func1765 = sym func1765,
            func1766 = sym func1766,
            func1767 = sym func1767,
            func1768 = sym func1768,
            func1769 = sym func1769,
            func1770 = sym func1770,
            func1771 = sym func1771,
            func1772 = sym func1772,
            func1773 = sym func1773,
            func1774 = sym func1774,
            func1775 = sym func1775,
            func1776 = sym func1776,
            func1777 = sym func1777,
            func1778 = sym func1778,
            func1779 = sym func1779,
            func1780 = sym func1780,
            func1781 = sym func1781,
            func1782 = sym func1782,
            func1783 = sym func1783,
            func1784 = sym func1784,
            func1785 = sym func1785,
            func1786 = sym func1786,
            func1787 = sym func1787,
            func1788 = sym func1788,
            func1789 = sym func1789,
            func1790 = sym func1790,
            func1791 = sym func1791,
            func1792 = sym func1792,
            func1793 = sym func1793,
            func1794 = sym func1794,
            func1795 = sym func1795,
            func1796 = sym func1796,
            func1797 = sym func1797,
            func1798 = sym func1798,
            func1799 = sym func1799,
            func1800 = sym func1800,
            func1801 = sym func1801,
            func1802 = sym func1802,
            func1803 = sym func1803,
            func1804 = sym func1804,
            func1805 = sym func1805,
            func1806 = sym func1806,
            func1807 = sym func1807,
            func1808 = sym func1808,
            func1809 = sym func1809,
            func1810 = sym func1810,
            func1811 = sym func1811,
            func1812 = sym func1812,
            func1813 = sym func1813,
            func1814 = sym func1814,
            func1815 = sym func1815,
            func1816 = sym func1816,
            func1817 = sym func1817,
            func1818 = sym func1818,
            func1819 = sym func1819,
            func1820 = sym func1820,
            func1821 = sym func1821,
            func1822 = sym func1822,
            func1823 = sym func1823,
            func1824 = sym func1824,
            func1825 = sym func1825,
            func1826 = sym func1826,
            func1827 = sym func1827,
            func1828 = sym func1828,
            func1829 = sym func1829,
            func1830 = sym func1830,
            func1831 = sym func1831,
            func1832 = sym func1832,
            func1833 = sym func1833,
            func1834 = sym func1834,
            func1835 = sym func1835,
            func1836 = sym func1836,
            func1837 = sym func1837,
            func1838 = sym func1838,
            func1839 = sym func1839,
            func1840 = sym func1840,
            func1841 = sym func1841,
            func1842 = sym func1842,
            func1843 = sym func1843,
            func1844 = sym func1844,
            func1845 = sym func1845,
            func1846 = sym func1846,
            func1847 = sym func1847,
            func1848 = sym func1848,
            func1849 = sym func1849,
            func1850 = sym func1850,
            func1851 = sym func1851,
            func1852 = sym func1852,
            func1853 = sym func1853,
            func1854 = sym func1854,
            func1855 = sym func1855,
            func1856 = sym func1856,
            func1857 = sym func1857,
            func1858 = sym func1858,
            func1859 = sym func1859,
            func1860 = sym func1860,
            func1861 = sym func1861,
            func1862 = sym func1862,
            func1863 = sym func1863,
            func1864 = sym func1864,
            func1865 = sym func1865,
            func1866 = sym func1866,
            func1867 = sym func1867,
            func1868 = sym func1868,
            func1869 = sym func1869,
            func1870 = sym func1870,
            func1871 = sym func1871,
            func1872 = sym func1872,
            func1873 = sym func1873,
            func1874 = sym func1874,
            func1875 = sym func1875,
            func1876 = sym func1876,
            func1877 = sym func1877,
            func1878 = sym func1878,
            func1879 = sym func1879,
            func1880 = sym func1880,
            func1881 = sym func1881,
            func1882 = sym func1882,
            func1883 = sym func1883,
            func1884 = sym func1884,
            func1885 = sym func1885,
            func1886 = sym func1886,
            func1887 = sym func1887,
            func1888 = sym func1888,
            func1889 = sym func1889,
            func1890 = sym func1890,
            func1891 = sym func1891,
            func1892 = sym func1892,
            func1893 = sym func1893,
            func1894 = sym func1894,
            func1895 = sym func1895,
            func1896 = sym func1896,
            func1897 = sym func1897,
            func1898 = sym func1898,
            func1899 = sym func1899,
            func1900 = sym func1900,
            func1901 = sym func1901,
            func1902 = sym func1902,
            func1903 = sym func1903,
            func1904 = sym func1904,
            func1905 = sym func1905,
            func1906 = sym func1906,
            func1907 = sym func1907,
            func1908 = sym func1908,
            func1909 = sym func1909,
            func1910 = sym func1910,
            func1911 = sym func1911,
            func1912 = sym func1912,
            func1913 = sym func1913,
            func1914 = sym func1914,
            func1915 = sym func1915,
            func1916 = sym func1916,
            func1917 = sym func1917,
            func1918 = sym func1918,
            func1919 = sym func1919,
            func1920 = sym func1920,
            func1921 = sym func1921,
            func1922 = sym func1922,
            func1923 = sym func1923,
            func1924 = sym func1924,
            func1925 = sym func1925,
            func1926 = sym func1926,
            func1927 = sym func1927,
            func1928 = sym func1928,
            func1929 = sym func1929,
            func1930 = sym func1930,
            func1931 = sym func1931,
            func1932 = sym func1932,
            func1933 = sym func1933,
            func1934 = sym func1934,
            func1935 = sym func1935,
            func1936 = sym func1936,
            func1937 = sym func1937,
            func1938 = sym func1938,
            func1939 = sym func1939,
            func1940 = sym func1940,
            func1941 = sym func1941,
            func1942 = sym func1942,
            func1943 = sym func1943,
            func1944 = sym func1944,
            func1945 = sym func1945,
            func1946 = sym func1946,
            func1947 = sym func1947,
            func1948 = sym func1948,
            func1949 = sym func1949,
            func1950 = sym func1950,
            func1951 = sym func1951,
            func1952 = sym func1952,
            func1953 = sym func1953,
            func1954 = sym func1954,
            func1955 = sym func1955,
            func1956 = sym func1956,
            func1957 = sym func1957,
            func1958 = sym func1958,
            func1959 = sym func1959,
            func1960 = sym func1960,
            func1961 = sym func1961,
            func1962 = sym func1962,
            func1963 = sym func1963,
            func1964 = sym func1964,
            func1965 = sym func1965,
            func1966 = sym func1966,
            func1967 = sym func1967,
            func1968 = sym func1968,
            func1969 = sym func1969,
            func1970 = sym func1970,
            func1971 = sym func1971,
            func1972 = sym func1972,
            func1973 = sym func1973,
            func1974 = sym func1974,
            func1975 = sym func1975,
            func1976 = sym func1976,
            func1977 = sym func1977,
            func1978 = sym func1978,
            func1979 = sym func1979,
            func1980 = sym func1980,
            func1981 = sym func1981,
            func1982 = sym func1982,
            func1983 = sym func1983,
            func1984 = sym func1984,
            func1985 = sym func1985,
            func1986 = sym func1986,
            func1987 = sym func1987,
            func1988 = sym func1988,
            func1989 = sym func1989,
            func1990 = sym func1990,
            func1991 = sym func1991,
            func1992 = sym func1992,
            func1993 = sym func1993,
            func1994 = sym func1994,
            func1995 = sym func1995,
            func1996 = sym func1996,
            func1997 = sym func1997,
            func1998 = sym func1998,
            func1999 = sym func1999,
            func2000 = sym func2000,
            func2001 = sym func2001,
            func2002 = sym func2002,
            func2003 = sym func2003,
            func2004 = sym func2004,
            func2005 = sym func2005,
            func2006 = sym func2006,
            func2007 = sym func2007,
            func2008 = sym func2008,
            func2009 = sym func2009,
            func2010 = sym func2010,
            func2011 = sym func2011,
            func2012 = sym func2012,
            func2013 = sym func2013,
            func2014 = sym func2014,
            func2015 = sym func2015,
            func2016 = sym func2016,
            func2017 = sym func2017,
            func2018 = sym func2018,
            func2019 = sym func2019,
            func2020 = sym func2020,
            func2021 = sym func2021,
            func2022 = sym func2022,
            func2023 = sym func2023,
            func2024 = sym func2024,
            func2025 = sym func2025,
            func2026 = sym func2026,
            func2027 = sym func2027,
            func2028 = sym func2028,
            func2029 = sym func2029,
            func2030 = sym func2030,
            func2031 = sym func2031,
            func2032 = sym func2032,
            func2033 = sym func2033,
            func2034 = sym func2034,
            func2035 = sym func2035,
            func2036 = sym func2036,
            func2037 = sym func2037,
            func2038 = sym func2038,
            func2039 = sym func2039,
            func2040 = sym func2040,
            func2041 = sym func2041,
            func2042 = sym func2042,
            func2043 = sym func2043,
            func2044 = sym func2044,
            func2045 = sym func2045,
            func2046 = sym func2046,
            func2047 = sym func2047,
            func2048 = sym func2048,
            func2049 = sym func2049,
            func2050 = sym func2050,
            func2051 = sym func2051,
            func2052 = sym func2052,
            func2053 = sym func2053,
            func2054 = sym func2054,
            func2055 = sym func2055,
            func2056 = sym func2056,
            func2057 = sym func2057,
            func2058 = sym func2058,
            func2059 = sym func2059,
            func2060 = sym func2060,
            func2061 = sym func2061,
            func2062 = sym func2062,
            func2063 = sym func2063,
            func2064 = sym func2064,
            func2065 = sym func2065,
            func2066 = sym func2066,
            func2067 = sym func2067,
            func2068 = sym func2068,
            func2069 = sym func2069,
            func2070 = sym func2070,
            func2071 = sym func2071,
            func2072 = sym func2072,
            func2073 = sym func2073,
            func2074 = sym func2074,
            func2075 = sym func2075,
            func2076 = sym func2076,
            func2077 = sym func2077,
            func2078 = sym func2078,
            func2079 = sym func2079,
            func2080 = sym func2080,
            func2081 = sym func2081,
            func2082 = sym func2082,
            func2083 = sym func2083,
            func2084 = sym func2084,
            func2085 = sym func2085,
            func2086 = sym func2086,
            func2087 = sym func2087,
            func2088 = sym func2088,
            func2089 = sym func2089,
            func2090 = sym func2090,
            func2091 = sym func2091,
            func2092 = sym func2092,
            func2093 = sym func2093,
            func2094 = sym func2094,
            func2095 = sym func2095,
            func2096 = sym func2096,
            func2097 = sym func2097,
            func2098 = sym func2098,
            func2099 = sym func2099,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_recursion_func
extern "C" fn dead_recursion_func() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 7;",
            "if r0 <= 7 goto 1f;",
            "call {dead_recursion_func};",
            "1:",
            "r0 = 0;",
            "exit;",
            dead_recursion_func = sym dead_recursion_func,
            options(nostack)
        );
    }
}

#[link_section = "?raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_recursion
extern "C" fn dead_recursion() {
    unsafe {
        core::arch::asm!(
            "call {dead_recursion_func};",
            "exit;",
            dead_recursion_func = sym dead_recursion_func,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_recursion_func
extern "C" fn live_recursion_func() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 7;",
            "if r0 <= 6 goto 1f;",
            "call {live_recursion_func};",
            "1:",
            "r0 = 0;",
            "exit;",
            live_recursion_func = sym live_recursion_func,
            options(nostack)
        );
    }
}

#[link_section = "?raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_recursion
extern "C" fn live_recursion() {
    unsafe {
        core::arch::asm!(
            "call {live_recursion_func};",
            "exit;",
            live_recursion_func = sym live_recursion_func,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_tail_call_in_cb_cb
extern "C" fn dead_tail_call_in_cb_cb() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r2 + 0);",
            "call 7;",
            "r0 &= 7;",
            "if r0 <= 7 goto 1f;",
            "r1 = r6;",
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "1:",
            "r0 = 1;",
            "exit;",
            jmp_table = sym jmp_table,
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_tail_call_in_cb
extern "C" fn dead_tail_call_in_cb() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 1;",
            "r2 = {dead_tail_call_in_cb_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "exit;",
            dead_tail_call_in_cb_cb = sym dead_tail_call_in_cb_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_tail_call_in_cb_cb
extern "C" fn live_tail_call_in_cb_cb() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r2 + 0);",
            "call 7;",
            "r0 &= 7;",
            "if r0 <= 6 goto 1f;",
            "r1 = r6;",
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "1:",
            "r0 = 1;",
            "exit;",
            jmp_table = sym jmp_table,
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_tail_call_in_cb
extern "C" fn live_tail_call_in_cb() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 1;",
            "r2 = {live_tail_call_in_cb_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "exit;",
            live_tail_call_in_cb_cb = sym live_tail_call_in_cb_cb,
            options(nostack)
        );
    }
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: goto_out_30000
extern "C" fn goto_out_30000() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            ".rept 30000;",
            "if r6 == 1 goto 1f;",
            ".endr;",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/verifier_no_limits.rs");

bpf_object!("GPL");
