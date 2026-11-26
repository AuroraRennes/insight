"""Annotation words for the tests, written from their layouts."""


def x(n: int) -> int:
    return n << 1


def t(n: int) -> int:
    return n << 1 | 1


Z, SPT = x(31), t(31)
v, vt, VZ = x, t, t(31)
SP, NONE = 61, 63


def reg(d: int, a: int, b: int = Z) -> int:
    return d << 23 | a << 17 | b << 11


def mem(kind: int, r: int, base: int, log2size: int, off: int = 0, *, acc: int = 0) -> int:
    return kind << 29 | r << 23 | acc << 22 | base << 16 | log2size << 13 | (off & 0x1FFF)


def ld(r: int, base: int, log2size: int, off: int = 0, *, acc: int = 0) -> int:
    return mem(1, r, base, log2size, off, acc=acc)


def st(r: int, base: int, log2size: int, off: int = 0, *, acc: int = 0) -> int:
    return mem(2, r, base, log2size, off, acc=acc)


def value(dst: str, base: int, off: int = 0) -> int:
    return 3 << 29 | (dst == "FP") << 27 | base << 16 | (off & 0x1FFF)


def control(op: int) -> int:
    return 3 << 29 | 1 << 28 | op << 24


def ext(sub: int, payload: int) -> int:
    return 7 << 29 | sub << 26 | payload


def index(code: int, extend: int = 0, shift: int = 0, neg: int = 0) -> int:
    return ext(0, code << 20 | extend << 18 | shift << 15 | neg << 14)


def lo12(field: int, log2scale: int = 0) -> int:
    return ext(1, log2scale << 22 | field << 10)


def group(d: int, a: int, b: int, log2len: int, log2g: int, *, clear: int = 0) -> int:
    return 4 << 29 | d << 23 | a << 17 | b << 11 | log2len << 8 | log2g << 5 | clear << 4


def move(d: int, a: int, s: int, src: int, n: int, *, clear: int = 0) -> int:
    return 4 << 29 | d << 23 | a << 17 | s << 13 | src << 9 | (n - 1) << 5 | clear << 4 | 1


def fromx(d: int, a: int, b: int, s: int, n: int) -> int:
    return 4 << 29 | d << 23 | a << 17 | b << 11 | s << 7 | (n - 1) << 3 | 2


def tox(d: int, a: int, b: int, s: int, n: int) -> int:
    return 4 << 29 | d << 23 | a << 17 | b << 11 | s << 7 | (n - 1) << 3 | 3


def lane(d: int, a: int = 0, b: int = 0, log2gin: int = 7) -> int:
    return ext(4, d << 22 | a << 18 | b << 14 | log2gin << 11)
