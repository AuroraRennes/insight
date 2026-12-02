"""The binary annotation words: their layouts, decoded into typed words."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from insight.dsl.transfer import ValueReg

# Kinds (bits 31:29)
REGISTER, LOAD, STORE, VALUE_OR_CONTROL, VECTOR, VLOAD, VSTORE, EXTENSION = range(8)
KIND_NAMES = ("register", "load", "store", "value", "vector", "V load", "V store", "extension")

# Extension sub-kinds (bits 28:26)
INDEX, LO12, OFFSET, LENGTH, LANE, ALIGN = range(6)
EXTENSION_NAMES = ("INDEX", "LO12", "OFFSET", "LENGTH", "LANE", "ALIGN", "6", "7")
REPEATABLE = frozenset({INDEX, OFFSET})
ADDRESS_EXTENSIONS = frozenset({INDEX, LO12, OFFSET, ALIGN})

# Control operations (bits 27:24)
SVC, ALARM = 0, 1

# V register operations (bits 1:0)
GROUP, MOVE, FROMX, TOX = range(4)

# Value codes: sends, held values (reserved), the tracked SP and FP, nothing
SENDS = 32
HELD_END = 61
CODE_SP, CODE_FP, CODE_NONE = 61, 62, 63

# Register fields: the number, then the T bit
ZERO = 31
TEMPORARIES = 4

SIZE_LENGTH = 7  # the size field when a LENGTH extension gives the length
EXTEND_NONE, EXTEND_UXTW, EXTEND_SXTW = range(3)  # INDEX
V_BYTES = 16
V_LOG2_MAX = 4  # V accesses: 1 to 16 bytes
LOG2_GIN_SAME = 7  # LANE: the source groups are as wide as the destination's


class WordError(Exception):
    def __init__(self, message: str, index: int) -> None:
        super().__init__(f"word {index}: {message}")
        self.message = message
        self.index = index


def bits(word: int, high: int, low: int) -> int:
    return (word >> low) & ((1 << (high - low + 1)) - 1)


def signed(value: int, width: int) -> int:
    return value - (1 << width) if value >> (width - 1) & 1 else value


def require_zero(raw: int, high: int, low: int, index: int) -> None:
    if bits(raw, high, low):
        msg = f"{raw:#010x}: bits {high}:{low} are not 0"
        raise WordError(msg, index)


# Typed words
# \____________


@dataclass(frozen=True)
class Field:
    """A 6-bit register field, a number and the T bit. X: X0-X30, Z (31); with T, T0-T3 and SP's
    tag (31). V: V0-V31; with T, VT0-VT3 and VZ (31)."""

    n: int
    t: bool


@dataclass(frozen=True)
class Index:
    """± extend(v) << shift, v a value code."""

    code: int
    extend: int  # EXTEND_NONE, EXTEND_UXTW, EXTEND_SXTW
    shift: int
    negate: bool


@dataclass(frozen=True)
class Address:
    """base + offset + index terms + LO12, with its low align bits cleared: the term of a memory
    or value word. base is a value code; lo12 is the field the linker wrote, already scaled."""

    base: int
    offset: int
    indexes: tuple[Index, ...] = ()
    lo12: int = 0
    align: int = 0


@dataclass(frozen=True)
class RegisterWord:
    """Xd <- Xa | Xb."""

    index: int
    d: Field
    a: Field
    b: Field


@dataclass(frozen=True)
class MemoryWord:
    """An X load, Xr <- [Xr |] M[address .. +size], or store, M[address .. +size] <- [M |] Xr; a V
    load or store, byte for byte from byte start of Vr."""

    index: int
    kind: int  # LOAD, STORE, VLOAD, VSTORE
    reg: Field
    acc: bool
    address: Address
    size: int  # bytes
    start: int = 0

    @property
    def vector(self) -> bool:
        return self.kind in {VLOAD, VSTORE}

    @property
    def load(self) -> bool:
        return self.kind in {LOAD, VLOAD}


@dataclass(frozen=True)
class ValueWord:
    """<SP> or <FP> <- address."""

    index: int
    dst: ValueReg
    address: Address


@dataclass(frozen=True)
class ControlWord:
    """SVC or ALARM."""

    index: int
    op: int


@dataclass(frozen=True)
class GroupWord:
    """Vd[d_start ..] <- Va[a_start ..] | Vb[b_start ..] per group: length bytes of Vd in groups of
    g, each the union of a group of g_in bytes of Va and of Vb; then, with clear, Vd's bytes above
    the write cleared."""

    index: int
    d: Field
    a: Field
    b: Field
    length: int
    g: int
    g_in: int
    starts: tuple[int, int, int] = (0, 0, 0)  # of d, a and b
    clear: bool = False


@dataclass(frozen=True)
class MoveWord:
    """Vd[s : s+n] <- Va[t : t+n] byte for byte (a clear with Va = VZ); then, with clear, Vd's bytes
    above the write cleared."""

    index: int
    d: Field
    a: Field
    s: int
    t: int
    n: int
    clear: bool = False


@dataclass(frozen=True)
class FromXWord:
    """Every byte of Vd[s : s+n] <- Xa | Xb."""

    index: int
    d: Field
    a: Field
    b: Field
    s: int
    n: int


@dataclass(frozen=True)
class ToXWord:
    """Xd <- the union of Va[s : s+n] | Xb."""

    index: int
    d: Field
    a: Field
    b: Field
    s: int
    n: int


DecodedWord = RegisterWord | MemoryWord | ValueWord | ControlWord | GroupWord | MoveWord | FromXWord | ToXWord


# Decoding
# \_________


@dataclass
class Raw:
    """A main word and the payloads of the extension words that follow it, by sub-kind."""

    index: int
    raw: int
    extensions: dict[int, list[int]] = field(default_factory=dict)

    @property
    def kind(self) -> int:
        return self.raw >> 29

    def name(self) -> str:
        if self.kind == VALUE_OR_CONTROL and bits(self.raw, 28, 28):
            return "control"
        return KIND_NAMES[self.kind]

    def payloads(self, sub: int) -> list[int]:
        return self.extensions.get(sub, [])

    def payload(self, sub: int) -> int | None:
        found = self.payloads(sub)
        return found[0] if found else None


def decode(words: Sequence[int]) -> list[DecodedWord]:
    """A form's words, each main word with its extension words, checked against the layouts."""
    return [decode_word(raw) for raw in group_words(words)]


def group_words(words: Sequence[int]) -> list[Raw]:
    grouped: list[Raw] = []
    for index, raw in enumerate(words):
        if raw >> 29 != EXTENSION:
            grouped.append(Raw(index, raw))
            continue
        # An extension word belongs to the last main word before it.
        if not grouped:
            msg = "an extension word with no word before it"
            raise WordError(msg, index)
        sub, payload = bits(raw, 28, 26), bits(raw, 25, 0)
        owner = grouped[-1]
        if sub not in allowed_extensions(owner):
            msg = f"a {EXTENSION_NAMES[sub]} extension after a {owner.name()} word"
            raise WordError(msg, index)
        # Each sub-kind at most once, but INDEX terms add up and OFFSET words shift in more bits.
        if sub not in REPEATABLE and sub in owner.extensions:
            msg = f"a second {EXTENSION_NAMES[sub]} extension"
            raise WordError(msg, index)
        owner.extensions.setdefault(sub, []).append(payload)
    return grouped


def allowed_extensions(word: Raw) -> frozenset[int]:
    kind = word.kind
    if kind in {LOAD, STORE}:
        return ADDRESS_EXTENSIONS | {LENGTH}
    if kind in {VLOAD, VSTORE}:
        return ADDRESS_EXTENSIONS | {LENGTH, LANE}
    if kind == VALUE_OR_CONTROL and not bits(word.raw, 28, 28):  # a value word, not control
        return ADDRESS_EXTENSIONS
    if kind == VECTOR and bits(word.raw, 1, 0) == GROUP:
        return frozenset({LANE})
    return frozenset()


def decode_word(word: Raw) -> DecodedWord:
    kind, raw, index = word.kind, word.raw, word.index
    if kind == REGISTER:
        require_zero(raw, 10, 0, index)
        d = x_field(raw, 28, 23, index, dst=True)
        return RegisterWord(index, d, x_field(raw, 22, 17, index), x_field(raw, 16, 11, index))
    if kind in {LOAD, STORE, VLOAD, VSTORE}:
        return decode_memory(word)
    if kind == VECTOR:
        return decode_vector(word)
    if bits(raw, 28, 28):
        op = bits(raw, 27, 24)
        require_zero(raw, 23, 0, index)
        if op not in {SVC, ALARM}:
            msg = f"control operation {op} is reserved"
            raise WordError(msg, index)
        return ControlWord(index, op)
    require_zero(raw, 26, 22, index)
    require_zero(raw, 15, 13, index)
    return ValueWord(index, "FP" if bits(raw, 27, 27) else "SP", decode_address(word))


def x_field(raw: int, high: int, low: int, index: int, *, dst: bool = False) -> Field:
    value = bits(raw, high, low)
    f = Field(value >> 1, bool(value & 1))
    # T4 to T30 do not exist; T with 31 is the SP register's tag.
    if f.t and TEMPORARIES <= f.n < ZERO:
        msg = f"register field T{f.n}: only T0-T{TEMPORARIES - 1} and SP's tag"
        raise WordError(msg, index)
    if dst and f == Field(ZERO, t=False):
        msg = "a write of Z"
        raise WordError(msg, index)
    return f


def v_field(raw: int, high: int, low: int, index: int, *, dst: bool = False) -> Field:
    value = bits(raw, high, low)
    f = Field(value >> 1, bool(value & 1))
    if f.t and TEMPORARIES <= f.n < ZERO:
        msg = f"register field VT{f.n}: only VT0-VT{TEMPORARIES - 1} and VZ"
        raise WordError(msg, index)
    if dst and f == Field(ZERO, t=True):
        msg = "a write of VZ"
        raise WordError(msg, index)
    return f


def value_code(code: int, index: int) -> int:
    # Which sends exist is only known with the block: the interpreter checks S<i>.
    if SENDS <= code < HELD_END:
        msg = f"value code {code}: held values are reserved"
        raise WordError(msg, index)
    return code


def decode_address(word: Raw) -> Address:
    raw, index = word.raw, word.index
    offset = signed(bits(raw, 12, 0), 13)
    offsets = word.payloads(OFFSET)
    if offsets:
        # A long offset replaces the 13-bit field: the first word signed, each next one shifting
        # in 26 more bits.
        if offset:
            msg = "an OFFSET extension with a nonzero offset field"
            raise WordError(msg, index)
        offset = signed(offsets[0], 26)
        for more in offsets[1:]:
            offset = offset << 26 | more
    indexes = tuple(decode_index(payload, index) for payload in word.payloads(INDEX))
    lo12 = 0
    if (payload := word.payload(LO12)) is not None:
        # The linker writes a symbol's low 12 bits at 21:10, scaled down for the GOT form.
        if bits(payload, 25, 25) or bits(payload, 9, 0):
            msg = f"LO12 payload {payload:#x}: reserved bits set"
            raise WordError(msg, index)
        lo12 = bits(payload, 21, 10) << bits(payload, 24, 22)
    align = 0
    if (payload := word.payload(ALIGN)) is not None:
        if bits(payload, 25, 6):
            msg = f"ALIGN payload {payload:#x}: reserved bits set"
            raise WordError(msg, index)
        align = bits(payload, 5, 0)
    return Address(value_code(bits(raw, 21, 16), index), offset, indexes, lo12, align)


def decode_index(payload: int, index: int) -> Index:
    code, extend = bits(payload, 25, 20), bits(payload, 19, 18)
    if bits(payload, 13, 0) or extend > EXTEND_SXTW or code == CODE_NONE:
        msg = f"INDEX payload {payload:#x}: invalid"
        raise WordError(msg, index)
    return Index(value_code(code, index), extend, bits(payload, 17, 15), bool(bits(payload, 14, 14)))


def decode_memory(word: Raw) -> MemoryWord:
    raw, index, kind = word.raw, word.index, word.kind
    vector = kind in {VLOAD, VSTORE}
    field_of = v_field if vector else x_field
    reg = field_of(raw, 28, 23, index, dst=kind in {LOAD, VLOAD})
    n = access_size(word, vector=vector)
    start = 0
    if (lane := word.payload(LANE)) is not None:
        # Only the start byte means something on an access.
        start = bits(lane, 25, 22)
        if bits(lane, 21, 14) or bits(lane, 13, 11) != LOG2_GIN_SAME or bits(lane, 10, 0):
            msg = f"LANE payload {lane:#x} on a V access: only the start byte"
            raise WordError(msg, index)
    if vector:
        check_bytes(start, n, index)
    return MemoryWord(index, kind, reg, bool(bits(raw, 22, 22)), decode_address(word), n, start)


def access_size(word: Raw, *, vector: bool) -> int:
    """The bytes a memory word accesses: 2^size, or a LENGTH extension's n with size 7."""
    size, length = bits(word.raw, 15, 13), word.payload(LENGTH)
    if size == SIZE_LENGTH:
        if not length:
            msg = "size 7 without a LENGTH extension, or a length of 0"
            raise WordError(msg, word.index)
        return length
    if length is not None:
        msg = f"a LENGTH extension with size {size}"
        raise WordError(msg, word.index)
    if vector and size > V_LOG2_MAX:
        msg = f"V access of size {size}"
        raise WordError(msg, word.index)
    return 1 << size


def decode_vector(word: Raw) -> DecodedWord:
    raw, index = word.raw, word.index
    op = bits(raw, 1, 0)
    if op == GROUP:
        return decode_group(word)
    if op == MOVE:
        require_zero(raw, 3, 2, index)
        s, t, n = bits(raw, 16, 13), bits(raw, 12, 9), bits(raw, 8, 5) + 1
        check_bytes(s, n, index)
        check_bytes(t, n, index)
        d, a = v_field(raw, 28, 23, index, dst=True), v_field(raw, 22, 17, index)
        return MoveWord(index, d, a, s, t, n, clear=bool(bits(raw, 4, 4)))
    require_zero(raw, 2, 2, index)
    s, n = bits(raw, 10, 7), bits(raw, 6, 3) + 1
    check_bytes(s, n, index)
    b = x_field(raw, 16, 11, index)
    if op == FROMX:
        return FromXWord(index, v_field(raw, 28, 23, index, dst=True), x_field(raw, 22, 17, index), b, s, n)
    return ToXWord(index, x_field(raw, 28, 23, index, dst=True), v_field(raw, 22, 17, index), b, s, n)


def decode_group(word: Raw) -> GroupWord:
    raw, index = word.raw, word.index
    require_zero(raw, 3, 2, index)
    log2_len, log2_g = bits(raw, 10, 8), bits(raw, 7, 5)
    # Without a LANE extension: from byte 0 of each register, source groups of g bytes.
    starts = (0, 0, 0)
    log2_gin = log2_g
    if (lane := word.payload(LANE)) is not None:
        if bits(lane, 10, 0):
            msg = f"LANE payload {lane:#x}: reserved bits set"
            raise WordError(msg, index)
        starts = (bits(lane, 25, 22), bits(lane, 21, 18), bits(lane, 17, 14))
        gin = bits(lane, 13, 11)
        log2_gin = log2_g if gin == LOG2_GIN_SAME else gin
    length, g, g_in = 1 << log2_len, 1 << log2_g, 1 << log2_gin
    if g > length:
        msg = f"groups of {g} bytes over {length}"
        raise WordError(msg, index)
    # Vd takes length bytes; each source a group of g_in bytes for each of Vd's groups.
    check_bytes(starts[0], length, index)
    for start in starts[1:]:
        check_bytes(start, length // g * g_in, index)
    d, a, b = v_field(raw, 28, 23, index, dst=True), v_field(raw, 22, 17, index), v_field(raw, 16, 11, index)
    return GroupWord(index, d, a, b, length, g, g_in, starts, clear=bool(bits(raw, 4, 4)))


def check_bytes(start: int, n: int, index: int) -> None:
    if start + n > V_BYTES:
        msg = f"V bytes {start} to {start + n - 1}"
        raise WordError(msg, index)


# Profiles
# \_________


@dataclass(frozen=True)
class Profile:
    """What a form's words are: its main words by kind, its extension words by sub-kind, and the
    temporaries it uses, T0-T3 and VT0-VT3."""

    kinds: Counter[str]
    extensions: Counter[str]
    x_temporaries: int
    v_temporaries: int


def profile(words: Sequence[int]) -> Profile:
    """The profile of one form's words, which must decode."""
    grouped = group_words(words)
    kinds = Counter(word.name() for word in grouped)
    extensions: Counter[str] = Counter()
    for word in grouped:
        for sub, payloads in word.extensions.items():
            extensions[EXTENSION_NAMES[sub]] += len(payloads)
    x: set[int] = set()
    v: set[int] = set()
    for word in grouped:
        for f, vector in register_fields(decode_word(word)):
            # With T, 31 is SP's tag or VZ, not a temporary.
            if f.t and f.n != ZERO:
                (v if vector else x).add(f.n)
    return Profile(kinds, extensions, len(x), len(v))


# The register fields of each word type, with whether each names a V register; a memory word's
# depends on its kind, value and control words name none.
REGISTER_FIELDS: dict[type, tuple[tuple[str, bool], ...]] = {
    RegisterWord: (("d", False), ("a", False), ("b", False)),
    GroupWord: (("d", True), ("a", True), ("b", True)),
    MoveWord: (("d", True), ("a", True)),
    FromXWord: (("d", True), ("a", False), ("b", False)),
    ToXWord: (("d", False), ("a", True), ("b", False)),
}


def register_fields(word: DecodedWord) -> list[tuple[Field, bool]]:
    """The word's register fields, each with whether it names a V register."""
    if isinstance(word, MemoryWord):
        return [(word.reg, word.vector)]
    return [(getattr(word, name), vector) for name, vector in REGISTER_FIELDS.get(type(word), ())]
