"""A form's decoded words run in order over symbolic tags, into the form's meaning."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from insight.annotations.words import (
    ALARM,
    CODE_FP,
    CODE_SP,
    EXTEND_NONE,
    EXTEND_UXTW,
    SENDS,
    V_BYTES,
    ZERO,
    ControlWord,
    FromXWord,
    GroupWord,
    MemoryWord,
    MoveWord,
    RegisterWord,
    ToXWord,
    ValueWord,
    WordError,
    decode,
)
from insight.dsl.locations import Mem, Reg, VByte
from insight.dsl.terms import Term
from insight.dsl.transfer import ENTRY_SYMS, Dep, Opaque, Transfer, same_byte

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from insight.annotations.words import Address, DecodedWord, Field, Index
    from insight.dsl.locations import Loc
    from insight.dsl.transfer import ValueReg


def run_words(words: Sequence[int], sends: int) -> Transfer:
    """The meaning of one form's words, in a block of sends sends (S<i>, numbered in the block).
    The words run in order, each reading what the earlier ones wrote; temporaries die at the
    form's end."""
    state = State(sends)
    for word in decode(words):
        run_word(state, word)
    return state.transfer()


@dataclass
class State:
    """The tags and values as the words run: each location's sources at the form's entry. A
    location missing from its map still holds its entry tag; temporaries start undefined."""

    sends: int
    regs: dict[Reg, frozenset[Loc]] = field(default_factory=dict)
    temps: dict[int, frozenset[Loc]] = field(default_factory=dict)
    vbytes: dict[VByte, frozenset[Loc]] = field(default_factory=dict)
    vtemps: dict[tuple[int, int], frozenset[Loc]] = field(default_factory=dict)
    memory: dict[Mem, frozenset[Loc]] = field(default_factory=dict)
    values: dict[ValueReg, Term] = field(
        default_factory=lambda: {reg: Term(((sym, 1),), 0) for reg, sym in ENTRY_SYMS.items()}
    )
    opaque: list[Opaque] = field(default_factory=list)

    # X registers

    def read_x(self, f: Field, index: int) -> frozenset[Loc]:
        if f.t and f.n != ZERO:
            if f.n not in self.temps:
                msg = f"T{f.n} read before it is written"
                raise WordError(msg, index)
            return self.temps[f.n]
        if f.n == ZERO and not f.t:  # Z
            return frozenset()
        # X0-X30, or (T with 31) the SP register's tag, X31 in the DSL.
        reg = Reg(f.n)
        return self.regs.get(reg, frozenset({reg}))

    def write_x(self, f: Field, srcs: frozenset[Loc]) -> None:
        if f.t and f.n != ZERO:
            self.temps[f.n] = srcs
        else:
            self.regs[Reg(f.n)] = srcs

    # V registers, a tag per byte

    def read_v(self, f: Field, byte: int, index: int) -> frozenset[Loc]:
        if not f.t:
            loc = VByte(f.n, byte)
            return self.vbytes.get(loc, frozenset({loc}))
        if f.n == ZERO:  # VZ
            return frozenset()
        if (f.n, byte) not in self.vtemps:
            msg = f"VT{f.n}[{byte}] read before it is written"
            raise WordError(msg, index)
        return self.vtemps[f.n, byte]

    def write_v(self, f: Field, byte: int, srcs: frozenset[Loc]) -> None:
        if f.t:
            self.vtemps[f.n, byte] = srcs
        else:
            self.vbytes[VByte(f.n, byte)] = srcs

    # Memory, a tag per byte

    def read_mem(self, addr: Term) -> frozenset[Loc]:
        # The byte an earlier word wrote at the same address, or the entry's; an address that may
        # or may not be a written one stops the run (the compiler splits forms there).
        loc = Mem(addr)
        written = same_byte(loc, self.memory)
        return frozenset({loc}) if written is None else self.memory[written]

    def write_mem(self, addr: Term, srcs: frozenset[Loc]) -> None:
        loc = Mem(addr)
        written = same_byte(loc, self.memory)
        self.memory[loc if written is None else written] = srcs

    # Values

    def value(self, code: int, index: int) -> Term:
        if code < SENDS:
            # S<i> numbers the block's sends, not the form's.
            if code >= self.sends:
                msg = f"S{code} in a block of {self.sends} sends"
                raise WordError(msg, index)
            return Term.sym(f"S{code}")
        # SP and FP as they are now: a value word before this one may have changed them.
        if code == CODE_SP:
            return self.values["SP"]
        if code == CODE_FP:
            return self.values["FP"]
        return Term.of(0)  # nothing: the term is its offset

    def address(self, address: Address, index: int) -> Term:
        term = self.value(address.base, index) + address.offset + address.lo12
        for each in address.indexes:
            term += self.index_term(each, index)
        # The whole term with its low align bits cleared.
        return term & -(1 << address.align) if address.align else term

    def index_term(self, each: Index, index: int) -> Term:
        value = self.value(each.code, index)
        if each.extend == EXTEND_NONE:
            term = value * (1 << each.shift)
        else:
            term = value.ext("uxtw" if each.extend == EXTEND_UXTW else "sxtw", each.shift)
        return -term if each.negate else term

    def transfer(self) -> Transfer:
        """The form's meaning; the temporaries are dropped."""
        tags: dict[Loc, Dep] = {}
        for locs in (self.regs, self.vbytes, self.memory):
            for loc, srcs in locs.items():
                tags[loc] = Dep(srcs)
        return Transfer(tags, dict(self.values), tuple(self.opaque)).normalized()


def union(sets: Iterable[frozenset[Loc]]) -> frozenset[Loc]:
    result: frozenset[Loc] = frozenset()
    for each in sets:
        result |= each
    return result


def run_word(state: State, word: DecodedWord) -> None:
    index = word.index
    match word:
        case RegisterWord(d=d, a=a, b=b):
            # Both sources are read before Xd is written.
            state.write_x(d, state.read_x(a, index) | state.read_x(b, index))
        case MemoryWord(vector=False):
            run_memory(state, word)
        case MemoryWord():
            run_vmemory(state, word)
        case ValueWord(dst=dst, address=address):
            state.values[dst] = state.address(address, index)
        case ControlWord(op=op):
            # An alarm's reason is not in the word; it comes back from the instruction offline.
            state.opaque.append(Opaque("unsupported") if op == ALARM else Opaque("svc"))
        case GroupWord():
            run_group(state, word)
        case MoveWord():
            run_move(state, word)
        case FromXWord() | ToXWord():
            run_between(state, word)


def run_memory(state: State, word: MemoryWord) -> None:
    """An X load or store: one tag for the register, one per memory byte."""
    addr = state.address(word.address, word.index)
    if word.load:
        srcs = union(state.read_mem(addr + i) for i in range(word.size))
        state.write_x(word.reg, srcs | state.read_x(word.reg, word.index) if word.acc else srcs)
        return
    # With acc, an atomic OR: each byte keeps its tag and gains the register's.
    value = state.read_x(word.reg, word.index)
    for i in range(word.size):
        state.write_mem(addr + i, value | state.read_mem(addr + i) if word.acc else value)


def run_vmemory(state: State, word: MemoryWord) -> None:
    """A V load or store, byte i of memory with byte start + i of the register."""
    addr, index, start = state.address(word.address, word.index), word.index, word.start
    if word.load:
        loaded = [
            state.read_mem(addr + i) | (state.read_v(word.reg, start + i, index) if word.acc else frozenset())
            for i in range(word.size)
        ]
        for i, srcs in enumerate(loaded):
            state.write_v(word.reg, start + i, srcs)
        return
    stored = [state.read_v(word.reg, start + i, index) for i in range(word.size)]
    for i, srcs in enumerate(stored):
        state.write_mem(addr + i, srcs | state.read_mem(addr + i) if word.acc else srcs)


def run_group(state: State, word: GroupWord) -> None:
    """Group j of Vd (g bytes) takes the union of group j of Va and of Vb (g_in bytes each): g_in
    below g widens. Every source byte is read before Vd is written."""
    d_start, a_start, b_start = word.starts
    g, g_in, index = word.g, word.g_in, word.index
    writes: list[tuple[int, frozenset[Loc]]] = []
    for j in range(word.length // g):
        srcs = union(
            state.read_v(word.a, a_start + j * g_in + i, index)
            | state.read_v(word.b, b_start + j * g_in + i, index)
            for i in range(g_in)
        )
        writes += [(d_start + j * g + i, srcs) for i in range(g)]
    if word.clear:
        writes += [(byte, frozenset()) for byte in range(d_start + word.length, V_BYTES)]
    for byte, srcs in writes:
        state.write_v(word.d, byte, srcs)


def run_move(state: State, word: MoveWord) -> None:
    """Byte for byte, every source byte read before Vd is written (the ranges may overlap)."""
    moved = [state.read_v(word.a, word.t + i, word.index) for i in range(word.n)]
    for i, srcs in enumerate(moved):
        state.write_v(word.d, word.s + i, srcs)
    if word.clear:
        for byte in range(word.s + word.n, V_BYTES):
            state.write_v(word.d, byte, frozenset())


def run_between(state: State, word: FromXWord | ToXWord) -> None:
    """Between X and V: every byte of Vd[s : s+n] <- Xa | Xb, or Xd <- the union of Va[s : s+n] | Xb."""
    index, span = word.index, range(word.s, word.s + word.n)
    if isinstance(word, FromXWord):
        srcs = state.read_x(word.a, index) | state.read_x(word.b, index)
        for byte in span:
            state.write_v(word.d, byte, srcs)
        return
    state.write_x(
        word.d, union(state.read_v(word.a, byte, index) for byte in span) | state.read_x(word.b, index)
    )
