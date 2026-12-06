"""The pipelined drain's tables: the rank map and the run records."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from itertools import pairwise
from typing import TYPE_CHECKING

from insight.annotations.framing import INSTRUCTION_SIZE

if TYPE_CHECKING:
    from insight.annotations.framing import Entry
    from insight.drain.table import Table

GROUP = 64  # rank bits per group, each group with the count of block starts before it
RUN_LENGTH_BITS = 6
RUN_SENDS_BITS = 11
RANK_HEADER = struct.Struct("<IIQ")  # base address, groups, reserved
RANK_GROUP = struct.Struct("<QII")  # bits, starts before, reserved
RUN_RECORD = struct.Struct("<I")  # length in bits 5:0, sends in bits 16:6


class TableError(Exception):
    pass


# The tables
# \___________


class Rank:
    """Block starts by instruction, from base: an address's entry is the number of starts before it."""

    def __init__(self, base: int, size: int, bits: list[int], counts: list[int]) -> None:
        self.base = base
        self.size = size  # instructions covered
        self.bits = bits
        self.counts = counts

    @staticmethod
    def from_entries(entries: list[Entry]) -> Rank:
        if any(a.address >= b.address for a, b in pairwise(entries)):
            msg = "the entries are not sorted by address"
            raise TableError(msg)
        base = entries[0].address if entries else 0
        size = (max((entry.end for entry in entries), default=base) - base) // INSTRUCTION_SIZE
        bits = [0] * -(-size // GROUP)
        for entry in entries:
            i = (entry.address - base) // INSTRUCTION_SIZE
            bits[i // GROUP] |= 1 << (i % GROUP)
        counts, before = [], 0
        for word in bits:
            counts.append(before)
            before += word.bit_count()
        return Rank(base, size, bits, counts)

    def instruction(self, address: int) -> int | None:
        i, rest = divmod(address - self.base, INSTRUCTION_SIZE)
        return i if rest == 0 and 0 <= i < self.size else None

    def starts_before(self, i: int) -> int:
        group, bit = divmod(i, GROUP)
        return self.counts[group] + (self.bits[group] & ((1 << bit) - 1)).bit_count()

    def starts(self, i: int) -> bool:
        return bool(self.bits[i // GROUP] >> (i % GROUP) & 1)

    def lookup(self, address: int) -> int | None:
        """The entry starting at address."""
        i = self.instruction(address)
        return self.starts_before(i) if i is not None and self.starts(i) else None

    def containing(self, address: int) -> int | None:
        """The last entry starting at or before address (address may be past its end, up to the end
        of the last block: an exception there has run the whole block)."""
        i, rest = divmod(address - self.base, INSTRUCTION_SIZE)
        if rest or not 0 <= i <= self.size:
            return None
        if i == self.size:
            k = (self.counts[-1] + self.bits[-1].bit_count() if self.bits else 0) - 1
        else:
            k = self.starts_before(i) + self.starts(i) - 1
        return k if k >= 0 else None

    def encode(self) -> bytes:
        return RANK_HEADER.pack(self.base, len(self.bits), 0) + b"".join(
            RANK_GROUP.pack(word, count, 0) for word, count in zip(self.bits, self.counts, strict=True)
        )


@dataclass(frozen=True)
class Run:
    """An entry's run: the entries after it up to the next with a waypoint, and their sends."""

    length: int  # entries that follow it in the run, 0 if it has a waypoint
    sends: int  # the run's sends, its own included
    open: bool = False  # the table ends first, which the post-link step forbids


def runs(entries: list[Entry]) -> list[Run]:
    result: list[Run] = []
    after: Run | None = None
    for entry in reversed(entries):
        if entry.waypoint:
            after = Run(0, len(entry.sends))
        elif after is None:
            after = Run(0, len(entry.sends), open=True)
        else:
            after = Run(after.length + 1, after.sends + len(entry.sends), after.open)
        result.append(after)
    return result[::-1]


def encode_runs(records: list[Run]) -> bytes:
    out = bytearray()
    for k, run in enumerate(records):
        if run.open or run.length >= 1 << RUN_LENGTH_BITS or run.sends >= 1 << RUN_SENDS_BITS:
            msg = f"entry {k}: run of {run.length + 1} entries and {run.sends} sends does not fit a record"
            raise TableError(msg)
        out += RUN_RECORD.pack(run.length | run.sends << RUN_LENGTH_BITS)
    return bytes(out)


@dataclass
class Tables:
    """What the post-link step adds for the pipelined drain, next to the table it is made from (the
    drain reads the table itself only for a block an exception cuts)."""

    table: Table
    rank: Rank = field(init=False)
    runs: list[Run] = field(init=False)

    def __post_init__(self) -> None:
        self.rank = Rank.from_entries(self.table.entries)
        self.runs = runs(self.table.entries)

    def sizes(self) -> dict[str, int]:
        return {
            "entries": len(self.runs),
            "instructions": self.rank.size,
            "rank groups": len(self.rank.bits),
            "longest run": 1 + max((run.length for run in self.runs), default=0),
            "most sends in a run": max((run.sends for run in self.runs), default=0),
        }


# The walk
# \_________
