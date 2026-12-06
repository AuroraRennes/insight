"""The pipelined drain's tables (the rank map and the run records) and its walk of them, an item per event."""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass, field
from itertools import pairwise
from typing import TYPE_CHECKING

from insight.annotations.framing import INSTRUCTION_SIZE
from insight.drain.events import OUTSIDE, Event, Kind

if TYPE_CHECKING:
    from collections.abc import Iterable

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


@dataclass(frozen=True)
class Item:
    """One event's blocks: entries first to last, and their sends."""

    first: int
    last: int
    sends: int
    start: int = 0  # the first entry's first instruction: not 0 after a return into a block
    resumed: bool = False  # the first entry was entered before: its start is not a new visit
    stop: int | None = None  # where an exception cut the last entry


@dataclass(frozen=True)
class Spot:
    """Where execution is: an entry and an instruction in it, or untracked code (entry None)."""

    entry: int | None
    offset: int = 0
    taken: int = 0  # the entry's sends already counted
    resumed: bool = False
    address: int = 0


@dataclass
class PipelinedDrain:
    """Walks each event from its start, one run record per atom, and gives an item per event; reads
    the table (the hardware's DDR4) only for a block an exception cuts."""

    tables: Tables
    where: Spot | None = None
    resume: tuple[int, Spot | None] | None = None
    interrupted: list[tuple[int, Spot | None]] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    reports: list[str] = field(default_factory=list)
    reads: Counter[str] = field(default_factory=Counter)  # rank, records, table (DDR4 reads)
    stats: Counter[str] = field(default_factory=Counter)

    @property
    def entries(self) -> list[Entry]:
        return self.tables.table.entries

    def report(self, message: str) -> None:
        self.reports.append(message)

    def record(self, k: int) -> Run:
        self.reads["records"] += 1
        return self.tables.runs[k]

    def entry(self, k: int) -> Entry:
        self.reads["table"] += 2  # its index record, then the entry
        return self.entries[k]

    def go(self, target: int) -> Spot | None:
        """A taken branch or a return from the kernel to target."""
        self.reads["rank"] += 1
        if target == OUTSIDE:
            self.report("a branch leaves the traced code")
            return None
        k = self.tables.rank.lookup(target)
        if k is not None:
            return Spot(k)
        if self.tables.table.skipped(target):
            return Spot(None, address=target)
        self.report(f"a branch to {target:#x}, neither the start of a block nor untracked code")
        return None

    def walk(self, atoms: str, target: int | None) -> None:
        """An event's atoms, the last one E to target when target is given."""
        first: Spot | None = None  # where the item starts
        first_entry = 0
        last = 0
        sends = 0
        for i, atom in enumerate(atoms):
            taken = target if i == len(atoms) - 1 else None
            spot = self.where
            if spot is None or spot.entry is None:
                self.stats["atoms untracked"] += 1
                if taken is not None:
                    self.where = self.go(taken)
                continue
            k = spot.entry
            run = self.record(k)
            if first is None:
                first, first_entry = spot, k
            sends += run.sends - spot.taken
            last = k + run.length
            if run.open:
                self.report(f"execution continues after the last entry, {self.entries[last].address:#x}")
                self.where = None
                break
            self.stats["blocks with an atom"] += 1
            if atom == "N":
                if last + 1 >= len(self.entries):
                    self.report(f"execution continues after the last entry, {self.entries[last].address:#x}")
                    self.where = None
                    break
                self.where = Spot(last + 1)
            elif taken is not None:
                self.where = self.go(taken)
            else:
                self.report(f"an E atom without a target after {self.entries[last].address:#x}")
                self.where = None
                break
        if first is not None:
            self.items.append(Item(first_entry, last, sends, first.offset, first.resumed))

    def exception(self, address: int) -> None:
        """Execution got to address, then left for the kernel."""
        spot = self.where
        saved: Spot | None = spot
        if spot is not None and spot.entry is None:
            saved = Spot(None, address=address)
        elif spot is not None and spot.entry is not None:
            saved = self.cut(spot, spot.entry, address)
        self.resume = (address, saved)
        self.where = None

    def cut(self, spot: Spot, k: int, address: int) -> Spot | None:
        """The item from spot to address, inside the run from k; where execution resumes."""
        self.reads["rank"] += 1
        j = self.tables.rank.containing(address)
        if j is not None and j > k:
            previous = self.entries[j - 1]
            if address == previous.end and not previous.waypoint:
                j -= 1  # the end of the block before, which the walk reaches first
        run = self.record(k)
        entry = self.entry(j) if j is not None else None
        low = None if entry is None else entry.address + INSTRUCTION_SIZE * (spot.offset if j == k else 0)
        if (
            j is None
            or entry is None
            or low is None
            or not k <= j <= k + run.length
            or not (low <= address < entry.end or (address == entry.end and not entry.waypoint))
        ):
            self.report(f"an exception at {address:#x}, outside the run from {self.entries[k].address:#x}")
            return None
        offset = (address - entry.address) // INSTRUCTION_SIZE
        before = sum(index < offset for index in entry.sends)
        sends = (run.sends - self.record(j).sends if j > k else 0) + before - spot.taken
        self.items.append(Item(k, j, sends, spot.offset, spot.resumed, offset))
        return Spot(j, offset, before, resumed=True)

    def find(self, address: int) -> Spot | None:
        self.reads["rank"] += 1
        k = self.tables.rank.lookup(address)
        if k is not None:
            return Spot(k)
        return Spot(None, address=address) if self.tables.table.skipped(address) else None

    def reenter(self, address: int) -> None:
        """Execution is at address without a traced branch: back from the kernel, or a sync."""
        if self.interrupted and self.interrupted[-1][0] == address:
            _, spot = self.interrupted.pop()
            self.where = spot if spot is not None else self.find(address)
            self.resume = None
            return
        if self.resume is not None:
            resume, spot = self.resume
            self.resume = None
            if resume == address:
                self.where = spot if spot is not None else self.find(address)
                return
            self.interrupted.append((resume, spot))
            self.stats["signals"] += 1
        self.where = self.go(address)

    def feed(self, event: Event) -> None:
        self.stats["events"] += 1
        if event.kind is Kind.BRANCH and event.count == 0:
            self.reenter(event.address)
        elif event.kind in {Kind.BRANCH, Kind.ATOMS}:
            self.walk(event.atom_string(), event.address if event.kind is Kind.BRANCH else None)
        elif event.kind is Kind.EXCEPTION:
            self.stats["exceptions"] += 1
            self.exception(event.address)
        else:
            self.stats[f"position lost ({event.kind.name})"] += 1
            self.where = None
            self.resume = None

    def run(self, events: Iterable[Event]) -> None:
        for event in events:
            self.feed(event)

    def taken(self) -> tuple[list[int], list[int]]:
        """The blocks entered from their start and the sends taken, by address."""
        # The sequential drain counts a block when a branch enters it, so the last target counts,
        # though no event walks it; a block entered but never walked (the position lost) is in no item.
        visits, sends = expand(self.entries, self.items)
        spot = self.where
        if spot is not None and spot.entry is not None and spot.offset == 0 and not spot.resumed:
            visits.append(self.entries[spot.entry].address)
        return visits, sends


def expand(entries: list[Entry], items: Iterable[Item]) -> tuple[list[int], list[int]]:
    """The blocks entered from their start and the sends taken, by address, that items stand for:
    what the back end would take from them, comparable with the sequential drain's visits and sends."""
    visits: list[int] = []
    sends: list[int] = []
    for item in items:
        for k in range(item.first, item.last + 1):
            entry = entries[k]
            low = item.start if k == item.first else 0
            high = item.stop if k == item.last and item.stop is not None else entry.count
            if low == 0 and not (k == item.first and item.resumed):
                visits.append(entry.address)
            sends += [
                entry.address + INSTRUCTION_SIZE * index for index in entry.sends if low <= index < high
            ]
    return visits, sends
