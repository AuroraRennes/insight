"""The block table the drains walk, what both drains offer, and what QEMU ran by the table."""

from __future__ import annotations

import bisect
import struct
from collections import Counter
from typing import TYPE_CHECKING, Protocol

from insight.annotations.framing import (
    BLOCK_TABLE_SECTION,
    INDEX_RECORD,
    INDEX_SECTION,
    INSTRUCTION_SIZE,
    annotation_format,
    table_entries,
)
from insight.drain.events import OUTSIDE

if TYPE_CHECKING:
    from collections.abc import Iterable

    from elftools.elf.elffile import ELFFile

    from insight.annotations.framing import Entry
    from insight.drain.events import Event

SKIP_SECTION = ".hbngskip"
SKIP_RECORD = struct.Struct("<II")


class DrainError(Exception):
    pass


class Table:
    """The block table as the drain sees it: entries in address order, the index, the untracked ranges."""

    def __init__(
        self, entries: list[Entry], index: list[tuple[int, int]], skips: list[tuple[int, int]]
    ) -> None:
        self.entries = entries
        self.index_addresses = [address for address, _ in index]  # sorted
        self.index_entries = [k for _, k in index]
        self.skips = sorted(skips)

    @staticmethod
    def from_elf(elf: ELFFile) -> Table:
        table = elf.get_section_by_name(BLOCK_TABLE_SECTION)
        index = elf.get_section_by_name(INDEX_SECTION)
        if table is None or index is None:
            msg = f"no {BLOCK_TABLE_SECTION} or {INDEX_SECTION}: not a post-linked HBNG executable"
            raise DrainError(msg)
        annotation_format(elf)
        entries = table_entries(table.data())
        position = {offset: k for k, (offset, _) in enumerate(entries)}
        data = index.data()
        records = [INDEX_RECORD.unpack_from(data, i) for i in range(0, len(data), INDEX_RECORD.size)]
        skip = elf.get_section_by_name(SKIP_SECTION)
        skips = skip.data() if skip is not None else b""
        return Table(
            [entry for _, entry in entries],
            [(address, position[offset]) for address, offset in records],
            [SKIP_RECORD.unpack_from(skips, i) for i in range(0, len(skips), SKIP_RECORD.size)],
        )

    def lookup(self, address: int) -> int | None:
        """The entry starting at address, found through the index."""
        i = bisect.bisect_left(self.index_addresses, address)
        if i < len(self.index_addresses) and self.index_addresses[i] == address:
            return self.index_entries[i]
        return None

    def skipped(self, address: int) -> bool:
        i = bisect.bisect_right(self.skips, (address, OUTSIDE)) - 1
        return i >= 0 and self.skips[i][0] <= address < self.skips[i][1]


class Drain(Protocol):
    """What the sequential and the pipelined drains both offer: they take the same events and are
    checked the same way, by the blocks and sends their walk took."""

    reports: list[str]

    def feed(self, event: Event) -> None: ...

    def run(self, events: Iterable[Event]) -> None: ...

    def taken(self) -> tuple[list[int], list[int]]:
        """The blocks entered from their start and the sends taken, by address."""
        ...


def executed(table: Table, runs: Iterable[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """What the drain should find, from the addresses QEMU ran: each block started, each send."""
    starts = {entry.address for entry in table.entries}
    sends: Counter[int] = Counter()
    for entry in table.entries:
        for index in entry.sends:
            sends[entry.address + INSTRUCTION_SIZE * index] += 1
    visits: list[int] = []
    send_addresses: list[int] = []
    for pc, n in runs:
        for address in range(pc, pc + INSTRUCTION_SIZE * n, INSTRUCTION_SIZE):
            if address in starts:
                visits.append(address)
            if address in sends:
                send_addresses.extend([address] * sends[address])
    return visits, send_addresses
