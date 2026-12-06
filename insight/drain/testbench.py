"""The drain's inputs and the walk it should make, as hex files for the RTL testbench."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from insight.annotations.framing import ENTRY_ALIGN, WAYPOINT_BIT
from insight.drain.pipelined import RUN_RECORD, PipelinedDrain, Tables, encode_runs
from insight.drain.sequential import SequentialDrain

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from insight.annotations.framing import Entry
    from insight.drain.events import Event
    from insight.drain.pipelined import Item
    from insight.drain.table import Table

INDEX_ALIGN = 8
NO_STOP = 0x7FFF  # an item's stop field when no exception cut it


def encode_item(item: Item) -> int:
    """An item as 128 bits: first entry, last entry, sends, then the resumed bit (31), the stop (30:16,
    NO_STOP for none) and the start (14:0)."""
    stop = NO_STOP if item.stop is None else item.stop
    flags = (item.resumed << 31) | (stop << 16) | item.start
    return item.first << 96 | item.last << 64 | item.sends << 32 | flags


def encode_entry(entry: Entry) -> bytes:
    data = struct.pack(
        f"<IIHHH{len(entry.sends)}H",
        entry.address,
        entry.annotation,
        entry.count | (WAYPOINT_BIT if entry.waypoint else 0),
        len(entry.sends),
        entry.words,
        *entry.sends,
    )
    return data + bytes(-len(data) % ENTRY_ALIGN)


def image(table: Table) -> tuple[bytes, int, int]:
    """The table then its index, as the loader lays them out: the bytes, the table's size and the
    index's offset."""
    offsets, entries = [], b""
    for entry in table.entries:
        if list(entry.sends) != sorted(entry.sends):
            msg = f"the sends of the block at {entry.address:#x} are not in instruction order"
            raise ValueError(msg)
        offsets.append(len(entries))
        entries += encode_entry(entry)
    index_base = len(entries) + (-len(entries) % INDEX_ALIGN)
    index = b"".join(
        struct.pack("<II", address, offsets[k])
        for address, k in zip(table.index_addresses, table.index_entries, strict=True)
    )
    return entries + bytes(index_base - len(entries)) + index, len(entries), index_base


def write(prefix: Path, table: Table, events: Iterable[Event]) -> SequentialDrain:
    """Writes <prefix>.<name>.hex for each input and expected output, and returns the model's walk."""
    events = list(events)
    data, table_size, index_base = image(table)
    drain = SequentialDrain(table)
    drain.run(events)

    def lines(name: str, values: Iterable[int], digits: int = 8) -> None:
        path = prefix.with_name(f"{prefix.name}.{name}.hex")
        path.write_text("".join(f"{value:0{digits}x}\n" for value in values))

    skips = [address for skip in table.skips for address in skip]
    # The table's size, the index's offset and record count, the untracked ranges and each one's bounds.
    lines("config", [table_size, index_base, len(table.index_addresses), len(table.skips), *skips])
    # The image, one 32-bit word per line.
    lines("mem", (struct.unpack_from("<I", data, i)[0] for i in range(0, len(data), 4)))
    lines("events", (event.encode() for event in events), 16)
    # The address of each block entered, of each send taken.
    lines("visits", drain.visits)
    lines("sends", drain.sends)
    # The model's reports, lookups, signals and untracked atoms.
    stats = drain.stats
    lines("expect", [len(drain.reports), stats["lookups"], stats["signals"], stats["atoms untracked"]])

    tables = Tables(table)
    walk = PipelinedDrain(tables)
    walk.run(events)
    rank = tables.rank
    records = encode_runs(tables.runs)
    # For the pipelined drain: the rank's base, instructions and groups, the entries, its items and reports.
    lines(
        "pipe", [rank.base, rank.size, len(rank.bits), len(tables.runs), len(walk.items), len(walk.reports)]
    )
    # Each rank group's 64 bits, and its block starts before it.
    lines("rank", rank.bits, 16)
    lines("counts", rank.counts)
    # Each entry's run record, and each item as 128 bits.
    lines("runs", (RUN_RECORD.unpack_from(records, i)[0] for i in range(0, len(records), RUN_RECORD.size)))
    lines("items", (encode_item(item) for item in walk.items), 32)
    return drain
