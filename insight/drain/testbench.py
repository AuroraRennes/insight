"""The drain's inputs and the walk it should make, as hex files for the RTL testbench."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from insight.annotations.framing import ENTRY_ALIGN, WAYPOINT_BIT
from insight.drain.sequential import SequentialDrain

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from insight.annotations.framing import Entry
    from insight.drain.events import Event
    from insight.drain.table import Table

INDEX_ALIGN = 8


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
    """Writes <prefix>.<name>.hex for each input and expected output, and returns the model's walk.

    - config: the table's size, the index's offset and record count, the number of untracked
      ranges, then each range's start and end;
    - mem: the image, one 32-bit word per line;
    - events: one 64-bit event per line;
    - visits, sends: the address of each block entered, of each send taken;
    - expect: the model's reports, lookups, signals and untracked atoms."""
    events = list(events)
    data, table_size, index_base = image(table)
    drain = SequentialDrain(table)
    drain.run(events)

    def lines(name: str, values: Iterable[int], digits: int = 8) -> None:
        path = prefix.with_name(f"{prefix.name}.{name}.hex")
        path.write_text("".join(f"{value:0{digits}x}\n" for value in values))

    skips = [address for skip in table.skips for address in skip]
    lines("config", [table_size, index_base, len(table.index_addresses), len(table.skips), *skips])
    lines("mem", (struct.unpack_from("<I", data, i)[0] for i in range(0, len(data), 4)))
    lines("events", (event.encode() for event in events), 16)
    lines("visits", drain.visits)
    lines("sends", drain.sends)
    stats = drain.stats
    lines("expect", [len(drain.reports), stats["lookups"], stats["signals"], stats["atoms untracked"]])
    return drain
