import struct

import pytest

from insight.annotations.framing import Entry
from insight.drain.events import OUTSIDE, Event, Kind
from insight.drain.pipelined import (
    RANK_HEADER,
    Item,
    PipelinedDrain,
    Rank,
    Run,
    TableError,
    Tables,
    encode_runs,
    runs,
)
from insight.drain.sequential import SequentialDrain
from tests.test_drain_sequential import CALL, ENTRIES, LOOP, NORETURN, STOP, SYSCALL, F, G, at, branch, table

# The tables


def test_the_rank_numbers_the_block_starts():
    rank = Rank.from_entries(ENTRIES)
    assert [rank.lookup(entry.address) for entry in ENTRIES] == list(range(len(ENTRIES)))
    assert rank.lookup(LOOP + 4) is None
    assert rank.lookup(F - 4) is None  # before the tracked range
    assert rank.lookup(STOP + 4) is None  # after it
    assert rank.containing(LOOP + 8) == 1
    assert rank.containing(F - 4) is None
    assert rank.containing(STOP + 4) == 5  # the end of the last block
    assert rank.containing(STOP + 8) is None


def test_the_rank_counts_across_groups():
    starts = [0, 63, 64, 130, 200]
    entries = [Entry(0x1000 + 4 * i, 0, 1, (), waypoint=True) for i in starts]
    rank = Rank.from_entries(entries)
    assert len(rank.bits) == 4
    assert rank.counts == [0, 2, 3, 4]
    assert [rank.lookup(entry.address) for entry in entries] == [0, 1, 2, 3, 4]
    assert rank.containing(0x1000 + 4 * 150) == 3


def test_the_rank_needs_sorted_entries():
    with pytest.raises(TableError, match="not sorted"):
        Rank.from_entries([ENTRIES[1], ENTRIES[0]])


def test_the_rank_encoding():
    rank = Rank.from_entries(ENTRIES)
    data = rank.encode()
    assert RANK_HEADER.unpack_from(data) == (F, 1, 0)
    assert struct.unpack_from("<QII", data, RANK_HEADER.size) == (rank.bits[0], 0, 0)


def test_runs_go_up_to_the_next_waypoint():
    assert runs(ENTRIES) == [Run(1, 0), Run(0, 0), Run(0, 1), Run(0, 0), Run(0, 0), Run(0, 0)]
    assert runs(SYSCALL) == [Run(1, 2), Run(0, 0), Run(0, 0)]
    assert runs([Entry(0x1000, 0, 1, (0,))]) == [Run(0, 1, open=True)]


def test_the_run_records_encoding():
    assert encode_runs([Run(1, 2), Run(0, 0)]) == struct.pack("<II", 1 | 2 << 6, 0)
    with pytest.raises(TableError, match="does not fit"):
        encode_runs([Run(64, 0)])
    with pytest.raises(TableError, match="does not fit"):
        encode_runs([Run(0, 1, open=True)])


# The walk, against the sequential drain's

SIGNAL = [*SYSCALL, Entry(0x3000, 0, 2, (1,), waypoint=True)]
CASES = {
    "the example program": (
        ENTRIES,
        [
            at(0x10000),
            branch("E", F),
            *[branch("E", LOOP)] * 9,
            branch("NE", G),
            branch("E", NORETURN),
            *[branch("E", STOP)] * 2,
        ],
    ),
    "an exception splits a block": (
        SYSCALL,
        [at(0x1000), Event(Kind.EXCEPTION, 2, 0, 0x1008), at(0x1008), branch("E", 0x2000)],
    ),
    "an exception at a block's end": (
        SYSCALL,
        [at(0x1000), Event(Kind.EXCEPTION, 2, 0, 0x1010), at(0x1010), branch("E", 0x2000)],
    ),
    "an exception at a block's start": (
        SYSCALL,
        [at(0x1000), Event(Kind.EXCEPTION, 2, 0, 0x1000), at(0x1000), branch("E", 0x2000)],
    ),
    "a signal handler": (
        SIGNAL,
        [
            at(0x1000),
            Event(Kind.EXCEPTION, 2, 0, 0x1008),
            at(0x3000),  # the handler, not where the syscall returns
            branch("E", 0x4000),  # its ret, to the untracked restorer
            Event(Kind.EXCEPTION, 2, 0, 0x4008),  # rt_sigreturn
            at(0x1008),
            branch("E", 0x2000),
        ],
    ),
    "an overflow": (ENTRIES, [at(F), Event(Kind.OVERFLOW), branch("NNE", LOOP), branch("E", G)]),  # f lost
    "a branch into a block": (ENTRIES, [at(F), branch("E", LOOP + 4)]),
    "a branch out of the code": (ENTRIES, [at(F), branch("E", OUTSIDE)]),
    "an exception past a waypoint": (ENTRIES, [at(F), Event(Kind.EXCEPTION, 2, 0, CALL)]),
    "running off the table": (ENTRIES, [at(STOP), Event.atoms(["N"])]),
    "an exception at the end of the last block": (
        [Entry(0x1000, 0, 4, (1,))],
        [at(0x1000), Event(Kind.EXCEPTION, 2, 0, 0x1010)],
    ),
}


# Blocks the sequential drain counts when it enters them that no item covers, since no event walks them: the
# position is lost after f; the exception is reported after walking f and loop.
UNWALKED = {"an overflow": [F], "an exception past a waypoint": [F, LOOP]}


@pytest.mark.parametrize("name", CASES)
def test_the_walk_takes_what_drain_takes(name):
    entries, events = CASES[name]
    skips = [(0x4000, 0x4008)] if entries is SIGNAL else [(0x10000, 0x10008)]
    drain = SequentialDrain(table(entries, skips))
    drain.run(events)
    pipe = PipelinedDrain(Tables(table(entries, skips)))
    pipe.run(events)
    visits, sends = drain.taken()
    visits = list(visits)
    for address in UNWALKED.get(name, []):
        visits.remove(address)
    assert pipe.taken() == (visits, sends)
    assert len(pipe.reports) == len(drain.reports)
    assert sum(item.sends for item in pipe.items) == len(sends)


def test_an_event_is_one_range_of_entries():
    pipe = PipelinedDrain(Tables(table()))
    pipe.run([at(F), branch("E", LOOP), branch("NE", G)])
    assert pipe.items == [Item(0, 1, 0), Item(1, 2, 1)]  # f runs into loop; loop, then call
    assert pipe.reads == {"rank": 3, "records": 3}


def test_an_exception_cuts_the_item_and_the_return_resumes_it():
    pipe = PipelinedDrain(Tables(table(SYSCALL)))
    pipe.run([at(0x1000), Event(Kind.EXCEPTION, 2, 0, 0x1008), at(0x1008), branch("E", 0x2000)])
    assert pipe.items == [Item(0, 0, 1, stop=2), Item(0, 1, 1, start=2, resumed=True)]
    assert pipe.reads["table"] == 2  # the cut block's index record and entry
