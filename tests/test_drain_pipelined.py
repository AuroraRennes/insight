import struct

import pytest

from insight.annotations.framing import Entry
from insight.drain.pipelined import (
    RANK_HEADER,
    Rank,
    Run,
    TableError,
    encode_runs,
    runs,
)
from tests.test_drain_sequential import ENTRIES, LOOP, STOP, SYSCALL, F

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
