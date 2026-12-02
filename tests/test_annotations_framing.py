import struct
from typing import cast

import pytest
from elftools.elf.elffile import ELFFile

from insight.annotations.framing import (
    AnnotationFormat,
    Entry,
    FramingError,
    OldFormatError,
    annotation_format,
    block_table,
    block_texts,
    block_words,
    cut_forms,
    form_starts,
    read_block,
    table_issues,
)
from insight.dsl.locations import Reg
from tests.annotation_fixtures import fixture_blocks, fixture_files


def test_fixtures_exist():
    assert len(fixture_files()) == 20


@pytest.mark.parametrize("path", fixture_files(), ids=lambda path: path.stem)
def test_fixtures_frame(path):
    blocks = fixture_blocks(path)
    assert blocks
    for block in blocks.values():
        assert [group.offset for group in block.groups] == list(range(0, block.size, 4))


def test_groups_and_empty_groups():
    block = read_block("@0\nsend X0\n@4\nX0 <- M[<X0> .. +8]\n@8\nEND\n", 0x400)
    assert block.size == 12
    assert block.groups[0].form.sends == (Reg(0),)
    assert not block.groups[2].form.tags


def test_comments_and_blank_lines():
    block = read_block("@0   # str x0, [x18]\nsend X0\n\n@4   # ret\nEND\n", 0x400)
    assert len(block.groups) == 2


def test_old_format_is_rejected():
    with pytest.raises(OldFormatError, match=r"rebuild with hbng-23\.x"):
        read_block("X0 <- [<X0> + 8*Imm(0)]_64\nEND\n", 0x400)
    with pytest.raises(OldFormatError):
        read_block("END\n", 0x400)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("@4\nEND\n", "first group is @4"),
        ("@0\n@8\nEND\n", "@8 where @4 was expected"),
        ("@0\n@0\nEND\n", "group @0 after @0"),
        ("@0\nX0 <- 0\n", "no END"),
        ("@0\nEND\nX0 <- 0\n", "after END"),
        ("@0\nX0 <- [<X0> + Imm(0)]_64\nEND\n", r"block 0x400 @0: line 1"),
    ],
)
def test_framing_errors(text, message):
    with pytest.raises(FramingError, match=message):
        read_block(text, 0x400)


TABLE = bytes.fromhex(
    "00100000 00200000 0100 0000 0000 0000"  # one instruction, no send, no word, no waypoint
    "04100000 08200000 0280 0200 0000 0100 0100 0000"  # an stp send, ending in a waypoint
)


def test_block_table_and_texts():
    table = block_table(TABLE)
    assert table == [Entry(0x1000, 0x2000, 1, ()), Entry(0x1004, 0x2008, 2, (1, 1), waypoint=True)]
    annotations = b"@0\nEND\n\n@0\nEND\n"
    texts = block_texts(table, annotations, 0x2000)
    assert [(entry.address, text) for entry, text in texts] == [
        (0x1000, "@0\nEND\n\n"),
        (0x1004, "@0\nEND\n"),
    ]


def test_table_and_its_index():
    index = bytes.fromhex("00100000 00000000 04100000 10000000")
    assert table_issues(TABLE, index) == []
    assert table_issues(TABLE, None) == [(0, "no .hbngidx")]
    assert table_issues(TABLE, index[:8]) == [(0, ".hbngidx of 8 bytes for 2 entries")]
    wrong = bytes.fromhex("00100000 00000000 04100000 0c000000")
    assert table_issues(TABLE, wrong) == [
        (0x1004, ".hbngidx record 1 is (0x1004, 12), the entry at 16 is this block")
    ]
    unsorted = TABLE[16:] + TABLE[:16]
    assert table_issues(unsorted, None)[0] == (0x1000, "entry after 0x1004: not sorted, or overlapping")


class _Section:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def data(self) -> bytes:
        return self._data


class _Elf:
    def __init__(self, info: bytes | None) -> None:
        self.info = info

    def get_section_by_name(self, name: str) -> _Section | None:
        return _Section(self.info) if name == ".hbnginfo" and self.info is not None else None


def _elf(info: bytes | None) -> ELFFile:
    return cast("ELFFile", _Elf(info))


def test_format_version():
    assert annotation_format(_elf(b"\x02\x00\x00\x00")) is AnnotationFormat.TEXT
    assert annotation_format(_elf(b"\x02\x00\x01\x00")) is AnnotationFormat.BINARY
    with pytest.raises(ValueError, match=r"no \.hbnginfo: an old table"):
        annotation_format(_elf(None))
    with pytest.raises(ValueError, match="version 1, InSight reads version 2"):
        annotation_format(_elf(b"\x01\x00"))
    with pytest.raises(ValueError, match="annotation format 2"):
        annotation_format(_elf(b"\x02\x00\x02\x00"))


def test_entries_carry_their_word_count():
    data = struct.pack("<IIHHHH", 0x1000, 0x2000, 0x8003, 1, 7, 2) + struct.pack(
        "<IIHHH", 0x100C, 0x2000, 1, 0, 0
    )
    assert block_table(data + bytes(2)) == [
        Entry(0x1000, 0x2000, 3, (2,), waypoint=True, words=7),
        Entry(0x100C, 0x2000, 1, ()),
    ]


def test_words_in_a_text_build():
    with pytest.raises(FramingError, match="1 annotation words in a text build"):
        block_texts([Entry(0x1000, 0x2000, 1, (), words=1)], b"@0\nEND\n", 0x2000)


def test_block_words():
    annotations = struct.pack("<3I", 1, 2, 3)
    assert block_words(Entry(0x1000, 0x2004, 2, (), words=2), annotations, 0x2000) == (2, 3)
    with pytest.raises(FramingError, match="3 words at 0x2004"):
        block_words(Entry(0x1000, 0x2004, 2, (), words=3), annotations, 0x2000)
    with pytest.raises(FramingError, match="not 4-aligned"):
        block_words(Entry(0x1000, 0x2002, 2, (), words=1), annotations, 0x2000)


def test_form_starts():
    data = struct.pack("<IH4H", 0x1000, 2, 0, 0, 2, 3) + bytes(2) + struct.pack("<IH2H", 0x2000, 1, 0, 0)
    assert form_starts(data + bytes(2)) == {0x1000: ((0, 0), (2, 3)), 0x2000: ((0, 0),)}
    with pytest.raises(ValueError, match="past the section's end"):
        form_starts(data[:10])
    with pytest.raises(ValueError, match="two records for the block at 0x1000"):
        form_starts(data[:16] * 2)


def test_cut_forms():
    entry = Entry(0x1000, 0, 4, (), words=5)
    words = (10, 11, 12, 13, 14)
    assert cut_forms(entry, words, ((0, 0), (1, 0), (3, 4))) == [
        (0, 1, ()),
        (1, 2, (10, 11, 12, 13)),
        (3, 1, (14,)),
    ]
    with pytest.raises(FramingError, match="not at instruction 0 and word 0"):
        cut_forms(entry, words, ((0, 1),))
    with pytest.raises(FramingError, match=r"\(1, 2\) then \(1, 3\)"):
        cut_forms(entry, words, ((0, 0), (1, 2), (1, 3)))
    with pytest.raises(FramingError, match=r"\(1, 3\) then \(2, 2\)"):
        cut_forms(entry, words, ((0, 0), (1, 3), (2, 2)))
    with pytest.raises(FramingError, match=r"\(5, 5\) then \(4, 5\)"):
        cut_forms(entry, words, ((0, 0), (5, 5)))


def test_old_block_table():
    # Two 16-byte entries: the second's address read as an instruction count.
    with pytest.raises(ValueError, match="an old table"):
        block_table(bytes.fromhex("0010400000000000 0020400000000000 0410400000000000 0820400000000000"))


def test_block_text_outside_the_section():
    with pytest.raises(FramingError, match="outside"):
        block_texts([Entry(0x1000, 0x3000, 1, ())], b"@0\nEND\n", 0x2000)


def test_block_forms_cover_their_instructions():
    block = read_block("@0\nsend X1\n@12\nEND\n", 0x400, Entry(0x400, 0, 4, (2,)))
    groups = [(group.offset, group.count, group.send_at) for group in block.groups]
    assert groups == [(0, 3, (8,)), (12, 1, ())]
    assert block.size == 16
    assert block.block_forms


def test_sends_must_agree_with_the_block_table():
    with pytest.raises(FramingError, match="1 send lines, the block table lists 0 sends here"):
        read_block("@0\nsend X0\n@4\nEND\n", 0x400, Entry(0x400, 0, 2, (1,)))
