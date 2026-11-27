import pytest

from insight.annotations.binary import read_word_block
from insight.annotations.framing import Entry, FramingError
from insight.annotations.pairing import decode
from insight.dsl.locations import Reg
from insight.dsl.syntax import parse
from tests.annotation_words import Z, ld, reg, x

ENCODINGS = {
    "adrp x16, 0x400000": "f01f00f0",  # at 0x1000: the channel page
    "stp x0, x1, [x16]": "000600a9",
    "ldr x0, [x1]": "200040f9",
    "ret": "c0035fd6",
}
CODE = ("adrp x16, 0x400000", "stp x0, x1, [x16]", "ldr x0, [x1]", "ret")
WORDS = (reg(x(16), Z), ld(x(0), 0, 3))  # X16 <- Z, then X0 <- M[S0 .. +8]
# Each form's first instruction and first word: the send and the ret have no words.
PER_INSTRUCTION = ((0, 0), (1, 1), (2, 1), (3, 2))


def code(*instructions: str):
    return decode(bytes.fromhex("".join(ENCODINGS[each] for each in instructions)), 0x1000)


def entry(sends: tuple[int, ...] = (1, 1), words: tuple[int, ...] = WORDS) -> Entry:
    """The block's table entry; sends are its sends' instruction indices, the stp's twice."""
    return Entry(0x1000, 0x2000, len(CODE), sends, waypoint=True, words=len(words))


def test_sends_come_from_the_table():
    block = read_word_block(entry(), WORDS, PER_INSTRUCTION, code(*CODE))
    assert [(group.offset, group.count) for group in block.groups] == [(0, 1), (4, 1), (8, 1), (12, 1)]
    # The stp sends x1 first: its higher address reaches the channel first.
    assert block.groups[1].form.sends == (Reg(1), Reg(0))
    assert block.groups[1].send_at == (4, 4)
    assert block.groups[2].form.tags == parse("X0 <- M[S0 .. +8]").normalized().tags


def test_a_block_form():
    # One form for the four instructions, its sends all the block's.
    (group,) = read_word_block(entry(), WORDS, ((0, 0),), code(*CODE)).groups
    assert group.count == 4
    assert group.form.sends == (Reg(1), Reg(0))
    assert group.form.tags == parse("X16 <- 0\nX0 <- M[S0 .. +8]").normalized().tags


def test_word_errors_are_numbered_in_the_block():
    # An extension word of no defined sub-kind (7), in the second form (from the ldr on).
    words = (*WORDS, 0xFFFFFFFF)
    with pytest.raises(FramingError) as error:
        read_word_block(entry(words=words), words, ((0, 0), (2, 1)), code(*CODE))
    assert error.value.offset == 8
    assert error.value.message.startswith("word 2:")


@pytest.mark.parametrize(
    ("sends", "offset", "message"),
    [
        ((2,), 8, "ldr x0, [x1]: the block table lists 1 sends, it makes no send"),
        # An stp makes two sends: the table must list it twice.
        ((1,), 4, "stp x0, x1, [x16]: the block table lists 1 sends, it makes send X1, send X0"),
    ],
)
def test_the_table_lists_a_send_the_code_does_not_make(sends, offset, message):
    with pytest.raises(FramingError) as error:
        read_word_block(entry(sends), WORDS, PER_INSTRUCTION, code(*CODE))
    assert (error.value.offset, error.value.message) == (offset, message)
