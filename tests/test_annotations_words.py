import pytest

from insight.annotations.words import (
    LOAD,
    STORE,
    Address,
    ControlWord,
    Field,
    GroupWord,
    Index,
    MemoryWord,
    RegisterWord,
    ValueWord,
    WordError,
    decode,
    profile,
)
from tests.annotation_words import (
    SP,
    SPT,
    VZ,
    Z,
    control,
    ext,
    group,
    index,
    lane,
    ld,
    lo12,
    mem,
    move,
    reg,
    st,
    t,
    tox,
    v,
    value,
    vt,
    x,
)


def test_typed_words():
    assert decode([reg(x(0), SPT), value("FP", SP, -16), control(1)]) == [
        RegisterWord(0, Field(0, t=False), Field(31, t=True), Field(31, t=False)),
        ValueWord(1, "FP", Address(61, -16)),
        ControlWord(2, 1),
    ]


def test_memory_words():
    assert decode([st(x(1), 0, 2, 8), ld(t(0), SP, 3, -4096, acc=1)]) == [
        MemoryWord(0, STORE, Field(1, t=False), False, Address(0, 8), 4),
        MemoryWord(1, LOAD, Field(0, t=True), True, Address(61, -4096), 8),
    ]


def test_extension_words_belong_to_the_word_before():
    words = [st(x(1), 0, 7), ext(3, 3), ld(t(0), 1, 3, 0), index(0, extend=2, shift=3, neg=1), lo12(5, 3)]
    assert decode(words) == [
        MemoryWord(0, STORE, Field(1, t=False), False, Address(0, 0), 3),
        MemoryWord(
            2, LOAD, Field(0, t=True), False, Address(1, 0, (Index(0, 2, 3, negate=True),), lo12=40), 8
        ),
    ]


def test_long_offsets():
    [word] = decode([ld(x(0), 0, 3), ext(2, (-1) & 0x3FFFFFF), ext(2, 0x10)])
    assert isinstance(word, MemoryWord)
    assert word.address.offset == -(1 << 26) + 0x10


def test_a_widening_group():
    [word] = decode([group(v(0), v(1), VZ, 3, 1), lane(8, 4, 0, log2gin=0)])
    assert word == GroupWord(0, Field(0, t=False), Field(1, t=False), Field(31, t=True), 8, 2, 1, (8, 4, 0))


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ([index(0)], "word 0: an extension word with no word before it"),
        ([reg(x(0), x(1)), index(0)], "word 1: a INDEX extension after a register word"),
        ([control(0), index(0)], "word 1: a INDEX extension after a control word"),
        ([ld(x(0), 0, 3), ext(4, 0)], "word 1: a LANE extension after a load word"),
        ([ld(x(0), 0, 3), lo12(1), lo12(2)], "word 2: a second LO12 extension"),
        ([ld(x(0), 0, 3), ext(6, 0)], "word 1: a 6 extension after a load word"),
        ([reg(t(5), x(0))], "word 0: register field T5: only T0-T3 and SP's tag"),
        ([reg(Z, x(0))], "word 0: a write of Z"),
        ([reg(x(0), x(1)) | 1], "word 0: 0x0005f001: bits 10:0 are not 0"),
        ([control(2)], "word 0: control operation 2 is reserved"),
        ([ld(x(0), 32, 3)], "word 0: value code 32: held values are reserved"),
        ([ld(x(0), 0, 7)], "word 0: size 7 without a LENGTH extension, or a length of 0"),
        ([ld(x(0), 0, 3), ext(3, 3)], "word 0: a LENGTH extension with size 3"),
        ([ld(x(0), 0, 3, 8), ext(2, 1)], "word 0: an OFFSET extension with a nonzero offset field"),
        ([ld(x(0), 0, 3), index(63)], "word 0: INDEX payload 0x3f00000: invalid"),
        ([mem(5, v(0), 0, 5)], "word 0: V access of size 5"),
        ([mem(5, v(0), 0, 4), lane(4)], "word 0: V bytes 4 to 19"),
        ([mem(5, v(0), 0, 0), lane(0, 1)], "word 0: LANE payload 0x43800 on a V access: only the start byte"),
        ([mem(5, t(4), 0, 0)], "word 0: register field VT4: only VT0-VT3 and VZ"),
        ([move(VZ, v(0), 0, 0, 1)], "word 0: a write of VZ"),
        ([move(v(0), v(1), 12, 0, 8)], "word 0: V bytes 12 to 19"),
        ([group(v(0), v(1), v(2), 1, 2)], "word 0: groups of 4 bytes over 2"),
    ],
)
def test_layout_errors(words, message):
    with pytest.raises(WordError) as error:
        decode(words)
    assert str(error.value) == message


def test_profile():
    words = [
        reg(t(0), x(1)),  # T0 <- X1
        ld(t(1), 0, 3),  # T1 <- M[S0 + (S0 << 3) .. +8]
        index(0, shift=3),
        reg(x(2), t(0), t(1)),
        st(x(2), SP, 3, -8),
        move(vt(0), v(1), 0, 0, 16),  # VT0 <- V1
        tox(x(3), vt(0), SPT, 0, 8),  # X3 <- VT0[0:8] | SP's tag, not a temporary
    ]
    found = profile(words)
    assert found.kinds == {"register": 2, "load": 1, "store": 1, "vector": 2}
    assert found.extensions == {"INDEX": 1}
    assert (found.x_temporaries, found.v_temporaries) == (2, 1)
