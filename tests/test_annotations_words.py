import pytest

from insight.annotations.words import (
    LOAD,
    STORE,
    Address,
    ControlWord,
    Field,
    MemoryWord,
    RegisterWord,
    ValueWord,
    WordError,
    decode,
)
from tests.annotation_words import SP, SPT, Z, control, ext, index, ld, mem, reg, st, t, v, value, x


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


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ([index(0)], "word 0: an extension word with no word before it"),
        ([reg(x(0), x(1)), index(0)], "word 1: a INDEX extension after a register word"),
        ([ld(x(0), 0, 3), ext(6, 0)], "word 1: a 6 extension after a load word"),
        ([reg(t(5), x(0))], "word 0: register field T5: only T0-T3 and SP's tag"),
        ([reg(Z, x(0))], "word 0: a write of Z"),
        ([reg(x(0), x(1)) | 1], "word 0: 0x0005f001: bits 10:0 are not 0"),
        ([control(2)], "word 0: control operation 2 is reserved"),
        ([ld(x(0), 32, 3)], "word 0: value code 32: held values are reserved"),
        ([ld(x(0), 0, 7)], "word 0: size 7: a length in an extension, not decoded yet"),
        ([mem(5, v(0), 0, 4)], "word 0: V load words are not decoded yet"),
    ],
)
def test_layout_errors(words, message):
    with pytest.raises(WordError) as error:
        decode(words)
    assert str(error.value) == message
