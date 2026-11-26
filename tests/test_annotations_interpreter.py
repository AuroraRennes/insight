import pytest

from insight.annotations.framing import Entry, cut_forms
from insight.annotations.interpreter import run_words
from insight.annotations.words import WordError
from insight.dsl.errors import AliasUndecidedError
from insight.dsl.locations import Loc, Mem, Reg
from insight.dsl.syntax import parse
from insight.dsl.terms import Term
from insight.dsl.transfer import Dep, Opaque, Transfer
from tests.annotation_words import (
    NONE,
    SP,
    SPT,
    VZ,
    Z,
    control,
    ext,
    fromx,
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


def meaning(words: list[int], sends: int = 2) -> Transfer:
    return run_words(words, sends)


def same(words: list[int], text: str, sends: int = 2) -> None:
    decoded = meaning(words, sends)
    assert decoded.same_meaning(parse(text)), f"{decoded}\n!=\n{text}"


# A block's forms
# \________________


def test_the_frame_of_init():
    # stp x29, x30, [sp, #-16]!; mov x29, sp; ldp x29, x30, [sp], #16; mov x16, 0; str x29, [x16]
    # (the send); ret, one instruction per form.
    words = (
        st(x(29), SP, 3, -16),
        st(x(30), SP, 3, -8),
        value("SP", SP, -16),
        reg(x(29), SPT),
        value("FP", SP),
        ld(x(29), SP, 3),
        ld(x(30), SP, 3, 8),
        value("SP", SP, 16),
        reg(x(16), Z),
        value("FP", 0),
    )
    starts = ((0, 0), (1, 3), (2, 5), (3, 8), (4, 9), (5, 10))
    texts = [
        "M[<SP> - 16 .. +8] <- FP\nM[<SP> - 8 .. +8] <- LR\n<SP> <- <SP> - 16",
        "FP <- SP\n<FP> <- <SP>",
        "FP <- M[<SP> .. +8]\nLR <- M[<SP> + 8 .. +8]\n<SP> <- <SP> + 16",
        "X16 <- 0",
        "<FP> <- S0",
        "",
    ]
    forms = cut_forms(Entry(0x1000, 0, 6, (4,), waypoint=True, words=10), words, starts)
    assert [(first, count) for first, count, _ in forms] == [(k, 1) for k in range(6)]
    for (_, _, form), text in zip(forms, texts, strict=True):
        same(list(form), text, sends=1)


def test_a_swap_through_a_temporary():
    same([reg(t(0), x(0)), reg(x(0), x(1)), reg(x(1), t(0))], "X0 <- X1\nX1 <- X0")


def test_a_chain_of_three_sources():
    same([reg(x(0), x(1), x(2)), reg(x(0), x(0), x(3))], "X0 <- X1 | X2 | X3")


def test_reads_see_earlier_writes():
    same([st(x(1), 0, 3), ld(x(2), 0, 3)], "M[S0 .. +8] <- X1\nX2 <- X1")
    same([reg(x(0), x(1)), st(x(0), 0, 2, 8)], "X0 <- X1\nM[S0 + 8 .. +4] <- X1")


def test_or_in():
    same([ld(x(0), 1, 0, 4, acc=1)], "X0 <- X0 | M[S1 + 4]")
    s0 = Term.sym("S0")
    stored: dict[Loc, Dep] = {Mem(s0 + i): Dep(frozenset({Mem(s0 + i), Reg(1)})) for i in range(2)}
    assert meaning([st(x(1), 0, 1, acc=1)]).same_meaning(Transfer(stored))


def test_value_words_run_last_over_the_same_sp():
    same([st(x(0), SP, 3, -8), value("SP", SP, -16)], "M[<SP> - 8 .. +8] <- X0\n<SP> <- <SP> - 16")
    # A word after a value word sees the new value.
    same([value("SP", SP, -16), st(x(0), SP, 3)], "M[<SP> - 16 .. +8] <- X0\n<SP> <- <SP> - 16")


# Addresses
# \__________


def test_index_terms():
    same([ld(x(0), 0, 3), index(1, extend=1, shift=3)], "X0 <- M[S0 + ext(S1, uxtw, 3) .. +8]")
    same([ld(x(0), 0, 3), index(1, shift=2, neg=1)], "X0 <- M[S0 - 4*S1 .. +8]")
    same([ld(x(0), NONE, 3), index(0, extend=2), index(1)], "X0 <- M[ext(S0, sxtw, 0) + S1 .. +8]")
    same([value("SP", SP), index(0, neg=1)], "<SP> <- <SP> - S0")


def test_lo12_is_the_linked_field_scaled():
    same([ld(x(0), 0, 3), lo12(0x123)], "X0 <- M[S0 + 0x123 .. +8]")
    same([ld(x(0), 0, 3), lo12(5, log2scale=3)], "X0 <- M[S0 + 40 .. +8]")


def test_offsets():
    same([ld(x(0), 0, 3, -4096)], "X0 <- M[S0 - 4096 .. +8]")
    same([ld(x(0), 0, 3), ext(2, (-5000) & 0x3FFFFFF)], "X0 <- M[S0 - 5000 .. +8]")
    same([ld(x(0), NONE, 3), ext(2, 1), ext(2, 0x10)], "X0 <- M[67108880 .. +8]")


def test_align_and_length():
    same([value("SP", 0), ext(5, 6)], "<SP> <- (S0 & -64)")
    same([st(x(1), 0, 7), ext(3, 3)], "M[S0 .. +3] <- X1")


# V registers
# \____________


def test_v_loads_and_stores_byte_for_byte():
    same([mem(5, v(0), 0, 2), lane(4)], "V0[4:7] <- M[S0 .. +4] per 1")
    same([mem(6, v(1), SP, 1, 16)], "M[<SP> + 16 .. +2] <- V1[0:1] per 1")
    same([mem(5, v(2), 0, 7), ext(3, 3)], "V2[0:2] <- M[S0 .. +3] per 1")


def test_v_register_operations():
    same([group(v(0), v(1), v(2), 3, 2, clear=1)], "V0[0:7] <- V1[0:7] | V2[0:7] per 4\nV0[8:15] <- 0")
    same([group(v(0), v(1), VZ, 3, 1), lane(0, log2gin=0)], "V0[0:7] <- V1[0:3] per 1:2")
    same([group(v(0), v(1), VZ, 2, 0), lane(8, 4)], "V0[8:11] <- V1[4:7] per 1")
    same([move(v(0), v(1), 2, 8, 2)], "V0[2:3] <- V1[8:9] per 1")
    same([move(v(3), VZ, 0, 0, 16)], "V3[0:15] <- 0")
    same([fromx(v(0), x(1), x(2), 0, 4)], "V0[0:3] <- X1 | X2")
    same([tox(x(0), v(1), x(2), 0, 8)], "X0 <- V1[0:7] | X2")


def test_v_temporaries():
    same(
        [move(vt(0), v(0), 0, 0, 16), move(v(0), v(1), 0, 0, 16), move(v(1), vt(0), 0, 0, 16)],
        "V0[0:15] <- V1[0:15] per 1\nV1[0:15] <- V0[0:15] per 1",
    )


# Control
# \________


def test_control_words():
    assert meaning([control(0)]).opaque == (Opaque("svc"),)
    assert meaning([reg(x(0), Z), control(1)]).opaque == (Opaque("unsupported"),)


# Errors
# \_______


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ([reg(x(0), t(1))], "word 0: T1 read before it is written"),
        ([move(v(0), vt(2), 0, 3, 1)], "word 0: VT2[3] read before it is written"),
        ([ld(x(0), 2, 3)], "word 0: S2 in a block of 2 sends"),
        ([ld(x(0), 0, 3), index(3)], "word 0: S3 in a block of 2 sends"),
    ],
)
def test_run_errors(words, message):
    with pytest.raises(WordError) as error:
        meaning(words)
    assert str(error.value) == message


def test_undecided_aliasing():
    with pytest.raises(AliasUndecidedError):
        meaning([st(x(0), 0, 3), ld(x(1), 1, 3)])
