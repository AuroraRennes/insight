from insight.annotations.compare import compare_blocks
from insight.annotations.framing import Block, Group
from insight.annotations.pairing import decode
from insight.dsl.syntax import parse

# mov x1, x0; mov x2, x1; mov x3, x2; ret
CODE = decode(bytes.fromhex("e10300aae20301aae30302aac0035fd6"), 0x1000)


def block(*groups: tuple[int, int, str]) -> Block:
    """A block of CODE from its groups: first instruction, instruction count, form."""
    return Block(0x1000, tuple(Group(4 * first, parse(form), count) for first, count, form in groups))


PER_INSTRUCTION = block((0, 1, "X1 <- X0"), (1, 1, "X2 <- X1"), (2, 1, "X3 <- X2"), (3, 1, ""))


def test_same_forms():
    assert compare_blocks(PER_INSTRUCTION, PER_INSTRUCTION, CODE) == ([], 4, 0)


def test_a_block_form_against_its_fallback():
    # The serializer's fallback: the binary build has a form per instruction where the text has one.
    text = block((0, 3, "X1 <- X0\nX2 <- X0\nX3 <- X0"), (3, 1, ""))
    assert compare_blocks(text, PER_INSTRUCTION, CODE) == ([], 2, 1)


def test_cut_differently_on_both_sides():
    text = block((0, 2, "X1 <- X0\nX2 <- X0"), (2, 2, "X3 <- X2"))
    binary = block((0, 1, "X1 <- X0"), (1, 2, "X2 <- X1\nX3 <- X1"), (3, 1, ""))
    # One span: no offset but the first starts a form on both sides.
    assert compare_blocks(text, binary, CODE) == ([], 1, 1)


def test_a_different_meaning():
    binary = block((0, 1, "X1 <- X0"), (1, 1, "X2 <- 0"), (2, 1, "X3 <- X2"), (3, 1, ""))
    issues, spans, composed = compare_blocks(PER_INSTRUCTION, binary, CODE)
    assert (spans, composed) == (4, 0)
    assert [(issue.offset, issue.message) for issue in issues] == [(4, "text X2 <- X1, binary X2 <- 0")]
    # Composed, the difference shows at the span's offset.
    text = block((0, 4, "X1 <- X0\nX2 <- X0\nX3 <- X0"))
    issues, _, _ = compare_blocks(text, binary, CODE)
    assert [(issue.offset, issue.message) for issue in issues] == [
        (0, "text X2 <- X0, binary X2 <- 0"),
        (0, "text X3 <- X0, binary X3 <- 0"),
    ]


def test_exclusions_are_text_only():
    # Words cannot say excl: the text's are set aside.
    text = block((0, 1, "X1 <- X0 excl X2"), (1, 1, "X2 <- X1"), (2, 1, "X3 <- X2"), (3, 1, ""))
    assert compare_blocks(text, PER_INSTRUCTION, CODE) == ([], 4, 0)
