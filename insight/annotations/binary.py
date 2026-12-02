"""Reading a binary build's block: each form's words run into its meaning, its sends from the table."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from insight.annotations.framing import INSTRUCTION_SIZE, Block, FramingError, Group, cut_forms
from insight.annotations.interpreter import run_words
from insight.annotations.sendcheck import send_shape, sends_text
from insight.annotations.words import WordError
from insight.dsl.errors import DslError
from insight.dsl.locations import Reg
from insight.dsl.transfer import Transfer

if TYPE_CHECKING:
    from collections.abc import Sequence

    from capstone import CsInsn

    from insight.annotations.framing import Entry


def table_sends(entry: Entry, insns: Sequence[CsInsn], first: int, count: int) -> tuple[Reg, ...]:
    """The registers the sends of instructions first to first + count send, in channel order. The
    words do not name them: each instruction the table lists (an stp twice) must be a send."""
    listed = Counter(index for index in entry.sends if first <= index < first + count)
    regs: list[Reg] = []
    for index in sorted(listed):
        insn = insns[index]
        shape = send_shape(insn)
        sent = shape[1] if shape else ()
        # As many sends as the table lists for it: one for a str, two for an stp.
        if len(sent) != listed[index]:
            text = f"{insn.mnemonic} {insn.op_str}"
            msg = f"{text}: the block table lists {listed[index]} sends, it makes {sends_text(sent)}"
            raise FramingError(msg, entry.address, INSTRUCTION_SIZE * index)
        regs += map(Reg, sent)
    return tuple(regs)


def read_word_block(
    entry: Entry, words: tuple[int, ...], starts: tuple[tuple[int, int], ...], insns: Sequence[CsInsn]
) -> Block:
    """The block's forms as groups, as read_block gives them for text: each form's words run over
    the block's sends, which come from the block table."""
    if len(insns) != entry.count:
        msg = f"{len(insns)} instructions for a block of {entry.count}"
        raise ValueError(msg)
    groups: list[Group] = []
    word = 0  # the form's first word in the block
    for first, count, form_words in cut_forms(entry, words, starts):
        offset = INSTRUCTION_SIZE * first
        try:
            # The words name values S<i> by their send in the block, not in the form.
            meaning = run_words(form_words, len(entry.sends))
        except WordError as error:
            # Numbered in the block, as the post-link step and the compiler's report number them.
            msg = f"word {word + error.index}: {error.message}"
            raise FramingError(msg, entry.address, offset) from error
        except DslError as error:
            raise FramingError(str(error), entry.address, offset) from error
        # The form's sends, as a text group lists them: each register with its instruction's offset.
        sends = table_sends(entry, insns, first, count)
        send_at = tuple(INSTRUCTION_SIZE * index for index in entry.sends if first <= index < first + count)
        form = Transfer(meaning.tags, meaning.values, meaning.opaque, sends)
        groups.append(Group(offset, form, count, send_at, form_words))
        word += len(form_words)
    return Block(entry.address, tuple(groups))
