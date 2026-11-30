"""Comparing a text and a binary build of the same program, form by form."""

from __future__ import annotations

from typing import TYPE_CHECKING

from insight.annotations.against_r import differences, encoded_offsets, without_excl
from insight.annotations.check import Issue
from insight.annotations.framing import INSTRUCTION_SIZE
from insight.annotations.pairing import pair_sends, register_writes
from insight.dsl.errors import DslError
from insight.dsl.transfer import Transfer, compose

if TYPE_CHECKING:
    from collections.abc import Sequence

    from capstone import CsInsn

    from insight.annotations.framing import Block, Group

NAMES = ("text", "binary")


def compare_blocks(text: Block, binary: Block, insns: Sequence[CsInsn]) -> tuple[list[Issue], int, int]:
    """The issues of one block, the spans compared and how many of them were composed."""
    writes = [register_writes(insn) for insn in insns]
    # Both sides name the values the sends carry S<i>, and read LO12 from the instructions.
    sides = []
    for block in (text, binary):
        forms = pair_sends(block, writes, strict=False).forms
        resolved = []
        for group, form in zip(block.groups, forms, strict=True):
            first = group.offset // INSTRUCTION_SIZE
            resolved.append((group, form.subst(encoded_offsets(insns, range(first, first + group.count)))))
        sides.append(resolved)
    issues: list[Issue] = []
    spans = composed = 0
    for offset, text_forms, binary_forms in common_spans(*sides):
        spans += 1
        if len(text_forms) == len(binary_forms) == 1:
            found = form_differences(without_excl(text_forms[0]), binary_forms[0])
        else:
            composed += 1
            try:
                found = composed_differences(text_forms, binary_forms)
            except DslError as error:
                found = [f"cannot compose: {error}"]
        issues += [Issue(text.address, offset, message) for message in found]
    return issues, spans, composed


def common_spans(
    text: Sequence[tuple[Group, Transfer]], binary: Sequence[tuple[Group, Transfer]]
) -> list[tuple[int, list[Transfer], list[Transfer]]]:
    """The stretches between the offsets where both builds start a form, each with its offset and
    the forms of each side that cover it."""
    starts = sorted({group.offset for group, _ in text} & {group.offset for group, _ in binary})
    covered: dict[int, tuple[list[Transfer], list[Transfer]]] = {offset: ([], []) for offset in starts}
    for side, groups in enumerate((text, binary)):
        span = starts[0]
        for group, form in groups:
            # Both builds start a block's first form at its first instruction.
            span = group.offset if group.offset in covered else span
            covered[span][side].append(form)
    return [(offset, *covered[offset]) for offset in starts]


def form_differences(text: Transfer, binary: Transfer) -> list[str]:
    """Everything a form says, FP included."""
    found = differences(text, binary, NAMES)
    a_fp, b_fp = text.normalized().values.get("FP"), binary.normalized().values.get("FP")
    if a_fp != b_fp:
        found.append(f"text <FP> <- {a_fp or '<FP>'}, binary <FP> <- {b_fp or '<FP>'}")
    return found


def composed_differences(text: Sequence[Transfer], binary: Sequence[Transfer]) -> list[str]:
    """Each side's forms composed, their sends compared in order."""

    def meaning(forms: Sequence[Transfer]) -> Transfer:
        composed = compose(Transfer(form.tags, form.values, form.opaque) for form in forms)
        return Transfer(
            composed.tags, composed.values, (), tuple(reg for form in forms for reg in form.sends)
        )

    return form_differences(without_excl(meaning(text)), meaning(binary))
