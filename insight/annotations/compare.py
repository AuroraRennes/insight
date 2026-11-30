"""Comparing a text and a binary build of the same program, form by form."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from elftools.elf.constants import SH_FLAGS

from insight.annotations.against_r import differences, encoded_offsets, without_excl
from insight.annotations.check import Issue, block_readers
from insight.annotations.framing import (
    ANNOTATION_SECTION,
    BLOCK_TABLE_SECTION,
    INSTRUCTION_SIZE,
    AnnotationFormat,
    FramingError,
    annotation_format,
    block_table,
)
from insight.annotations.pairing import code_at, decode, pair_sends, register_writes
from insight.dsl.errors import DslError
from insight.dsl.transfer import Transfer, compose

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from capstone import CsInsn
    from elftools.elf.elffile import ELFFile

    from insight.annotations.framing import Block, Entry, Group

NAMES = ("text", "binary")


@dataclass(frozen=True)
class Comparison:
    blocks: int  # those compared: in both builds, and read
    spans: int  # the stretches of instructions compared, one form or several on each side
    composed: int  # those where the two builds cut the forms differently
    issues: tuple[Issue, ...]

    @property
    def ok(self) -> bool:
        return not self.issues


def compare_builds(text: ELFFile, binary: ELFFile) -> Comparison:
    """The meaning of each form of text against binary's: the code must be the same, then each
    stretch of instructions both builds start a form at is compared, its forms composed where the
    builds cut it differently (the serializer falls back to per-instruction forms)."""
    issues = code_issues(text, binary)
    if issues:
        return Comparison(0, 0, 0, tuple(issues))
    text_entries, text_readers = readers(text, AnnotationFormat.TEXT, issues)
    binary_entries, binary_readers = readers(binary, AnnotationFormat.BINARY, issues)
    issues += entry_issues(text_entries, binary_entries)
    blocks = spans = composed = 0
    for address in sorted(text_readers.keys() & binary_readers.keys()):
        entry = text_entries[address]
        try:
            text_block, binary_block = text_readers[address](), binary_readers[address]()
        except FramingError as error:
            issues.append(Issue(address, error.offset, error.message))
            continue
        try:
            insns = decode(code_at(text, address, INSTRUCTION_SIZE * entry.count), address)
        except ValueError as error:
            issues.append(Issue(address, None, str(error)))
            continue
        found, counted, multi = compare_blocks(text_block, binary_block, insns)
        issues += found
        blocks += 1
        spans += counted
        composed += multi
    return Comparison(blocks, spans, composed, tuple(issues))


def code_issues(text: ELFFile, binary: ELFFile) -> list[Issue]:
    """Every executable section the same in both builds: name, address and bytes."""

    def code(elf: ELFFile) -> dict[str, tuple[int, bytes]]:
        return {
            section.name: (section["sh_addr"], section.data())
            for section in elf.iter_sections()
            if section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR
        }

    text_code, binary_code = code(text), code(binary)
    issues = [
        Issue(mine[name][0], None, f"{name}: only in the {side} build")
        for side, mine, other in (("text", text_code, binary_code), ("binary", binary_code, text_code))
        for name in sorted(mine.keys() - other.keys())
    ]
    for name in sorted(text_code.keys() & binary_code.keys()):
        (text_addr, text_data), (binary_addr, binary_data) = text_code[name], binary_code[name]
        if text_addr != binary_addr:
            issues.append(
                Issue(text_addr, None, f"{name}: at {text_addr:#x} in text, {binary_addr:#x} in binary")
            )
        elif text_data != binary_data:
            issues.append(Issue(text_addr, None, f"{name}: different code"))
    return issues


def readers(
    elf: ELFFile, expected: AnnotationFormat, issues: list[Issue]
) -> tuple[dict[int, Entry], dict[int, Callable[[], Block]]]:
    """The build's entries and block readers, by address; ValueError unless it is in expected's
    format."""
    table_section = elf.get_section_by_name(BLOCK_TABLE_SECTION)
    annotations = elf.get_section_by_name(ANNOTATION_SECTION)
    if table_section is None or annotations is None:
        msg = f"no {BLOCK_TABLE_SECTION} or {ANNOTATION_SECTION} section: not built with the HBNG compiler"
        raise ValueError(msg)
    found = annotation_format(elf)
    if found is not expected:
        msg = f"the {expected.name.lower()} build has {found.name.lower()} annotations"
        raise ValueError(msg)
    table = block_table(table_section.data())
    pairs = block_readers(elf, table, annotations, issues, binary=expected is AnnotationFormat.BINARY)
    return {entry.address: entry for entry in table}, {entry.address: read for entry, read in pairs}


def entry_issues(text: dict[int, Entry], binary: dict[int, Entry]) -> list[Issue]:
    """The same blocks in both tables: instructions, sends and waypoint (the word count aside)."""
    issues = [
        Issue(address, None, f"a block only in the {side} build")
        for side, mine, other in (("text", text, binary), ("binary", binary, text))
        for address in sorted(mine.keys() - other.keys())
    ]
    for address in sorted(text.keys() & binary.keys()):
        a, b = text[address], binary[address]
        if (a.count, a.sends, a.waypoint) != (b.count, b.sends, b.waypoint):
            issues.append(
                Issue(
                    address,
                    None,
                    f"entry: text {a.count} instructions, sends {list(a.sends)}, waypoint {a.waypoint};"
                    f" binary {b.count}, {list(b.sends)}, {b.waypoint}",
                )
            )
    return issues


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
