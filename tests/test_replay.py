import subprocess
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from insight.annotations.framing import Block, Entry, Group, read_block
from insight.annotations.pairing import decode
from insight.dsl.locations import Mem, Reg, VByte
from insight.dsl.syntax import parse
from insight.dsl.terms import Term
from insight.replay.replay import Replay, ReplayError, compile_block, replay_file
from insight.replay.state import PAGE, Shadow, State
from insight.replay.trace import (
    FORMATS,
    HEADER,
    MAGIC,
    Record,
    Stream,
    TraceError,
    TraceFile,
    parse_header,
    parse_records,
)
from tests.annotation_words import reg, t, x

FIXTURES = Path(__file__).parent.parent / "data" / "replay"


# Trace format
# \_____________


def test_header():
    header = parse_header(HEADER.pack(MAGIC, 1, 0, 0x278000, 0x10000))
    assert (header.chan, header.chan_size) == (0x278000, 0x10000)
    with pytest.raises(TraceError, match="version"):
        parse_header(HEADER.pack(MAGIC, 2, 0, 0, 0))
    with pytest.raises(TraceError, match="not a FlowSight trace"):
        parse_header(HEADER.pack(b"FSTRACX\0", 1, 0, 0, 0))


def test_records_cut_anywhere():
    data = (
        b"B" + (0x1000).to_bytes(8, "little") + (2).to_bytes(4, "little") + b"S" + (7).to_bytes(8, "little")
    )
    chunks = [data[:5], data[5:14], data[14:]]
    assert list(parse_records(chunks)) == [("B", 0x1000, 2), ("S", 7)]


def test_signal_delivery_record():
    fields = (0x401000, 0x402000, 0x7FF0, 0x7FF8)
    data = b"G" + b"".join(v.to_bytes(8, "little") for v in fields)
    assert list(parse_records([data])) == [("G", *fields)]


def test_tag_state_record():
    fields = (0b101, *range(32), 4096)
    data = b"T" + (0b101).to_bytes(4, "little") + b"".join(v.to_bytes(2, "little") for v in range(32))
    data += (4096).to_bytes(8, "little")
    assert list(parse_records([data])) == [("T", *fields)]


def test_a_cut_record_is_dropped():
    data = b"S" + (7).to_bytes(8, "little") + b"S" + (8).to_bytes(4, "little")
    assert list(parse_records([data])) == [("S", 7)]


def test_unknown_record_type():
    with pytest.raises(TraceError, match="unknown record type"):
        list(parse_records([b"Z" + bytes(8)]))


def test_send_look_ahead_keeps_the_records_passed():
    stream = Stream([("A", 1, 2, 8, 0), ("S", 5), ("Y", 63)])
    assert stream.next_send() == 5
    assert stream.next() == ("A", 1, 2, 8, 0)
    assert stream.next() == ("Y", 63)
    assert stream.next() is None


def test_a_peeked_record_comes_before_those_a_send_look_ahead_passes():
    stream = Stream([("A", 1, 2, 8, 0), ("Y", 63), ("S", 5), ("Y", 64)])
    assert stream.peek() == ("A", 1, 2, 8, 0)
    assert stream.next_send() == 5
    assert [stream.next(), stream.next(), stream.next(), stream.next()] == [
        ("A", 1, 2, 8, 0),
        ("Y", 63),
        ("Y", 64),
        None,
    ]


def test_plugin_trace(traced: Path):
    """A trace written by flowsight-qemu: the format both sides agree on."""
    with (traced / "tiny.elf").open("rb") as f:
        symtab = ELFFile(f).get_section_by_name(".symtab")
        assert isinstance(symtab, SymbolTableSection)
        (chan,) = (sym["st_value"] for sym in symtab.iter_symbols() if sym.name == "__hbng_chan")
    with TraceFile(traced / "tiny.trace") as trace:
        records = list(trace.records)
        assert (trace.header.chan, trace.header.chan_size) == (chan, 0x10000)
    kinds = "".join(record[0] for record in records)
    # start code (SP then FP sent), the block in two pieces around write, exit_group
    assert kinds == "BRSSBRSAAAAYCBRY"
    sp = records[2][1]
    assert records[3] == ("S", 0)
    assert [r[2:] for r in records if r[0] == "A"] == [
        (records[6][1], 8, 1),
        (records[6][1] + 8, 8, 0),
        (sp - 16, 16, 1),
        (sp - 16, 16, 0),
    ]
    assert [r[1] for r in records if r[0] == "Y"] == [64, 94]


# Tag state
# \___________


def test_clean_memory_allocates_no_page():
    shadow = Shadow()
    shadow.set(0x1000, 0)
    shadow.fill(0x2000, 0x3000, 0)
    assert shadow.pages == {}
    assert shadow.get(0x1000) == 0
    assert shadow.tagged == 0


def test_fill_and_count_across_pages():
    shadow = Shadow()
    shadow.fill(PAGE - 0x10, 0x20, 1)
    assert len(shadow.pages) == 2
    assert shadow.count(PAGE - 0x40, 0x80) == (0x20, PAGE - 0x10)
    assert shadow.count(0, 0x100) == (0, None)
    shadow.fill(PAGE - 0x10, 0x10, 0)
    assert shadow.count(PAGE - 0x40, 0x80) == (0x10, PAGE)
    assert shadow.tagged == 0x10
    shadow.set(PAGE, 0)
    shadow.set(PAGE, 0)
    shadow.set(0, 1)
    assert shadow.tagged == 0x10


def test_move_copies_the_tags():
    shadow = Shadow()
    shadow.fill(0x100, 4, 1)
    shadow.move(0x5000, 0xFE, 8)
    assert [shadow.get(0x5000 + i) for i in range(8)] == [0, 0, 1, 1, 1, 1, 0, 0]
    assert shadow.count(0x100, 4) == (4, 0x100)


def test_state_tags_by_location():
    state = State()
    addr = Term.of(0x2000)
    state.set_tag(Reg(3), 1, {})
    state.set_tag(VByte(2, 15), 1, {})
    state.set_tag(Mem(addr), 1, {addr: 0x2000})
    assert state.tag(Reg(3), {}) == 1
    assert state.tag(Reg(4), {}) == 0
    assert state.tag(VByte(2, 15), {}) == 1
    assert state.tag(VByte(2, 14), {}) == 0
    assert state.tag(Mem(addr), {addr: 0x2000}) == 1
    assert state.mem.get(0x2001) == 0


# Replay
# \________


def test_replay_tiny(traced: Path):
    """tiny's trace replayed: every address and SP/FP audited, no alarm (no source)."""
    result = replay_file(traced / "tiny.elf", traced / "tiny.trace")
    assert (result.blocks, result.groups, result.sends, result.accesses, result.syscalls) == (1, 17, 1, 4, 2)
    assert result.skipped_before_start == 4
    assert result.sends_left == 0
    assert result.alarms == []


def rewritten(trace_path: Path, out: Path, edit: Callable[[list[Record]], list[Record]]) -> Path:
    """The trace with its records edited, written to out."""
    with TraceFile(trace_path) as trace:
        header = trace.header
        records = edit(list(trace.records))
    data = HEADER.pack(MAGIC, 1, 0, header.chan, header.chan_size) + b"".join(
        record[0].encode() + FORMATS[ord(record[0])].pack(*record[1:]) for record in records
    )
    subprocess.run(["zstd", "-q", "-o", out], input=data, check=True)
    return out


def first_access_moved(trace_path: Path, out: Path) -> Path:
    """The trace with its first access's address moved by 8."""

    def edit(records: list[Record]) -> list[Record]:
        i = next(k for k, record in enumerate(records) if record[0] == "A")
        records[i] = (*records[i][:2], records[i][2] + 8, *records[i][3:])
        return records

    return rewritten(trace_path, out, edit)


def test_replay_stops_at_a_wrong_address(traced: Path, tmp_path: Path):
    """The same trace with the store's address moved by 8: the audit stops the replay there."""
    with pytest.raises(ReplayError, match="addresses differ"):
        replay_file(traced / "tiny.elf", first_access_moved(traced / "tiny.trace", tmp_path / "wrong.trace"))


def with_tag_state(trace_path: Path, out: Path, x: int) -> Path:
    """The trace with a tag state record after each block's registers: x the X tags, the rest clean."""

    def edit(records: list[Record]) -> list[Record]:
        state = ("T", x, *[0] * 32, 0)
        return [new for record in records for new in ([record, state] if record[0] == "R" else [record])]

    return rewritten(trace_path, out, edit)


def test_replay_checks_the_tag_state(traced: Path, tmp_path: Path):
    """tiny has no source: the replay never holds a tag flowsight-qemu has not, whatever it holds;
    a state with X1 tagged is a superset, so the replay goes on."""
    trace = with_tag_state(traced / "tiny.trace", tmp_path / "clean.trace", 0)
    assert replay_file(traced / "tiny.elf", trace).blocks == 1
    trace = with_tag_state(traced / "tiny.trace", tmp_path / "x1.trace", 0b10)
    assert replay_file(traced / "tiny.elf", trace).blocks == 1


def test_replay_stops_at_a_tag_flowsight_qemu_has_not(traced: Path, tmp_path: Path):
    """signal reads its secret: claimed clean everywhere, the first tag the replay holds stops it."""
    trace = with_tag_state(traced / "signal.trace", tmp_path / "clean.trace", 0)
    with pytest.raises(ReplayError, match="a tag flowsight-qemu has not") as stopped:
        replay_file(traced / "signal.elf", trace)
    assert stopped.value.alarms == []  # stopped before its write


def test_replay_block_forms(traced: Path):
    """forms.s, tiny.s as block forms: the same run in 6 groups."""
    tiny = replay_file(traced / "tiny.elf", traced / "tiny.trace")
    forms = replay_file(traced / "forms.elf", traced / "forms.trace")
    assert (forms.blocks, forms.instructions, forms.groups, forms.sends, forms.accesses) == (1, 17, 6, 1, 4)
    assert (tiny.instructions, tiny.groups) == (17, 17)
    assert forms.sends_left == 0


def test_lo12_of_a_one_instruction_group_in_block_forms():
    # adrp x16, 0x400000; str x0, [x16]; ldr x1, [x0, #16]: the last is a group of its own.
    insns = decode(bytes.fromhex("f01f00f0000200f9010840f9"), 0x1000)
    text = "@0\nX16 <- 0\nsend X0\n@8\nX1 <- M[S0 + LO12@8 .. +8]\nEND\n"
    code = compile_block(read_block(text, 0x1000, Entry(0x1000, 0, 3, (1,))), insns)
    assert set(code.groups[1].mems) == {Term.sym("S0") + 16 + i for i in range(8)}


def test_replay_block_form_names_bytes_not_accessed(traced: Path, tmp_path: Path):
    """The form's store moved by 8: the bytes it names are not all accessed."""
    wrong = first_access_moved(traced / "forms.trace", tmp_path / "wrong.trace")
    with pytest.raises(ReplayError, match=r"names bytes not accessed: 0x[0-9a-f]+\.\.\+8"):
        replay_file(traced / "forms.elf", wrong)


def test_replay_ends_at_a_fatal_fault(traced: Path):
    """fault.s: the load from the null page kills the process; the trace ends at it, with no
    access, and the replay ends there instead of stopping on the audit."""
    result = replay_file(traced / "fault.elf", traced / "fault.trace")
    assert (result.blocks, result.groups, result.sends, result.accesses) == (1, 3, 1, 0)
    with (traced / "fault.elf").open("rb") as f:
        symtab = ELFFile(f).get_section_by_name(".symtab")
        assert isinstance(symtab, SymbolTableSection)
        symbols = symtab.get_symbol_by_name("main")
        assert symbols
        main = symbols[0]["st_value"]
    assert result.fault is not None
    assert result.fault.startswith(f"{main + 12:#x} ")  # the ldr
    assert result.sends_left == 0


def test_replay_signal_through_ucontext(traced: Path):
    """signal.s: the handler stores the secret into the saved x19, and the reloaded x19 leaks it."""
    result = replay_file(traced / "signal.elf", traced / "signal.trace")
    assert (result.blocks, result.signals, result.syscalls) == (2, 1, 8)
    assert [(alarm.syscall, alarm.fd, alarm.tagged) for alarm in result.alarms] == [(64, 1, 8)]


def test_replay_restarts_an_interrupted_syscall(traced: Path):
    """restart.s: the handler interrupts the read, then the read's svc runs again."""
    result = replay_file(traced / "restart.elf", traced / "restart.trace")
    assert (result.signals, result.restarts, result.syscalls) == (1, 1, 8)
    assert not result.alarms


def test_a_stopped_replay_keeps_its_alarms(traced: Path, tmp_path: Path):
    """signal.s with its last block's registers dropped: the replay stops after the write's alarm,
    and the error carries it."""

    def edit(records: list[Record]) -> list[Record]:
        del records[max(k for k, record in enumerate(records) if record[0] == "R")]
        return records

    trace = rewritten(traced / "signal.trace", tmp_path / "cut.trace", edit)
    with pytest.raises(ReplayError, match="without its registers") as stopped:
        replay_file(traced / "signal.elf", trace)
    assert [(alarm.syscall, alarm.fd, alarm.tagged) for alarm in stopped.value.alarms or []] == [(64, 1, 8)]


def test_a_syscall_leaves_x0_clean():
    """The kernel writes the syscall's result to X0: a pid read after a tagged argument is clean."""
    replay = Replay({}, lambda _: [])
    replay.state.x[0] = replay.state.x[1] = 1
    replay.event(("Y", 172))  # getpid
    assert (replay.state.x[0], replay.state.x[1]) == (0, 1)


def test_words_run():
    """Each group's words, times its runs; the temporaries of the groups that use some."""
    # mov x1, x0; mov x2, x1; mov x3, x2; ret: one instruction, then a form over the other three.
    insns = decode(bytes.fromhex("e10300aae20301aae30302aac0035fd6"), 0x1000)
    form = (reg(t(0), x(0)), reg(x(2), t(0)), reg(x(3), t(0)))
    block = Block(
        0x1000,
        (
            Group(0, parse("X1 <- X0"), 1, words=(reg(x(1), x(0)),)),
            Group(4, parse("X2 <- X0\nX3 <- X0"), 3, words=form),
        ),
    )
    replay = Replay({}, lambda _: insns)
    replay.compiled[0x1000] = compile_block(block, insns)
    replay.runs = {0x1000: 3, 0x1004: 2}
    replay.count_words()
    result = replay.result
    assert result.words == Counter(register=3 * 1 + 2 * 3)
    assert not result.extension_words
    assert (result.forms_with_temporaries, result.temporaries) == (2, (1, 0))
