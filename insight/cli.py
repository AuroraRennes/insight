"""The insight command.

insight check <elf>              check the HBNG annotations of an executable
insight check --against-r <elf>  also compare each instruction's annotation with R
insight compare <text> <binary>  compare a text and a binary build of the same program, form by form
insight forms <elf>... -o <json> --origin <text>  add AArch64 executables to a corpus of forms
insight fliptest <json>          flip tests of R over a corpus
insight replay <elf> <trace>     replay a flowsight-qemu trace of the executable: addresses audited, alarms
insight compact <listing> --range <low> <high> -o <events>  ETM packets into the drain's 64-bit events
insight drain <elf> <trace>      walk the events of a flowsight-qemu trace through the block table
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from elftools.elf.elffile import ELFFile

from insight.annotations.check import check_elf
from insight.annotations.compare import compare_builds
from insight.drain.events import Kind
from insight.flips.forms import Corpus, add_file, load_corpus, save_corpus

if TYPE_CHECKING:
    from collections import Counter
    from typing import IO

    from insight.drain.events import Event
    from insight.drain.table import Drain, Table
    from insight.replay.replay import Alarm

DEFAULT_MAX_ISSUES = 50


def arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="insight", description="CoreSight decoding and HBNG annotation checks"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser(
        "check", help="check every annotated block: framing, send lines and the pairing of values with sends"
    )
    check.add_argument("elf", type=Path, help="an executable built with the HBNG compiler")
    check.add_argument(
        "--max-issues",
        type=int,
        default=DEFAULT_MAX_ISSUES,
        help=f"issues to print, all being counted (default {DEFAULT_MAX_ISSUES})",
    )
    check.add_argument(
        "--against-r",
        action="store_true",
        help="also compare each instruction's annotation with R, the reference semantics",
    )
    compare = commands.add_parser(
        "compare", help="compare a text and a binary build of the same program: same code, same forms"
    )
    compare.add_argument("text", type=Path, help="the build with text annotations")
    compare.add_argument("binary", type=Path, help="the build with binary annotations")
    compare.add_argument(
        "--max-issues",
        type=int,
        default=DEFAULT_MAX_ISSUES,
        help=f"issues to print, all being counted (default {DEFAULT_MAX_ISSUES})",
    )
    forms = commands.add_parser("forms", help="add the instruction forms of AArch64 executables to a corpus")
    forms.add_argument("elfs", type=Path, nargs="+", help="AArch64 ELF files")
    forms.add_argument(
        "-o", "--output", type=Path, required=True, help="the corpus (JSON), extended if it exists"
    )
    forms.add_argument(
        "--origin", required=True, help="where the files come from, recorded with each file's sha256"
    )
    fliptest = commands.add_parser("fliptest", help="flip tests of R over a corpus of forms")
    fliptest.add_argument("corpus", type=Path, help="a corpus written by 'insight forms'")
    fliptest.add_argument("--form", help="only the forms matching this regular expression")
    fliptest.add_argument("--instances", type=int, default=2, help="encodings per form (default 2)")
    fliptest.add_argument(
        "--aliases", type=int, default=2, help="variants per form with registers forced to alias (default 2)"
    )
    fliptest.add_argument("--jobs", type=int, default=1, help="parallel workers (default 1)")
    fliptest.add_argument("--verbose", action="store_true", help="also print precision reports and notes")
    replay = commands.add_parser(
        "replay",
        help="run the annotations on a flowsight-qemu trace: addresses and SP/FP audited, alarms",
    )
    replay.add_argument("elf", type=Path, help="the HBNG executable that was traced")
    replay.add_argument("trace", type=Path, help="the trace (zstd-compressed)")
    compact = commands.add_parser(
        "compact", help="turn an OpenCSD packet listing, traced with branch broadcast, into drain events"
    )
    compact.add_argument("listing", type=Path, help="trc_pkt_lister output")
    compact.add_argument(
        "--range", nargs=2, type=hex_int, required=True, metavar=("LOW", "HIGH"), help="the traced code"
    )
    compact.add_argument("--base", type=hex_int, default=0, help="the load bias subtracted from addresses")
    compact.add_argument("--trace-id", type=hex_int, default=0x10, help="the core's trace ID (default 0x10)")
    compact.add_argument("-o", "--output", type=Path, help="the events, 8 bytes each, little-endian")
    compact.add_argument("--hex", action="store_true", help="write one hex event per line instead")
    compact.add_argument("--print", type=int, default=0, metavar="N", help="print the first N events")
    drain = commands.add_parser(
        "drain",
        help="walk the events a flowsight-qemu trace would give through the block table, and check the walk",
    )
    drain.add_argument("elf", type=Path, help="the post-linked HBNG executable that was traced")
    drain.add_argument("trace", type=Path, help="its flowsight-qemu trace (zstd-compressed)")
    drain.add_argument("-o", "--output", type=Path, help="also write the events, 8 bytes each, little-endian")
    drain.add_argument(
        "--testbench",
        type=Path,
        metavar="PREFIX",
        help="also write the drain testbench's inputs and expected walk to PREFIX.<name>.hex",
    )
    drain.add_argument(
        "--pipe",
        action="store_true",
        help="also walk the pipelined drain's tables, check its items against QEMU and model its cycles",
    )
    return parser


def hex_int(text: str) -> int:
    return int(text, 0)


def check(path: Path, max_issues: int, *, against_r: bool) -> int:
    with path.open("rb") as file:
        report = check_elf(ELFFile(file), against_r=against_r)
    out = sys.stdout
    for issue in report.issues[:max_issues]:
        out.write(f"{issue}\n")
    if len(report.issues) > max_issues:
        out.write(f"... {len(report.issues) - max_issues} more\n")
    if report.old_format:
        out.write(f"{path}: old annotation format, not checked\n")
    else:
        out.write(
            f"{path}: {report.blocks} blocks, {report.instructions} instructions in {report.groups} groups,"
            f" {report.sends} sends, "
            f"{len(report.issues)} issues\n"
        )
        if report.page_origins:
            origins = ", ".join(f"{count} {origin}" for origin, count in sorted(report.page_origins.items()))
            out.write(f"sends whose page is not followed in the block: {origins}\n")
    if against_r:
        unsupported = sum(report.unsupported.values())
        out.write(f"R: {unsupported} instructions without a rule\n")
        for reason, count in sorted(report.unsupported.items(), key=lambda item: -item[1])[:max_issues]:
            out.write(f"  {count:7}  {reason}\n")
        out.write(f"R: {report.jump_table_loads} jump-table loads taken as constant (read-only tables)\n")
    return 0 if report.ok else 1


def forms(paths: list[Path], output: Path, origin: str) -> int:
    corpus = load_corpus(output) if output.exists() else Corpus()
    for path in paths:
        add_file(corpus, path, origin)
    save_corpus(corpus, output)
    sys.stdout.write(f"{output}: {len(corpus.forms)} forms from {len(corpus.sources)} files\n")
    return 0


def fliptest(path: Path, form: str | None, instances: int, aliases: int, jobs: int, *, verbose: bool) -> int:
    from insight.flips.corpus_run import Summary, run_corpus, select  # noqa: PLC0415 (unicorn is slow to load)

    encodings = select(load_corpus(path).forms, form, instances, aliases)
    summary = Summary()
    out = sys.stdout
    for report in run_corpus(encodings, jobs):
        summary.reports.append(report)
        if report.failures:
            out.write(f"FAIL {report.text}  [{report.form}]\n")
            for message in report.failures[:8]:
                out.write(f"       {message}\n")
            if len(report.failures) > 8:
                out.write(f"       ... {len(report.failures) - 8} more\n")
        if verbose:
            for message in report.precision + report.untestable + report.notes:
                out.write(f"  --  {report.text}: {message}\n")
    skipped: dict[str, int] = {}
    for report in summary.skipped:
        reason = re.sub(r"operand \S+ is not a general register", "FP/SIMD operands", report.skipped or "")
        skipped[reason] = skipped.get(reason, 0) + 1
    for reason, count in sorted(skipped.items(), key=lambda item: -item[1]):
        out.write(f"skipped {count:5}  {reason}\n")
    precise = [r for r in summary.passed if r.precision]
    out.write(
        f"{len(summary.reports)} instructions, {len(summary.forms(summary.reports))} forms: "
        f"{len(summary.passed)} passed ({len(precise)} with precision reports), "
        f"{len(summary.failed)} failed ({len(summary.forms(summary.failed))} forms), "
        f"{len(summary.skipped)} skipped; "
        f"{sum(r.runs for r in summary.reports)} runs, against unicorn, not the A53\n"
    )
    return 0 if not summary.failed else 1


def write_alarms(out: IO[str], alarms: list[Alarm]) -> None:
    for alarm in alarms:
        out.write(
            f"alarm: syscall {alarm.syscall} fd {alarm.fd}: {alarm.tagged} bytes tagged"
            f" (first at {alarm.first:#x})\n"
        )


def replay(elf: Path, trace: Path) -> int:
    from insight.replay.replay import ReplayError, replay_file  # noqa: PLC0415

    out = sys.stdout
    try:
        result = replay_file(elf, trace)
    except ReplayError as e:
        write_alarms(out, e.alarms or [])
        out.write(f"{trace}: replay stopped: {e}\n")
        return 1
    write_alarms(out, result.alarms)
    out.write(
        f"{trace}: {result.blocks} blocks, {result.instructions} instructions in {result.groups} groups,"
        f" {result.sends} sends, "
        f"{result.accesses} accesses ({result.readonly_loads} read-only loads not named, "
        f"{result.discarded_loads} into the zero register), "
        f"{result.syscalls} syscalls ({result.restarts} restarted), {result.signals} signals,"
        f" {result.padding} padding nops, "
        f"{result.skipped_before_start} instructions before tracking; alarms={len(result.alarms)}\n"
    )
    if result.words:
        out.write(f"{trace}: {words_line(result.words, result.extension_words, result.instructions)}")
        out.write(
            f"; {result.forms_with_temporaries} groups use temporaries, at most"
            f" {result.temporaries[0]} T and {result.temporaries[1]} VT\n"
        )
    if result.fault is not None:
        out.write(f"{trace}: ended by a fatal fault at {result.fault} (no access, nothing after)\n")
    if result.sends_left:
        out.write(f"{trace}: {result.sends_left} sends left over at the end\n")
        return 1
    return 0


def words_line(kinds: Counter[str], extensions: Counter[str], instructions: int) -> str:
    """The words run, by kind, then the extension words, by sub-kind."""
    total = kinds.total() + extensions.total()
    per = total / instructions if instructions else 0
    by_kind = ", ".join(f"{n} {kind}" for kind, n in kinds.most_common())
    by_sub = ", ".join(f"{n} {sub}" for sub, n in extensions.most_common())
    return (
        f"{total} words run ({per:.2f} per instruction): {by_kind};"
        f" {extensions.total()} of them extension words ({by_sub or 'none'})"
    )


def compact(args: argparse.Namespace) -> int:
    from insight.drain.compactor import Compactor, listing_packets, write_events  # noqa: PLC0415

    out = sys.stdout
    low, high = args.range
    compactor = Compactor(low, high, args.base)
    events = list(compactor.run(listing_packets(args.listing, args.trace_id)))
    for event in events[: args.print]:
        out.write(f"{event}\n")
    if args.output is not None:
        write_events(events, args.output, hex_lines=args.hex)
    stats = compactor.stats
    kinds = ", ".join(f"{stats[k.name]} {k.name}" for k in Kind if stats[k.name])
    per_event = stats["atoms"] / len(events) if events else 0
    out.write(
        f"{args.listing}: {stats['packets']} packets, {stats['atoms']} atoms kept, "
        f"{stats['atoms dropped']} dropped outside the range; {len(events)} events ({kinds}), "
        f"{per_event:.2f} atoms per event\n"
    )
    return 1 if stats["ERROR"] or stats["OVERFLOW"] else 0


def drain(args: argparse.Namespace) -> int:
    from insight.drain.compactor import write_events  # noqa: PLC0415
    from insight.drain.sequential import CACHE_SIZES, SequentialDrain  # noqa: PLC0415
    from insight.drain.synth import Code, Synth, runs  # noqa: PLC0415
    from insight.drain.table import Table, executed  # noqa: PLC0415
    from insight.replay.trace import TraceFile  # noqa: PLC0415

    out = sys.stdout
    with args.elf.open("rb") as file:
        elf = ELFFile(file)
        table, code = Table.from_elf(elf), Code.from_elf(elf)
    synth = Synth(code)
    with TraceFile(args.trace) as trace:
        events = synth.run(trace.records)
    if args.output is not None:
        write_events(events, args.output, hex_lines=False)
    if args.testbench is not None:
        from insight.drain.testbench import write  # noqa: PLC0415

        write(args.testbench, table, events)
    walk = SequentialDrain(table)
    walk.run(events)
    with TraceFile(args.trace) as trace:
        visits, sends = executed(table, runs(trace.records))
    for report in walk.reports[:20]:
        out.write(f"report: {report}\n")
    s, d = synth.stats, walk.stats
    blocks = len(walk.visits)
    hits = ", ".join(
        f"{100 * d[f'hits {size}'] / max(d['lookups'], 1):.1f}% at {size}" for size in CACHE_SIZES
    )
    out.write(
        f"{args.trace}: {s['instructions']} instructions, {len(events)} events, {s['atoms']} atoms "
        f"({s['isb']} after an isb), {s['syscalls']} syscalls, {s['signals']} signals\n"
        f"drain: {blocks} blocks, {d['sends']} sends, {d['lookups']} lookups; "
        f"{blocks / max(len(events), 1):.2f} blocks and "
        f"{d['lookups'] / max(len(events), 1):.2f} lookups per event; "
        f"target cache hits {hits}; {len(walk.reports)} reports\n"
    )
    ok = matches("", walk, visits, sends)
    if args.pipe:
        ok = pipe(table, events, visits, sends) and ok
    return 0 if ok else 1


def matches(label: str, walk: Drain, visits: list[int], sends: list[int]) -> bool:
    """Whether a drain's walk took the blocks and sends QEMU ran, without reports; says where it differs."""
    out = sys.stdout
    ok = not walk.reports
    for name, got, expected in zip(("blocks", "sends"), walk.taken(), (visits, sends), strict=True):
        if got == expected:
            out.write(f"{label}{name}: the walk matches the {len(expected)} QEMU ran\n")
            continue
        ok = False
        k = next(
            (i for i, (a, b) in enumerate(zip(got, expected, strict=False)) if a != b),
            min(len(got), len(expected)),
        )
        out.write(
            f"{label}{name}: the walk has {len(got)}, QEMU ran {len(expected)}; first difference at {k}: "
            f"{got[k] if k < len(got) else None!r:} against {expected[k] if k < len(expected) else None!r}\n"
        )
    return ok


def pipe(table: Table, events: list[Event], visits: list[int], sends: list[int]) -> bool:
    """The pipelined drain's walk of events, checked against what QEMU ran, and its modelled cycles."""
    from insight.drain.cycles import Design, simulate, walks  # noqa: PLC0415
    from insight.drain.pipelined import PipelinedDrain, Tables  # noqa: PLC0415

    out = sys.stdout
    tables = Tables(table)
    walk = PipelinedDrain(tables)
    costs = walks(events, walk)
    n = max(len(events), 1)
    reads = ", ".join(f"{walk.reads[name] / n:.3f} {name}" for name in ("rank", "records"))
    sizes = ", ".join(f"{value} {name}" for name, value in tables.sizes().items())
    out.write(
        f"pipe: {len(walk.items)} items; per event {reads} reads; {sizes}; {len(walk.reports)} reports\n"
    )
    for report in walk.reports[:20]:
        out.write(f"pipe report: {report}\n")
    ok = matches("pipe ", walk, visits, sends)
    for design in (
        Design(),
        Design(rank_latency=5, record_latency=3),
        Design(rank_latency=5, record_latency=3, walkers=12),
    ):
        out.write(f"pipe model: {simulate(costs, design).per_event:.2f} cycles per event, {design.label()}\n")
    return ok


def compare(text: Path, binary: Path, max_issues: int) -> int:
    with text.open("rb") as text_file, binary.open("rb") as binary_file:
        try:
            result = compare_builds(ELFFile(text_file), ELFFile(binary_file))
        except ValueError as error:
            sys.stdout.write(f"{error}\n")
            return 1
    out = sys.stdout
    for issue in result.issues[:max_issues]:
        out.write(f"{issue}\n")
    if len(result.issues) > max_issues:
        out.write(f"... {len(result.issues) - max_issues} more\n")
    out.write(
        f"{text} against {binary}: {result.blocks} blocks, {result.spans} spans compared"
        f" ({result.composed} composed: the builds cut their forms differently),"
        f" {len(result.issues)} issues\n"
    )
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0911 (one return per command)
    args = arguments().parse_args(argv)
    if args.command == "check":
        return check(args.elf, args.max_issues, against_r=args.against_r)
    if args.command == "compare":
        return compare(args.text, args.binary, args.max_issues)
    if args.command == "forms":
        return forms(args.elfs, args.output, args.origin)
    if args.command == "fliptest":
        return fliptest(args.corpus, args.form, args.instances, args.aliases, args.jobs, verbose=args.verbose)
    if args.command == "replay":
        return replay(args.elf, args.trace)
    if args.command == "compact":
        return compact(args)
    if args.command == "drain":
        return drain(args)
    return 2
