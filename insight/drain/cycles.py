"""A cycle model of the pipelined drain, driven by the reads of each event's walk."""

from __future__ import annotations

import heapq
import math
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from insight.drain.events import Event, Kind

if TYPE_CHECKING:
    from collections.abc import Iterable

    from insight.drain.pipelined import PipelinedDrain


@dataclass(frozen=True)
class Cost:
    """What one event's walk reads, and whether it can overlap the walks around it."""

    records: int  # run records read
    lookups: int  # rank lookups made for this event's own sake (a serial event's)
    table: int  # reads of the table in the DDR4 (a block an exception cuts)
    # It needs the walk's state (an exception, a return from the kernel, lost trace): the pipeline
    # empties first and it runs alone.
    serial: bool
    # It starts where the previous walk ended (after ATOMS or a serial event), not at a traced address.
    carried: bool
    instructions: int = 0  # the instructions of the blocks the event's items cover


def walks(events: Iterable[Event], drain: PipelinedDrain) -> list[Cost]:
    """Each event's cost, from the drain's walk of the events."""
    costs: list[Cost] = []
    reads = drain.reads
    from_trace = False  # the previous event was a BRANCH with atoms: this one starts at its target
    entries = drain.entries
    for event in events:
        records, lookups, table = reads["records"], reads["rank"], reads["table"]
        items = len(drain.items)
        drain.feed(event)
        instructions = 0
        for item in drain.items[items:]:
            instructions += sum(entries[k].count for k in range(item.first, item.last + 1)) - item.start
            if item.stop is not None:
                instructions -= entries[item.last].count - item.stop
        with_atoms = event.kind in {Kind.BRANCH, Kind.ATOMS} and event.count > 0
        costs.append(
            Cost(
                records=reads["records"] - records,
                lookups=reads["rank"] - lookups,
                table=reads["table"] - table,
                serial=not with_atoms,
                carried=with_atoms and not from_trace,
                instructions=instructions,
            )
        )
        from_trace = event.kind is Kind.BRANCH and event.count > 0
    return costs


@dataclass(frozen=True)
class Design:
    """The hardware's parameters the model is run with."""

    rank_latency: int = 3  # cycles from a rank lookup's issue to its result
    record_latency: int = 2  # the same for a run record
    record_ports: int = 2  # run records read per cycle: both ports of the URAMs
    walkers: int = 8  # events walked at once, each a chain of record reads
    rotation: bool = True  # event n goes to walker n mod walkers (no reorder buffer), else the first free
    table_read: int = 40  # cycles of a DDR4 read
    serial: int = 8  # fixed cycles of a serial event
    instructions_per_cycle: float = 0.0  # the core's, per drain cycle; 0: events wait at the input

    def label(self) -> str:
        order = "rotation" if self.rotation else "first free"
        return (
            f"rank {self.rank_latency}, records {self.record_latency} x{self.record_ports}, "
            f"{self.walkers} walkers ({order})"
        )


@dataclass
class Result:
    cycles: int = 0
    events: int = 0
    record_reads: int = 0
    lookups: int = 0
    arrived: float = 0.0  # when the last event arrived (with instructions_per_cycle)
    queued: int = 0  # the most events waiting at the input (with instructions_per_cycle)

    @property
    def per_event(self) -> float:
        return self.cycles / max(self.events, 1)


class Machine:
    """The pipeline's state while events go through it."""

    def __init__(self, design: Design) -> None:
        self.design = design
        self.rank_free = 0  # the first cycle the rank can take a lookup
        self.port: Counter[int] = Counter()  # record reads issued per cycle
        self.walkers = [0] * design.walkers  # when each walker is free
        self.turn = -1
        self.last_done = 0  # the previous event's chain
        self.all_done = 0  # every chain so far
        self.out = 0  # the cycle the last item left
        self.started = 0  # when the last event left the input queue (in order)
        self.result = Result()

    def serial(self, cost: Cost, arrival: int) -> int:
        """A serial event: after everything before it, alone."""
        design = self.design
        start = max(self.all_done, self.out, arrival, self.started)
        done = (
            start
            + design.serial
            + cost.lookups * design.rank_latency
            + cost.records * design.record_latency
            + cost.table * design.table_read
        )
        self.rank_free = max(self.rank_free, done)
        self.walkers = [max(free, done) for free in self.walkers]  # keeps a heap a heap
        self.last_done = self.all_done = self.out = done
        self.result.lookups += cost.lookups
        return start

    def walker(self) -> int:
        if self.design.rotation:
            self.turn = (self.turn + 1) % self.design.walkers
            return self.walkers[self.turn]
        return heapq.heappop(self.walkers)

    def release(self, done: int) -> None:
        if self.design.rotation:
            self.walkers[self.turn] = done
        else:
            heapq.heappush(self.walkers, done)

    def chain(self, ready: int, records: int) -> int:
        """Record reads one after the other from ready, each on a free port; when the last is done."""
        design = self.design
        for _ in range(records):
            cycle = ready
            while self.port[cycle] >= design.record_ports:
                cycle += 1
            self.port[cycle] += 1
            ready = cycle + design.record_latency
        self.result.record_reads += records
        return ready

    def walk(self, cost: Cost, arrival: int) -> int:
        """An event walked by its walker: its lookup (unless it starts where the last walk ended),
        then its records."""
        walker = max(self.walker(), arrival, self.started)
        if cost.carried:
            start = ready = max(walker, self.last_done)
        else:
            start = max(self.rank_free, walker)
            self.rank_free = start + 1
            ready = start + self.design.rank_latency
            self.result.lookups += 1
        done = self.chain(ready, cost.records)
        self.release(done)
        self.last_done = done
        self.all_done = max(self.all_done, done)
        self.out = max(self.out + 1, done)
        return start

    def forget(self) -> None:
        """Drops the cycles no read can be issued at any more."""
        oldest = min(self.walkers)
        for cycle in [c for c in self.port if c < oldest]:
            del self.port[cycle]


def simulate(costs: list[Cost], design: Design) -> Result:
    """The cycles the events take through the pipeline, and with instructions_per_cycle the input
    queue's peak; the queues are otherwise unbounded."""
    # Events enter in order, at most one a cycle; each takes a rank lookup (one a cycle, in order),
    # then its chain of run records on its walker, each read waiting for the one before; its item
    # leaves in order, at most one a cycle. A serial event waits for everything before it. With
    # instructions_per_cycle, an event arrives once the core has run its instructions.
    machine = Machine(design)
    executed = 0  # instructions up to this event's end
    arrivals: list[float] = []
    starts: list[int] = []  # when each event left the input queue
    for n, cost in enumerate(costs):
        executed += cost.instructions
        arrival = executed / design.instructions_per_cycle if design.instructions_per_cycle else 0.0
        arrivals.append(arrival)
        step = machine.serial if cost.serial else machine.walk
        machine.started = step(cost, math.ceil(arrival))
        starts.append(machine.started)
        if n % 4096 == 0:
            machine.forget()
    result = machine.result
    result.events = len(costs)
    result.cycles = max(machine.all_done, machine.out)
    if design.instructions_per_cycle and costs:
        result.arrived = arrivals[-1]
        left = 0  # events that have left the queue by the current arrival
        for n, arrival in enumerate(arrivals):
            while left < n and starts[left] <= arrival:
                left += 1
            result.queued = max(result.queued, n - left)
    return result
