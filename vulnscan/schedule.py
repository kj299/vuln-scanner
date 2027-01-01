"""Decide which hunt tasks are worth running next.

Every hunter suggests follow-up tasks without knowing what other hunters were given,
so most suggestions repeat work already done, in different words. The ledger
recognises those by the lines of code a task names, and the rounds after the first
share their budget between kinds of task so that none of them starves the others.
"""

from __future__ import annotations

import re

from . import inventory, weaknesses
from .models import HuntTask
from .repo import Repo

REPEAT = 0.6  # a task is a repeat when this share of the lines it names was already hunted
MAX_RANGE = 400
RANGE = re.compile(r"(?<![\w.])(\d{1,6})\s*[-\u2013]\s*(\d{1,6})(?![\w.])")
SINGLE = re.compile(r"(?<![\w.'\"-])(\d{1,6})(?![\w.])")


def weakness_class(attack_class: str) -> str:
    """One name per weakness, however the agent phrased it."""
    known = weaknesses.find(attack_class)
    return known.name.lower() if known else " ".join(attack_class.lower().split())


def key(task: HuntTask) -> tuple[str, str]:
    return weakness_class(task.attack_class), task.scope.lower()


class Ledger:
    """Which lines each weakness class has already been hunted in."""

    def __init__(self, repo: Repo):
        self._repo = repo
        self._lengths: dict[str, int] = {}
        self._keys: set[tuple[str, str]] = set()
        self._lines: dict[str, set[tuple[str, int]]] = {}
        self._variants: set[str] = set()
        self._footprints: dict[str, set[tuple[str, int]]] = {}

    def _length(self, file: str) -> int:
        if file not in self._lengths:
            try:
                self._lengths[file] = len(self._repo.lines(file))
            except OSError:
                self._lengths[file] = 0
        return self._lengths[file]

    def footprint(self, task: HuntTask) -> set[tuple[str, int]]:
        """The (file, line) pairs a task's scope names. Empty when it names no lines."""
        scope = task.scope.lower()
        if scope not in self._footprints:
            self._footprints[scope] = self._named(scope)
        return self._footprints[scope]

    def _named(self, scope: str) -> set[tuple[str, int]]:
        files = [f for f in self._repo.files
                 if f.rsplit("/", 1)[-1].lower() in scope and inventory.names(f, scope)]
        if not files:
            return set()
        numbers: set[int] = set()
        for low, high in RANGE.findall(scope):
            low, high = int(low), int(high)
            numbers.update(range(low, high + 1) if 0 <= high - low <= MAX_RANGE else (low, high))
        numbers.update(int(n) for n in SINGLE.findall(RANGE.sub(" ", scope)))
        return {(f, n) for f in files for n in numbers if 1 <= n <= self._length(f)}

    def done(self, task: HuntTask, variant: bool = False) -> bool:
        kind = weakness_class(task.attack_class)
        if variant:
            # A variant hunt searches everywhere, so one for each weakness class is enough.
            return kind in self._variants
        if key(task) in self._keys:
            return True
        named = self.footprint(task)
        return bool(named) and len(named & self._lines.get(kind, set())) >= REPEAT * len(named)

    def add(self, task: HuntTask, variant: bool = False) -> None:
        kind = weakness_class(task.attack_class)
        self._keys.add(key(task))
        if variant:
            self._variants.add(kind)
        else:
            self._lines.setdefault(kind, set()).update(self.footprint(task))


class Queue:
    """Tasks waiting to run, in three pools that take turns. The plan gets every other turn."""

    def __init__(self, ledger: Ledger, planned: list[HuntTask]):
        self.ledger = ledger
        self.planned = list(planned)  # from reconnaissance and the pattern scan
        self.variants: list[HuntTask] = []  # look-alikes of confirmed findings
        self.gaps: list[HuntTask] = []  # suggested by hunters
        self.repeats = 0

    def _next(self, pool: list[HuntTask], variant: bool) -> HuntTask | None:
        while pool:
            task = pool.pop(0)
            if not self.ledger.done(task, variant):
                self.ledger.add(task, variant)
                return task
            self.repeats += 1
        return None

    def take(self, count: int) -> list[HuntTask]:
        """The next tasks to run, repeats left out."""
        chosen: list[HuntTask] = []
        while len(chosen) < count and (self.planned or self.variants or self.gaps):
            for pool, variant in ((self.planned, False), (self.variants, True),
                                  (self.planned, False), (self.gaps, False)):
                if len(chosen) < count and (task := self._next(pool, variant)):
                    chosen.append(task)
        return chosen

    def rest(self) -> list[HuntTask]:
        """What never ran, without the repeats."""
        return self.take(len(self.planned) + len(self.variants) + len(self.gaps))
