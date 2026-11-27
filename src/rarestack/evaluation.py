"""Where do the planted implants rank, with and without canonicalisation?"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rarestack.findings import KIND_HASH
from rarestack.score import ScoredRow

TOP_K = 10


@dataclass(frozen=True, slots=True)
class TruthItem:
    id: str
    label: str
    hosts: frozenset[str]
    pattern: re.Pattern[str]
    hash_disagreement: bool

    def matches(self, row: ScoredRow) -> bool:
        """A row is the planted item if it covers a planted host and its key fits the pattern."""
        if self.hash_disagreement and row.kind != KIND_HASH:
            return False
        if not (self.hosts & row.hosts):
            return False
        return bool(self.pattern.search(row.key.text))


def load_truth(path: Path) -> list[TruthItem]:
    return parse_truth(json.loads(Path(path).read_text(encoding="utf-8")))


def parse_truth(data: dict[str, Any]) -> list[TruthItem]:
    return [
        TruthItem(
            id=item["id"],
            label=item.get("label", item["id"]),
            hosts=frozenset(h.lower() for h in item["hosts"]),
            pattern=re.compile(item["pattern"], re.IGNORECASE),
            hash_disagreement=bool(item.get("hash_disagreement", False)),
        )
        for item in data["items"]
    ]


@dataclass(frozen=True, slots=True)
class ItemRank:
    item: TruthItem
    with_canon: int | None
    without_canon: int | None


@dataclass(frozen=True, slots=True)
class EvalReport:
    ranks: tuple[ItemRank, ...]
    precision_with: float
    precision_without: float
    k: int

    def top_k_count(self, canonical: bool) -> int:
        pick = (lambda r: r.with_canon) if canonical else (lambda r: r.without_canon)
        return sum(1 for r in self.ranks if (pick(r) or self.k + 1) <= self.k)


def best_rank(rows: Sequence[ScoredRow], item: TruthItem) -> int | None:
    """1-based rank of the best row that matches the item, or None if nothing matches."""
    for index, row in enumerate(rows, start=1):
        if item.matches(row):
            return index
    return None


def precision_at(rows: Sequence[ScoredRow], items: Sequence[TruthItem], k: int = TOP_K) -> float:
    top = rows[:k]
    if not top:
        return 0.0
    return sum(1 for row in top if any(i.matches(row) for i in items)) / len(top)


def evaluate(
    with_canon: Sequence[ScoredRow],
    without_canon: Sequence[ScoredRow],
    items: Sequence[TruthItem],
    k: int = TOP_K,
) -> EvalReport:
    ranks = tuple(ItemRank(i, best_rank(with_canon, i), best_rank(without_canon, i)) for i in items)
    return EvalReport(
        ranks, precision_at(with_canon, items, k), precision_at(without_canon, items, k), k
    )


def _cell(rank: int | None) -> str:
    return "not found" if rank is None else str(rank)


def render_eval(report: EvalReport) -> str:
    width = max([len(r.item.id) for r in report.ranks] + [len("planted item")])
    lines = [f"{'planted item':<{width}}  {'hosts':>5}  {'with canon':>10}  {'without canon':>13}"]
    lines.append("-" * len(lines[0]))
    for r in report.ranks:
        lines.append(
            f"{r.item.id:<{width}}  {len(r.item.hosts):>5}  "
            f"{_cell(r.with_canon):>10}  {_cell(r.without_canon):>13}"
        )
    lines.append("-" * len(lines[0]))
    label = f"planted items in top {report.k}"
    lines.append(
        f"{label:<{width}}  {'':>5}  {report.top_k_count(True):>10}  "
        f"{report.top_k_count(False):>13}"
    )
    label = f"precision@{report.k}"
    lines.append(
        f"{label:<{width}}  {'':>5}  {report.precision_with:>10.2f}  "
        f"{report.precision_without:>13.2f}"
    )
    return "\n".join(lines)
