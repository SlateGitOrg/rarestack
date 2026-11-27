"""End to end: fleet of entries plus inventory in, ranked scored findings out."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from rarestack.findings import build_findings
from rarestack.models import Entry, Inventory
from rarestack.peer import group_sizes
from rarestack.score import ScoredRow, Weights, load_weights, rank_rows, score_finding
from rarestack.stack import Stack, build_stacks


def analyze(
    fleet: Mapping[str, Sequence[Entry]],
    inventory: Inventory,
    *,
    canonical: bool = True,
    weights: Weights | None = None,
) -> list[ScoredRow]:
    rows, _ = analyze_with_stacks(fleet, inventory, canonical=canonical, weights=weights)
    return rows


def analyze_with_stacks(
    fleet: Mapping[str, Sequence[Entry]],
    inventory: Inventory,
    *,
    canonical: bool = True,
    weights: Weights | None = None,
) -> tuple[list[ScoredRow], list[Stack]]:
    w = weights or load_weights()
    stacks = build_stacks(fleet, canonical=canonical)
    findings = build_findings(stacks, w.hash_majority)
    sizes = group_sizes(fleet, inventory)
    rows = [score_finding(f, len(fleet), sizes, inventory, w) for f in findings]
    return rank_rows(rows), stacks
