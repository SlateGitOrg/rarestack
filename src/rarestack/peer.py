"""Peer-group stacking: how rare is a key inside each department?"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from rarestack.models import Inventory

DEFAULT_PEER_FLOOR = 0.03


@dataclass(frozen=True, slots=True)
class PeerBreakdown:
    department: str
    hosts: int
    group_size: int
    share: float
    rarity: float


@dataclass(frozen=True, slots=True)
class PeerResult:
    rarity: float
    breakdown: tuple[PeerBreakdown, ...]


def group_sizes(hosts: Iterable[str], inventory: Inventory) -> dict[str, int]:
    return dict(Counter(inventory.department(h) for h in hosts))


def peer_rarity(
    hosts: Iterable[str],
    sizes: dict[str, int],
    inventory: Inventory,
    floor: float = DEFAULT_PEER_FLOOR,
) -> PeerResult:
    """Host-weighted mean of per-department rarity.

    Inside a department, rarity is ``1 - min(1, share / floor)`` where ``share`` is the fraction
    of that department's hosts carrying the key: zero once at least ``floor`` of the peers have it.
    """
    present = Counter(inventory.department(h) for h in hosts)
    rows: list[PeerBreakdown] = []
    for dept in sorted(present):
        size = sizes.get(dept, present[dept])
        share = present[dept] / size
        rows.append(PeerBreakdown(dept, present[dept], size, share, 1.0 - min(1.0, share / floor)))
    total = sum(r.hosts for r in rows)
    if not total:
        return PeerResult(0.0, ())
    return PeerResult(sum(r.hosts * r.rarity for r in rows) / total, tuple(rows))
