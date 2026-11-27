"""Hash disagreement: a key whose hosts almost all agree on one binary, plus a few that do not."""

from __future__ import annotations

from dataclasses import dataclass

from rarestack.stack import Stack

DEFAULT_MAJORITY = 0.8


@dataclass(frozen=True, slots=True)
class HashSplit:
    majority_sha256: str | None
    majority_hosts: frozenset[str]
    minority: dict[str, frozenset[str]]
    residual_hosts: frozenset[str]


def split_stack(stack: Stack, majority: float = DEFAULT_MAJORITY) -> HashSplit:
    """Split off every minority hash when the majority hash covers ``majority`` of the hosts.

    Hosts without any hash count against the majority. Below the threshold (a key with
    several legitimate versions) nothing is split. ``residual_hosts`` are the hosts that stay in
    the key's own row: those on the majority hash plus those with no hash at all.
    """
    groups = stack.by_sha256()
    hosts = stack.hosts
    if not groups:
        return HashSplit(None, frozenset(), {}, hosts)
    top_sha, top_hosts = next(iter(groups.items()))
    if len(top_hosts) < majority * len(hosts):
        return HashSplit(None, frozenset(), {}, hosts)
    minority = {
        sha: group - top_hosts
        for sha, group in groups.items()
        if sha != top_sha and group - top_hosts
    }
    moved = frozenset().union(*minority.values()) if minority else frozenset()
    return HashSplit(top_sha, top_hosts, minority, hosts - moved)
