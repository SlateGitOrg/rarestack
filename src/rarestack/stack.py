"""Least-frequency stacking: count hosts per persistence key, with sub-stacks."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from rarestack.canon import RULE_NAMES, HostContext, Key, canonical_key, raw_key
from rarestack.models import Entry


@dataclass
class Stack:
    """All entries that share a key, grouped by host."""

    key: Key
    members: dict[str, list[Entry]] = field(default_factory=dict)
    rules: set[str] = field(default_factory=set)

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(self.members)

    @property
    def rules_fired(self) -> tuple[str, ...]:
        return tuple(name for name in RULE_NAMES if name in self.rules)

    def by_sha256(self) -> dict[str, frozenset[str]]:
        """Hosts per SHA-256, largest group first, then by hash. Empty hashes are ignored."""
        groups: dict[str, set[str]] = {}
        for host, entries in self.members.items():
            for e in entries:
                if e.sha256:
                    groups.setdefault(e.sha256, set()).add(host)
        ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        return {sha: frozenset(hosts) for sha, hosts in ordered}

    def by_signer(self) -> dict[str, frozenset[str]]:
        groups: dict[str, set[str]] = {}
        for host, entries in self.members.items():
            for e in entries:
                groups.setdefault(e.signer, set()).add(host)
        ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        return {signer: frozenset(hosts) for signer, hosts in ordered}


def build_stacks(fleet: Mapping[str, Sequence[Entry]], *, canonical: bool = True) -> list[Stack]:
    """Stack every enabled entry. Stacks come back sorted by key text, so output is stable."""
    stacks: dict[Key, Stack] = {}
    for host in sorted(fleet):
        entries = [e for e in fleet[host] if e.enabled]
        ctx = HostContext.from_entries(host, entries) if canonical else None
        for e in entries:
            if ctx is not None:
                key, fired = canonical_key(e, ctx)
            else:
                key, fired = raw_key(e), ()
            stack = stacks.get(key)
            if stack is None:
                stack = stacks[key] = Stack(key)
            stack.members.setdefault(host, []).append(e)
            stack.rules.update(fired)
    return sorted(stacks.values(), key=lambda s: s.key.text)
