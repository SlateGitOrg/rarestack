"""Turn stacks into findings: one row per key, plus one per disagreeing minority hash."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from rarestack.canon import Key
from rarestack.hashsplit import DEFAULT_MAJORITY, split_stack
from rarestack.models import Entry
from rarestack.stack import Stack

KIND_STACK = "stack"
KIND_HASH = "hash disagreement"


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    key: Key
    hosts: frozenset[str]
    sha256: str
    key_hosts: int
    signer: str
    rules: tuple[str, ...]

    @property
    def sort_id(self) -> tuple[str, str, str]:
        return (self.key.text, self.kind, self.sha256)


def majority_signer(entries: Iterable[Entry]) -> str:
    counts = Counter(e.signer for e in entries)
    if not counts:
        return ""
    return min(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]


def findings_for_stack(stack: Stack, majority: float = DEFAULT_MAJORITY) -> list[Finding]:
    split = split_stack(stack, majority)
    all_hosts = stack.hosts

    def entries_of(hosts: Iterable[str], sha: str | None = None) -> list[Entry]:
        return [e for h in hosts for e in stack.members[h] if sha is None or e.sha256 == sha]

    found = [
        Finding(
            KIND_STACK,
            stack.key,
            split.residual_hosts,
            "",
            len(all_hosts),
            majority_signer(entries_of(split.residual_hosts)),
            stack.rules_fired,
        )
    ]
    for sha, hosts in split.minority.items():
        found.append(
            Finding(
                KIND_HASH,
                stack.key,
                hosts,
                sha,
                len(all_hosts),
                majority_signer(entries_of(hosts, sha)),
                stack.rules_fired,
            )
        )
    return found


def build_findings(stacks: Iterable[Stack], majority: float = DEFAULT_MAJORITY) -> list[Finding]:
    return [f for s in stacks for f in findings_for_stack(s, majority)]
