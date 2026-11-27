"""Plain-text rendering of ranked findings and of one key in detail."""

from __future__ import annotations

from collections.abc import Sequence

from rarestack.canon import HostContext, canonical_key
from rarestack.models import Inventory
from rarestack.score import COMPONENT_ORDER, ScoredRow
from rarestack.stack import Stack

KEY_WIDTH = 78
_HEADERS = {
    "fleet_rarity": "fleet",
    "peer_rarity": "peer",
    "signer": "signer",
    "location": "loc",
    "launch": "launch",
    "hash": "hash",
}


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def render_rows(rows: Sequence[ScoredRow], limit: int, *, full_keys: bool = False) -> str:
    header = f"{'#':>3} {'score':>6} {'hosts':>5} " + " ".join(
        f"{_HEADERS[c]:>6}" for c in COMPONENT_ORDER
    )
    lines = [header + "  kind / key", "-" * (len(header) + 12)]
    for rank, row in enumerate(rows[:limit], start=1):
        parts = " ".join(f"{row.components[c]:>6.2f}" for c in COMPONENT_ORDER)
        key = (
            row.key.text if full_keys else _clip(f"{row.key.category} | {row.key.image}", KEY_WIDTH)
        )
        marker = "[hash disagreement] " if row.kind != "stack" else ""
        lines.append(f"{rank:>3} {row.score:>6.2f} {len(row.hosts):>5} {parts}  {marker}{key}")
    return "\n".join(lines)


def find_stacks(stacks: Sequence[Stack], query: str) -> list[Stack]:
    """Exact key match first, then a case-insensitive substring match."""
    exact = [s for s in stacks if s.key.text == query]
    if exact:
        return exact
    needle = query.lower()
    return [s for s in stacks if needle in s.key.text.lower()]


def render_show(
    stack: Stack, rows: Sequence[ScoredRow], inventory: Inventory, rank_of: dict[tuple, int]
) -> str:
    out = [f"key:   {stack.key.text}", f"hosts: {len(stack.hosts)}"]
    depts: dict[str, int] = {}
    for h in stack.hosts:
        depts[inventory.department(h)] = depts.get(inventory.department(h), 0) + 1
    out.append("departments: " + ", ".join(f"{d}={n}" for d, n in sorted(depts.items())))
    out.append("rules fired: " + (", ".join(stack.rules_fired) or "none"))
    out.append("")
    out.append("sha-256 sub-stacks:")
    for sha, hosts in stack.by_sha256().items():
        out.append(f"  {sha[:16]}  {len(hosts):>4} hosts")
    out.append("signer sub-stacks:")
    for signer, hosts in stack.by_signer().items():
        out.append(f"  {signer or '(unsigned)':<30}  {len(hosts):>4} hosts")
    out.append("")
    out.append("findings:")
    for row in rows:
        rank = rank_of.get(row.finding.sort_id)
        parts = ", ".join(f"{c}={row.components[c]:.2f}" for c in COMPONENT_ORDER)
        tag = row.kind + (f" {row.finding.sha256[:16]}" if row.finding.sha256 else "")
        out.append(f"  rank {rank}  score {row.score:.2f}  {tag}  hosts={len(row.hosts)}")
        out.append(f"    {parts}")
        if row.features:
            out.append(f"    launch features: {', '.join(row.features)}")
    out.append("")
    out.append("sample hosts (raw -> canonical):")
    for host in sorted(stack.members)[:3]:
        entry = stack.members[host][0]
        ctx = HostContext.from_entries(host, stack.members[host])
        key, _ = canonical_key(entry, ctx)
        out.append(f"  {host} ({inventory.department(host)})")
        out.append(f"    image:  {entry.image_path}")
        out.append(f"      ->    {key.image}")
        out.append(f"    launch: {entry.launch_string}")
        out.append(f"      ->    {key.launch}")
    names = sorted(stack.members)
    shown = ", ".join(names[:12]) + (" ..." if len(names) > 12 else "")
    out.append(f"hosts: {shown}")
    return "\n".join(out)
