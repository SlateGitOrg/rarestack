from __future__ import annotations

import random

import pytest

from rarestack.models import Entry, Inventory
from rarestack.peer import group_sizes, peer_rarity
from rarestack.stack import build_stacks


def entry(host: str, image: str, *, enabled: bool = True, sha: str = "", signer: str = "") -> Entry:
    return Entry(
        host, "HKLM\\Run", "e", enabled, "Logon", "", "", "", image, "", image, "", sha, signer
    )


def test_disabled_entries_are_not_persistence():
    fleet = {"a": [entry("a", "x.exe", enabled=False)], "b": [entry("b", "x.exe")]}
    (stack,) = build_stacks(fleet)
    assert stack.hosts == frozenset({"b"})


def test_two_entries_on_one_host_count_once():
    fleet = {"a": [entry("a", "x.exe"), entry("a", "x.exe")]}
    (stack,) = build_stacks(fleet)
    assert len(stack.hosts) == 1


def test_substacks_by_hash_and_signer_are_sorted_by_size():
    fleet = {
        "a": [entry("a", "x.exe", sha="h1", signer="V")],
        "b": [entry("b", "x.exe", sha="h1", signer="V")],
        "c": [entry("c", "x.exe", sha="h2", signer="")],
    }
    (stack,) = build_stacks(fleet)
    assert {k: len(v) for k, v in stack.by_sha256().items()} == {"h1": 2, "h2": 1}
    assert list(stack.by_signer()) == ["V", ""]


def test_per_user_paths_collapse_only_when_canonicalised():
    fleet = {
        "a": [entry("a", r"C:\Users\ann\AppData\Local\t\1.2.3\t.exe")],
        "b": [entry("b", r"C:\Users\bob\AppData\Local\t\1.2.4\t.exe")],
    }
    assert len(build_stacks(fleet, canonical=True)) == 1
    assert len(build_stacks(fleet, canonical=False)) == 2


def test_stacks_do_not_depend_on_host_order():
    fleet = {h: [entry(h, rf"C:\Users\{h}x\a\1.2.3\t.exe")] for h in "abcdef"}
    shuffled = dict(random.Random(1).sample(sorted(fleet.items()), k=len(fleet)))
    first = [(s.key, sorted(s.hosts)) for s in build_stacks(fleet)]
    second = [(s.key, sorted(s.hosts)) for s in build_stacks(shuffled)]
    assert first == second


def inventory() -> Inventory:
    depts = {f"e{i}": "eng" for i in range(100)} | {f"s{i}": "sales" for i in range(50)}
    return Inventory(depts)


def test_peer_rarity_zero_when_enough_of_the_department_has_it():
    inv = inventory()
    sizes = group_sizes(inv.departments, inv)
    result = peer_rarity({f"e{i}" for i in range(3)}, sizes, inv, floor=0.03)
    assert result.rarity == 0.0


def test_peer_rarity_for_a_single_peer():
    inv = inventory()
    sizes = group_sizes(inv.departments, inv)
    result = peer_rarity({"e1"}, sizes, inv, floor=0.03)
    assert result.rarity == pytest.approx(1 - (1 / 100) / 0.03)
    assert result.breakdown[0].department == "eng"


def test_peer_rarity_is_host_weighted_across_departments():
    inv = inventory()
    sizes = group_sizes(inv.departments, inv)
    result = peer_rarity({"e1", "s1", "s2"}, sizes, inv, floor=0.03)
    eng = 1 - (1 / 100) / 0.03
    sales = max(0.0, 1 - (2 / 50) / 0.03)
    assert result.rarity == pytest.approx((eng + 2 * sales) / 3)


def test_small_department_floor_is_a_share_so_one_host_is_not_rare():
    """Known limit: in a 20-host department one host is 5%, above the 3% floor."""
    inv = Inventory({f"it{i}": "it" for i in range(20)})
    sizes = group_sizes(inv.departments, inv)
    assert peer_rarity({"it0"}, sizes, inv).rarity == 0.0


def test_hosts_missing_from_the_inventory_pool_into_unknown():
    inv = Inventory({"a": "eng"})
    assert inv.department("ghost") == "unknown"
    assert inv.department("other") == "unknown"
    sizes = group_sizes(["a", "ghost", "other"], inv)
    assert sizes == {"eng": 1, "unknown": 2}


def test_disabled_only_entry_never_forms_a_stack():
    fleet = {"a": [entry("a", "x.exe", enabled=False)]}
    assert build_stacks(fleet) == []
