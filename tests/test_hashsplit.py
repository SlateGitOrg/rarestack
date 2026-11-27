from __future__ import annotations

from rarestack.canon import Key
from rarestack.hashsplit import split_stack
from rarestack.models import Entry
from rarestack.stack import Stack, build_stacks

KEY = Key("services", "loc", "img", "launch")


def entry(host: str, sha: str, image: str = "img") -> Entry:
    return Entry(host, "loc", "e", True, "Services", "", "", "", image, "", "launch", "", sha, "")


def stack_of(hashes: dict[str, str]) -> Stack:
    s = Stack(KEY)
    for host, sha in hashes.items():
        s.members[host] = [entry(host, sha)]
    return s


def test_minority_hashes_become_separate_groups():
    hashes = {f"h{i:02d}": "aa" for i in range(18)} | {"h18": "bb", "h19": "cc"}
    split = split_stack(stack_of(hashes))
    assert split.majority_sha256 == "aa"
    assert split.minority == {"bb": frozenset({"h18"}), "cc": frozenset({"h19"})}
    assert len(split.residual_hosts) == 18


def test_exactly_eighty_percent_splits():
    hashes = {f"h{i}": "aa" for i in range(8)} | {"h8": "bb", "h9": "bb"}
    assert split_stack(stack_of(hashes)).minority == {"bb": frozenset({"h8", "h9"})}


def test_below_eighty_percent_is_a_legitimate_version_spread():
    hashes = {f"h{i}": "aa" for i in range(7)} | {f"x{i}": "bb" for i in range(3)}
    split = split_stack(stack_of(hashes))
    assert split.minority == {}
    assert len(split.residual_hosts) == 10


def test_threshold_is_configurable():
    hashes = {f"h{i}": "aa" for i in range(7)} | {f"x{i}": "bb" for i in range(3)}
    assert split_stack(stack_of(hashes), majority=0.7).minority


def test_hosts_without_a_hash_count_against_the_majority():
    hashes = {f"h{i}": "aa" for i in range(7)} | {"n1": "", "n2": "", "n3": "", "h9": "bb"}
    split = split_stack(stack_of(hashes))
    assert split.minority == {}


def test_single_host_and_unhashed_keys_never_split():
    assert split_stack(stack_of({"h": "aa"})).minority == {}
    assert split_stack(stack_of({"h": ""})).majority_sha256 is None


def test_tie_for_the_top_hash_does_not_split():
    assert split_stack(stack_of({"a": "aa", "b": "bb"})).minority == {}


def test_canonicalisation_never_merges_hashes():
    fleet = {
        "h1": [entry("h1", "aa", r"C:\Users\ann\AppData\1.2.3\x.exe")],
        "h2": [entry("h2", "bb", r"C:\Users\bob\AppData\4.5.6\x.exe")],
    }
    (stack,) = build_stacks(fleet, canonical=True)
    assert len(stack.hosts) == 2
    assert set(stack.by_sha256()) == {"aa", "bb"}
