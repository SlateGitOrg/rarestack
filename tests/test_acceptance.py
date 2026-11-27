"""Acceptance checks run against the seed-138 synthetic fleet."""

from __future__ import annotations

import random

import pytest

from rarestack.evaluation import evaluate, render_eval
from rarestack.findings import KIND_HASH, KIND_STACK
from rarestack.pipeline import analyze


def test_canonicalisation_puts_every_planted_item_in_the_top_ten(canon_rows, raw_rows, truth):
    report = evaluate(canon_rows, raw_rows, truth)
    print(render_eval(report))
    assert [r.with_canon for r in report.ranks if r.with_canon is None] == []
    assert all(r.with_canon <= 10 for r in report.ranks)
    assert report.top_k_count(True) == 4
    assert report.precision_with >= 0.4


def test_without_canonicalisation_at_most_one_planted_item_is_in_the_top_ten(
    canon_rows, raw_rows, truth
):
    report = evaluate(canon_rows, raw_rows, truth)
    assert report.top_k_count(False) <= 1
    assert report.precision_without < report.precision_with


def test_trojan_updater_is_a_two_host_hash_disagreement(canon_rows, fleet):
    trojans = [r for r in canon_rows if r.kind == KIND_HASH and "contoso" in r.key.image]
    assert len(trojans) == 1
    assert len(trojans[0].hosts) == 2
    assert trojans[0].finding.signer == ""
    assert trojans[0].components["hash"] > 0
    planted = next(i for i in fleet.truth["items"] if i["id"] == "trojan-updater")
    assert sorted(trojans[0].hosts) == planted["hosts"]


def test_genuine_updater_key_shows_378_hosts(canon_rows):
    genuine = [r for r in canon_rows if r.kind == KIND_STACK and "contoso" in r.key.image]
    assert len(genuine) == 1
    assert len(genuine[0].hosts) == 378
    assert genuine[0].finding.key_hosts == 380


def test_per_user_teams_entries_collapse_into_one_key(canon_run):
    _, stacks = canon_run
    teams = [s for s in stacks if s.key.image.endswith(r"microsoft\teams\current\teams.exe")]
    assert len(teams) == 1
    assert len(teams[0].hosts) >= 395
    assert "user-profile" in teams[0].rules_fired


def test_dev_tool_is_rare_fleet_wide_but_not_in_its_peer_group(canon_rows):
    dev = next(r for r in canon_rows if "litware ide" in r.key.image)
    assert len(dev.hosts) == 5
    assert dev.fleet_rarity > 0.5
    assert dev.peer.rarity == 0.0
    assert dev.peer.breakdown[0].department == "engineering"
    rank = canon_rows.index(dev) + 1
    assert rank > 10


def test_common_clickonce_noise_scores_below_every_planted_item(canon_rows, truth):
    noise = next(r for r in canon_rows if "ledgerlink" in r.key.image and len(r.hosts) == 300)
    report = evaluate(canon_rows, canon_rows, truth)
    planted_scores = [canon_rows[r.with_canon - 1].score for r in report.ranks]
    assert len(planted_scores) == 4
    assert noise.score < min(planted_scores) - 1.0
    assert noise.components["launch"] < 0.2


def test_finance_software_and_it_tools_stay_out_of_the_top_ten(canon_rows):
    top = " ".join(r.key.image for r in canon_rows[:10])
    assert "fabrikam" not in top
    assert "wintech" not in top


def test_score_components_sum_to_the_reported_score(canon_rows, raw_rows):
    for rows in (canon_rows, raw_rows):
        for row in rows:
            assert sum(row.components.values()) == pytest.approx(row.score, abs=1e-9)


def test_ranking_is_total(canon_rows, raw_rows):
    for rows in (canon_rows, raw_rows):
        ids = [r.finding.sort_id for r in rows]
        assert len(set(ids)) == len(ids)
        order = [(-r.score, *r.finding.sort_id) for r in rows]
        assert order == sorted(order)


def test_ranking_is_identical_under_shuffled_host_order(fleet, canon_rows):
    rng = random.Random(3)
    hosts = list(fleet.hosts)
    rng.shuffle(hosts)
    shuffled = {}
    for h in hosts:
        rows = list(fleet.hosts[h])
        rng.shuffle(rows)
        shuffled[h] = rows
    again = analyze(shuffled, fleet.inventory)

    def view(rows):
        return [(r.finding.sort_id, r.score, sorted(r.hosts), r.components) for r in rows]

    assert view(again) == view(canon_rows)


def test_raw_keys_are_unique_per_host_for_noise(raw_rows):
    singles = [r for r in raw_rows if "ledgerlink" in r.key.image.lower()]
    assert len(singles) == 300
    assert all(len(r.hosts) == 1 for r in singles)


def test_hash_agreeing_version_spread_is_not_flagged(canon_rows):
    flagged = {r.key.image for r in canon_rows if r.kind == KIND_HASH}
    assert not any("chrome" in image or "edge" in image or "teams" in image for image in flagged)
