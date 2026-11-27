from __future__ import annotations

import json
from collections import Counter

from rarestack.ingest import read_fleet, read_inventory
from rarestack.synth import generate_fleet, write_fleet


def test_fleet_shape(fleet):
    assert len(fleet.hosts) == 400
    counts = Counter(fleet.inventory.departments.values())
    assert counts == {"finance": 120, "engineering": 160, "sales": 100, "it": 20}
    mean = sum(len(rows) for rows in fleet.hosts.values()) / 400
    assert 110 <= mean <= 130


def test_users_are_unique_per_host(fleet):
    assert len(set(fleet.users.values())) == 400


def test_generation_is_deterministic():
    a, b = generate_fleet(7), generate_fleet(7)
    assert a.hosts == b.hosts
    assert a.truth == b.truth
    assert generate_fleet(8).truth != a.truth


def test_planted_item_sizes(fleet):
    sizes = {i["id"]: len(i["hosts"]) for i in fleet.truth["items"]}
    assert sizes == {
        "run-key-svchost": 3,
        "trojan-updater": 2,
        "encoded-powershell-task": 4,
        "wmi-consumer": 1,
    }


def test_updater_is_on_every_non_it_host(fleet):
    hosts = {
        h
        for h, rows in fleet.hosts.items()
        if any(r.image_path.endswith(r"Contoso\Update\updater.exe") for r in rows)
    }
    assert len(hosts) == 380
    assert all(fleet.inventory.department(h) != "it" for h in hosts)


def test_noise_populations(fleet):
    clickonce = sum(
        any("ClickOnce" in r.entry or r.entry == "LedgerLink" for r in rows)
        for rows in fleet.hosts.values()
    )
    agents = sum(
        any(r.entry.startswith("\\InvAgent") for r in rows) for rows in fleet.hosts.values()
    )
    assert clickonce == 300
    assert agents == 400


def test_raw_noise_is_unique_per_host(fleet):
    images = [
        r.image_path for rows in fleet.hosts.values() for r in rows if "InvAgent" in r.image_path
    ]
    assert len(set(images)) == len(images)


def test_csv_round_trip(tmp_path):
    fleet = generate_fleet(138)
    write_fleet(fleet, tmp_path)
    loaded = read_fleet(tmp_path / "hosts")
    assert loaded == fleet.hosts
    assert read_inventory(tmp_path / "inventory.csv") == fleet.inventory
    assert json.loads((tmp_path / "truth.json").read_text())["seed"] == 138
