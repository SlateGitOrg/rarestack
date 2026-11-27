from __future__ import annotations

import re

import pytest

from rarestack.cli import main
from rarestack.synth import generate_fleet, write_fleet


def clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"[ \t]+", " ", text)


@pytest.fixture(scope="module")
def data_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("fleet")
    write_fleet(generate_fleet(138), out)
    return out


def run(capsys, *argv):
    code = main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, clean(captured.out), clean(captured.err)


def test_stack_command_lists_ranked_findings(capsys, data_dir):
    code, out, _ = run(
        capsys, "stack", data_dir / "hosts", "--inventory", data_dir / "inventory.csv", "--top", 5
    )
    assert code == 0
    assert "400 hosts" in out
    assert "[hash disagreement]" in out
    assert "contoso" in out


def test_stack_raw_flag_changes_the_mode(capsys, data_dir):
    _, out, _ = run(
        capsys,
        "stack",
        data_dir / "hosts",
        "--inventory",
        data_dir / "inventory.csv",
        "--raw",
        "--top",
        3,
    )
    assert "raw keys" in out


def test_show_prints_hosts_hashes_and_rules(capsys, data_dir):
    code, out, _ = run(
        capsys, "show", data_dir / "hosts", "contoso", "--inventory", data_dir / "inventory.csv"
    )
    assert code == 0
    assert "hosts: 380" in out
    assert "sha-256 sub-stacks:" in out
    assert "378 hosts" in out
    assert "2 hosts" in out
    assert "rules fired:" in out
    assert "hash disagreement" in out


def test_show_reports_rules_for_a_per_user_key(capsys, data_dir):
    _, out, _ = run(
        capsys,
        "show",
        data_dir / "hosts",
        r"teams\current\teams.exe | %userprofile%",
        "--inventory",
        data_dir / "inventory.csv",
    )
    assert "casefold, user-profile" in out


def test_show_rejects_ambiguous_and_missing_keys(capsys, data_dir):
    code, _, err = run(
        capsys, "show", data_dir / "hosts", "svchost", "--inventory", data_dir / "inventory.csv"
    )
    assert code == 1
    assert "be more specific" in err
    code, _, err = run(
        capsys,
        "show",
        data_dir / "hosts",
        "zzz-no-such-key",
        "--inventory",
        data_dir / "inventory.csv",
    )
    assert code == 1
    assert "no key matches" in err


def test_eval_prints_and_asserts_the_ranks(capsys, data_dir):
    code, out, _ = run(
        capsys,
        "eval",
        data_dir / "hosts",
        "--inventory",
        data_dir / "inventory.csv",
        "--truth",
        data_dir / "truth.json",
    )
    assert code == 0
    assert "planted items in top 10 4 1" in out
    assert re.search(r"trojan-updater 2 1 1", out)
    assert "precision@10" in out


def test_demo_runs_end_to_end(capsys):
    code, out, _ = run(capsys, "demo")
    assert code == 0
    assert "synthetic fleet (seed 138): 400 hosts" in out
    assert "planted items in top 10 4 1" in out
    assert "components sum to score" in out


def test_synth_writes_files(capsys, tmp_path):
    code, out, _ = run(capsys, "synth", tmp_path / "x")
    assert code == 0
    assert "wrote 400 hosts" in out
    assert (tmp_path / "x" / "truth.json").exists()


def test_bad_directory_is_a_clean_error(capsys, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    (tmp_path / "inv.csv").write_text("host,department\n", encoding="utf-8")
    code, _, err = run(capsys, "stack", empty, "--inventory", tmp_path / "inv.csv")
    assert code == 2
    assert "no .csv files" in err
