from __future__ import annotations

import pytest

from rarestack.ingest import (
    AUTORUNS_COLUMNS,
    IngestError,
    parse_autoruns,
    read_fleet,
    read_host_file,
    read_inventory,
)

HEADER = ",".join(f'"{c}"' for c in AUTORUNS_COLUMNS)
ROW = (
    r'"HKCU\Run","Teams","enabled","Logon","alice","Chat","Microsoft",'
    r'"C:\x\Teams.exe","1.0","C:\x\Teams.exe --go","ABCD","EF01","Microsoft Corporation"'
)


def test_parses_all_thirteen_columns():
    (entry,) = parse_autoruns(f"{HEADER}\n{ROW}\n", "h-1")
    assert entry.host == "h-1"
    assert entry.location == r"HKCU\Run"
    assert entry.entry == "Teams"
    assert entry.enabled is True
    assert entry.category == "Logon"
    assert entry.profile == "alice"
    assert entry.company == "Microsoft"
    assert entry.image_path == r"C:\x\Teams.exe"
    assert entry.version == "1.0"
    assert entry.launch_string == r"C:\x\Teams.exe --go"
    assert entry.md5 == "abcd"
    assert entry.sha256 == "ef01"
    assert entry.signer == "Microsoft Corporation"


@pytest.mark.parametrize(
    ("value", "enabled"), [("enabled", True), ("", True), ("disabled", False), ("FALSE", False)]
)
def test_enabled_column(value, enabled):
    row = ROW.replace('"enabled"', f'"{value}"')
    (entry,) = parse_autoruns(f"{HEADER}\n{row}\n", "h")
    assert entry.enabled is enabled


def test_missing_required_column_is_reported():
    with pytest.raises(IngestError, match="Launch String"):
        parse_autoruns('"Entry Location","Category","Image Path"\n"a","b","c"\n', "h", "x.csv")


def test_blank_rows_are_skipped():
    assert len(parse_autoruns(f"{HEADER}\n{ROW}\n,,,,,,,,,,,,\n", "h")) == 1


def test_utf16_listing_is_decoded(tmp_path):
    path = tmp_path / "WKS-01.csv"
    path.write_bytes(f"{HEADER}\n{ROW}\n".encode("utf-16"))
    (entry,) = read_host_file(path)
    assert entry.host == "wks-01"
    assert entry.entry == "Teams"


def test_utf8_bom_listing_is_decoded(tmp_path):
    path = tmp_path / "a.csv"
    path.write_bytes(b"\xef\xbb\xbf" + f"{HEADER}\n{ROW}\n".encode())
    assert read_host_file(path)[0].category == "Logon"


def test_read_fleet_uses_sorted_file_stems(tmp_path):
    for name in ("B-2", "A-1"):
        (tmp_path / f"{name}.csv").write_text(f"{HEADER}\n{ROW}\n", encoding="utf-8")
    assert list(read_fleet(tmp_path)) == ["a-1", "b-2"]


def test_read_fleet_rejects_empty_directory(tmp_path):
    with pytest.raises(IngestError, match="no .csv files"):
        read_fleet(tmp_path)


def test_inventory_columns_and_unknown_host(tmp_path):
    path = tmp_path / "inv.csv"
    path.write_text("Host,Department,OS_Build\nFIN-1,Finance,10.0.19045\n", encoding="utf-8")
    inv = read_inventory(path)
    assert inv.department("fin-1") == "finance"
    assert inv.os_builds["fin-1"] == "10.0.19045"
    assert inv.department("nobody") == "unknown"


def test_inventory_needs_department(tmp_path):
    path = tmp_path / "inv.csv"
    path.write_text("host,os_build\na,1\n", encoding="utf-8")
    with pytest.raises(IngestError, match="department"):
        read_inventory(path)
