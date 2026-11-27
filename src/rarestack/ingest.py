"""Readers and writers for autorunsc-style CSV listings and the asset inventory."""

from __future__ import annotations

import codecs
import csv
import io
from collections.abc import Iterable
from pathlib import Path

from rarestack.models import Entry, Inventory

AUTORUNS_COLUMNS = (
    "Entry Location",
    "Entry",
    "Enabled",
    "Category",
    "Profile",
    "Description",
    "Company",
    "Image Path",
    "Version",
    "Launch String",
    "MD5",
    "SHA-256",
    "Signer",
)
REQUIRED_COLUMNS = ("Entry Location", "Category", "Image Path", "Launch String")
INVENTORY_COLUMNS = ("host", "department", "os_build")
_DISABLED = {"disabled", "false", "no", "0", "unchecked"}


class IngestError(ValueError):
    """Raised when an input file does not look like what the reader expects."""


def read_text(path: Path) -> str:
    """Decode a file, honouring the UTF-16 and UTF-8 byte order marks autoruns can emit."""
    raw = path.read_bytes()
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def parse_enabled(value: str) -> bool:
    return value.strip().lower() not in _DISABLED


def host_id(name: str) -> str:
    return name.strip().lower()


def parse_autoruns(text: str, host: str, source: str = "<text>") -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fields = {(name or "").strip().lower(): name for name in reader.fieldnames or []}
    missing = [c for c in REQUIRED_COLUMNS if c.lower() not in fields]
    if missing:
        raise IngestError(f"{source}: missing column(s) {', '.join(missing)}")

    def cell(row: dict[str, str], column: str) -> str:
        source_name = fields.get(column.lower())
        return (row.get(source_name) or "").strip() if source_name else ""

    entries: list[Entry] = []
    for row in reader:
        if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
            continue
        entries.append(
            Entry(
                host=host,
                location=cell(row, "Entry Location"),
                entry=cell(row, "Entry"),
                enabled=parse_enabled(cell(row, "Enabled")),
                category=cell(row, "Category"),
                profile=cell(row, "Profile"),
                description=cell(row, "Description"),
                company=cell(row, "Company"),
                image_path=cell(row, "Image Path"),
                version=cell(row, "Version"),
                launch_string=cell(row, "Launch String"),
                md5=cell(row, "MD5").lower(),
                sha256=cell(row, "SHA-256").lower(),
                signer=cell(row, "Signer"),
            )
        )
    return entries


def read_host_file(path: Path) -> list[Entry]:
    return parse_autoruns(read_text(path), host_id(path.stem), str(path.name))


def read_fleet(directory: Path) -> dict[str, list[Entry]]:
    """Read every ``<host>.csv`` in a directory; the file stem is the host id."""
    files = sorted(Path(directory).glob("*.csv"))
    if not files:
        raise IngestError(f"{directory}: no .csv files found")
    return {host_id(f.stem): read_host_file(f) for f in files}


def read_inventory(path: Path) -> Inventory:
    reader = csv.DictReader(io.StringIO(read_text(Path(path)), newline=""))
    fields = {(name or "").strip().lower(): name for name in reader.fieldnames or []}
    for column in ("host", "department"):
        if column not in fields:
            raise IngestError(f"{path}: inventory needs a '{column}' column")
    departments: dict[str, str] = {}
    builds: dict[str, str] = {}
    for row in reader:
        host = host_id(row[fields["host"]] or "")
        if not host:
            continue
        departments[host] = (row[fields["department"]] or "").strip().lower() or "unknown"
        if "os_build" in fields:
            builds[host] = (row[fields["os_build"]] or "").strip()
    return Inventory(departments, builds)


def write_autoruns(path: Path, entries: Iterable[Entry]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(AUTORUNS_COLUMNS)
        for e in entries:
            writer.writerow(
                [
                    e.location,
                    e.entry,
                    "enabled" if e.enabled else "disabled",
                    e.category,
                    e.profile,
                    e.description,
                    e.company,
                    e.image_path,
                    e.version,
                    e.launch_string,
                    e.md5,
                    e.sha256,
                    e.signer,
                ]
            )


def write_inventory(path: Path, inventory: Inventory) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(INVENTORY_COLUMNS)
        for host in sorted(inventory.departments):
            writer.writerow([host, inventory.departments[host], inventory.os_builds.get(host, "")])
