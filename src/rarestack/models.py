"""Plain data types shared by every stage."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Entry:
    """One row of an autoruns-style listing, tied to the host it came from."""

    host: str
    location: str
    entry: str
    enabled: bool
    category: str
    profile: str
    description: str
    company: str
    image_path: str
    version: str
    launch_string: str
    md5: str
    sha256: str
    signer: str


@dataclass(frozen=True, slots=True)
class Inventory:
    """Asset inventory: department and OS build per host (host ids are lower case)."""

    departments: dict[str, str] = field(default_factory=dict)
    os_builds: dict[str, str] = field(default_factory=dict)

    def department(self, host: str) -> str:
        return self.departments.get(host.lower(), "unknown")
