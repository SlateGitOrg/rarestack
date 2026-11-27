"""Explainable scoring: a weighted sum of rarity, signer state, location, launch string, hashes."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from rarestack.canon import ENCODED_FLAG_PATTERN
from rarestack.findings import KIND_HASH, Finding
from rarestack.models import Inventory
from rarestack.peer import PeerResult, peer_rarity

COMPONENT_ORDER = ("fleet_rarity", "peer_rarity", "signer", "location", "launch", "hash")
PLACES = 4


class WeightsError(ValueError):
    """The weights file is missing a section or has a malformed value."""


@dataclass(frozen=True)
class Weights:
    fleet: float
    peer: float
    peer_floor: float
    hash_majority: float
    unsigned: float
    unknown: float
    trusted_signers: frozenset[str]
    location_default: float
    location_classes: dict[str, float]
    location_patterns: tuple[tuple[str, re.Pattern[str]], ...]
    launch_features: dict[str, float]
    hash_disagreement: float


def _section(data: Mapping[str, Any], name: str) -> Any:
    if name not in data:
        raise WeightsError(f"weights: missing '{name}'")
    return data[name]


def parse_weights(data: Mapping[str, Any]) -> Weights:
    try:
        rarity = _section(data, "rarity")
        signer = _section(data, "signer")
        risk = _section(data, "location_risk")
        classes = {str(k): float(v) for k, v in _section(risk, "classes").items()}
        patterns = []
        for item in _section(risk, "patterns"):
            if item["class"] not in classes:
                raise WeightsError(f"weights: pattern uses unknown class '{item['class']}'")
            patterns.append((item["class"], re.compile(item["match"], re.IGNORECASE)))
        return Weights(
            fleet=float(_section(rarity, "fleet")),
            peer=float(_section(rarity, "peer")),
            peer_floor=float(_section(data, "peer_floor")),
            hash_majority=float(_section(data, "hash_majority")),
            unsigned=float(_section(signer, "unsigned")),
            unknown=float(_section(signer, "unknown")),
            trusted_signers=frozenset(str(s).casefold() for s in _section(data, "trusted_signers")),
            location_default=float(_section(risk, "default")),
            location_classes=classes,
            location_patterns=tuple(patterns),
            launch_features={
                str(k): float(v) for k, v in _section(data, "launch_features").items()
            },
            hash_disagreement=float(_section(data, "hash_disagreement")),
        )
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        if isinstance(exc, WeightsError):
            raise
        raise WeightsError(f"weights: malformed value ({exc})") from exc


def load_weights(path: Path | None = None) -> Weights:
    """Load a weights YAML file, or the one shipped with the package."""
    if path is None:
        text = resources.files("rarestack").joinpath("weights.yaml").read_text(encoding="utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise WeightsError("weights: top level must be a mapping")
    return parse_weights(data)


# ---------------------------------------------------------------------------------- features

_FEATURES: dict[str, re.Pattern[str]] = {
    "mshta": re.compile(r"(?<![a-z0-9])mshta(?:\.exe)?(?![a-z0-9])", re.IGNORECASE),
    "script_host": re.compile(
        r"(?<![a-z0-9])(?:wscript|cscript)(?:\.exe)?(?![a-z0-9])"
        r"|\.(?:vbs|vbe|jse?|wsf|hta)(?![a-z0-9])",
        re.IGNORECASE,
    ),
}
_POWERSHELL = re.compile(r"(?<![a-z0-9])(?:powershell|pwsh)(?![a-z0-9])", re.IGNORECASE)
_ENCODED_FLAG = re.compile(rf"(?<=\s){ENCODED_FLAG_PATTERN}(?=\s|$)", re.IGNORECASE)
_RUNDLL32 = re.compile(r"(?<![a-z0-9])rundll32", re.IGNORECASE)
_URL = re.compile(r"(?:https?|ftps?|file)://|javascript:", re.IGNORECASE)


def launch_features(image: str, launch: str) -> tuple[str, ...]:
    """Names of the suspicious launch-string features present, in a fixed order."""
    text = f"{image} {launch}"
    found = []
    if _POWERSHELL.search(text) and _ENCODED_FLAG.search(launch):
        found.append("encoded_powershell")
    if _FEATURES["mshta"].search(text):
        found.append("mshta")
    if _RUNDLL32.search(text) and _URL.search(text):
        found.append("rundll32_url")
    if _FEATURES["script_host"].search(text):
        found.append("script_host")
    return tuple(found)


def location_class(category: str, location: str, weights: Weights) -> str:
    text = f"{category}|{location}"
    for name, pattern in weights.location_patterns:
        if pattern.search(text):
            return name
    return "other"


def signer_state(signer: str, weights: Weights) -> str:
    """``unsigned``, ``unknown`` (publisher not trusted) or ``signed``."""
    text = signer.strip()
    lowered = text.casefold()
    if lowered.startswith("(not verified)"):
        return "unsigned"
    if lowered.startswith("(verified)"):
        text = text[len("(verified)") :].strip()
    if not text:
        return "unsigned"
    return "signed" if text.casefold() in weights.trusted_signers else "unknown"


def fleet_rarity(hosts: int, fleet_size: int) -> float:
    """1 for a single host, falling logarithmically to 0 when every host has the key."""
    if hosts <= 1:
        return 1.0
    if fleet_size <= 1:
        return 0.0
    return max(0.0, 1.0 - math.log(hosts) / math.log(fleet_size))


# -------------------------------------------------------------------------------------- rows


@dataclass(frozen=True)
class ScoredRow:
    finding: Finding
    components: dict[str, float]
    score: float
    features: tuple[str, ...]
    signer_state: str
    location_class: str
    fleet_rarity: float
    peer: PeerResult

    @property
    def key(self):
        return self.finding.key

    @property
    def hosts(self) -> frozenset[str]:
        return self.finding.hosts

    @property
    def kind(self) -> str:
        return self.finding.kind


def score_finding(
    finding: Finding, fleet_size: int, sizes: dict[str, int], inventory: Inventory, w: Weights
) -> ScoredRow:
    fleet = fleet_rarity(len(finding.hosts), fleet_size)
    peer = peer_rarity(finding.hosts, sizes, inventory, w.peer_floor)
    state = signer_state(finding.signer, w)
    risk_class = location_class(finding.key.category, finding.key.location, w)
    features = launch_features(finding.key.image, finding.key.launch)
    raw = {
        "fleet_rarity": w.fleet * fleet,
        "peer_rarity": w.peer * peer.rarity,
        "signer": {"unsigned": w.unsigned, "unknown": w.unknown}.get(state, 0.0),
        "location": w.location_classes.get(risk_class, w.location_default),
        # A launch pattern on most of the fleet (a ClickOnce stub, say) is a deployment, not an
        # attack, so launch features count in proportion to how rare the key is.
        "launch": fleet * sum(w.launch_features.get(name, 0.0) for name in features),
        "hash": w.hash_disagreement if finding.kind == KIND_HASH else 0.0,
    }
    components = {name: round(raw[name], PLACES) for name in COMPONENT_ORDER}
    score = round(math.fsum(components.values()), PLACES)
    return ScoredRow(finding, components, score, features, state, risk_class, fleet, peer)


def rank_rows(rows: Iterable[ScoredRow]) -> list[ScoredRow]:
    """Total order: score descending, then key text, kind and hash so ties never depend on input."""
    return sorted(rows, key=lambda r: (-r.score, *r.finding.sort_id))
