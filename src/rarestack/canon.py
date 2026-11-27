"""Canonicalisation of persistence keys.

Canonicalisation is a pipeline of ordered, named rules. Each rule is a pure function of the text
and a per-host context (the host name and the user names seen on that host). Two properties are
tested: the pipeline is idempotent, and substituting a user or host name changes nothing.

One hard guard lives outside this module's reach: a key is built from paths and launch strings
only. File hashes are never part of a key, so merging paths can never merge hashes.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import lru_cache
from typing import NamedTuple

from rarestack.models import Entry

FIELD_LOCATION = "location"
FIELD_PATH = "path"
FIELD_LAUNCH = "launch"
_ALL_FIELDS = frozenset({FIELD_LOCATION, FIELD_PATH, FIELD_LAUNCH})

_RESERVED_USERS = frozenset(
    {
        "system-wide",
        "public",
        "default",
        "default user",
        "all users",
        "defaultuser0",
        "system",
        "local service",
        "network service",
    }
)
_MIN_NAME_LENGTH = 3


class HostContext(NamedTuple):
    """The names that identify one host: its own name and the users that log on to it."""

    host: str = ""
    users: tuple[str, ...] = ()

    @classmethod
    def from_entries(cls, host: str, entries: Iterable[Entry]) -> HostContext:
        found: set[str] = set()
        for e in entries:
            profile = e.profile.strip().lower().rsplit("\\", 1)[-1]
            found.add(profile)
            for text in (e.location, e.image_path, e.launch_string):
                found.update(m.lower() for m in _USERS_DIR_RE.findall(text))
        users = tuple(
            sorted(u for u in found if len(u) >= _MIN_NAME_LENGTH and u not in _RESERVED_USERS)
        )
        return cls(host.strip().lower(), users)


NO_CONTEXT = HostContext()

_USERS_DIR_RE = re.compile(r"\\users\\([^\\\s\"'<>|*?%]+)\\", re.IGNORECASE)


# --------------------------------------------------------------------------- randomness test

_HEX = frozenset("0123456789abcdef")


def entropy(token: str) -> float:
    """Shannon entropy of the characters of ``token`` in bits."""
    if not token:
        return 0.0
    total = len(token)
    return -sum(c / total * math.log2(c / total) for c in Counter(token).values())


def _class_transitions(token: str) -> int:
    return sum(1 for a, b in zip(token, token[1:], strict=False) if a.isdigit() != b.isdigit())


def is_random_name(
    token: str,
    *,
    min_length: int = 8,
    hex_entropy: float = 2.5,
    mixed_entropy: float = 2.7,
    min_transitions: int = 3,
) -> bool:
    """Decide whether a lower-case alphanumeric token looks machine generated.

    Digits-only tokens (dates, ids) are never random. Hex tokens need entropy of at least
    ``hex_entropy`` bits. Other mixed letter and digit tokens need ``mixed_entropy`` bits and at
    least ``min_transitions`` switches between letters and digits, which keeps names such as
    ``python312`` and ``office16`` out.
    """
    if len(token) < min_length or not token.isalnum() or token.isdigit():
        return False
    has_letter = any(c.isalpha() for c in token)
    has_digit = any(c.isdigit() for c in token)
    if set(token) <= _HEX and has_letter:
        return entropy(token) >= hex_entropy
    if has_letter and has_digit:
        return entropy(token) >= mixed_entropy and _class_transitions(token) >= min_transitions
    return False


# --------------------------------------------------------------------------------- the rules


def _casefold(text: str, ctx: HostContext) -> str:
    return text.lower()


_ENV_RE = re.compile(
    r"%(appdata|localappdata|temp|tmp|homepath|homedrive|systemdrive|systemroot|windir"
    r"|programfiles\(x86\)|programfiles|programdata|allusersprofile)%"
)
_ENV_MAP = {
    "appdata": "%userprofile%\\appdata\\roaming",
    "localappdata": "%userprofile%\\appdata\\local",
    "temp": "%userprofile%\\appdata\\local\\temp",
    "tmp": "%userprofile%\\appdata\\local\\temp",
    "homepath": "%userprofile%",
    "homedrive": "%drive%",
    "systemdrive": "%drive%",
    "systemroot": "%drive%\\windows",
    "windir": "%drive%\\windows",
    "programfiles(x86)": "%drive%\\program files (x86)",
    "programfiles": "%drive%\\program files",
    "programdata": "%drive%\\programdata",
    "allusersprofile": "%drive%\\programdata",
}


def _env_vars(text: str, ctx: HostContext) -> str:
    text = text.replace("%homedrive%%homepath%", "%userprofile%")
    return _ENV_RE.sub(lambda m: _ENV_MAP[m.group(1)], text)


_USER_PROFILE_RE = re.compile(
    r"(?:(?<![a-z0-9])[a-z]:|%drive%)?\\(?:users|documents and settings)\\"
    r"(?!(?:public|default|all users|default user)(?:[\\\s\"']|$))[^\\\s\"'<>|*?]+"
)


def _user_profile(text: str, ctx: HostContext) -> str:
    return _USER_PROFILE_RE.sub("%userprofile%", text)


_DRIVE_RE = re.compile(r"(?<![a-z0-9])[a-z]:(?=\\)")


def _drive_letter(text: str, ctx: HostContext) -> str:
    return _DRIVE_RE.sub("%drive%", text)


_SID_RE = re.compile(r"(?<![a-z0-9-])s-1-\d+(?:-\d+)+(?![a-z0-9-])")


def _sid(text: str, ctx: HostContext) -> str:
    return _SID_RE.sub("<sid>", text)


_GUID_RE = re.compile(r"\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?")


def _guid(text: str, ctx: HostContext) -> str:
    return _GUID_RE.sub("<guid>", text)


_VERSION_RE = re.compile(r"(?<![\d.])\d+(?:\.\d+){2,}(?!\.?\d)")


def _version(text: str, ctx: HostContext) -> str:
    return _VERSION_RE.sub("<ver>", text)


@lru_cache(maxsize=4096)
def _names_regex(names: tuple[str, ...]) -> re.Pattern[str] | None:
    if not names:
        return None
    alternation = "|".join(re.escape(n) for n in sorted(names, key=lambda n: (-len(n), n)))
    return re.compile(rf"(?<![a-z0-9<%])(?:{alternation})(?![a-z0-9>%])")


def _host_name(text: str, ctx: HostContext) -> str:
    if len(ctx.host) < _MIN_NAME_LENGTH:
        return text
    pattern = _names_regex((ctx.host,))
    return pattern.sub("<host>", text) if pattern else text


def _user_name(text: str, ctx: HostContext) -> str:
    names = tuple(u for u in ctx.users if len(u) >= _MIN_NAME_LENGTH and u != ctx.host)
    pattern = _names_regex(names)
    return pattern.sub("<user>", text) if pattern else text


_PS_RE = re.compile(r"(?<![a-z0-9])(?:powershell|pwsh)(?![a-z0-9])")
_ENCODED_PREFIXES = ("encodedcommand"[:n] for n in range(1, len("encodedcommand") + 1))
ENCODED_FLAG_PATTERN = r"[-/](?:ec|" + "|".join(sorted(set(_ENCODED_PREFIXES), key=len)) + r")"
_ENC_FLAG_RE = re.compile(rf"(?<=\s){ENCODED_FLAG_PATTERN}(?=\s|$)")
_ENC_PAYLOAD_RE = re.compile(r"(-encodedcommand )[a-z0-9+/=]{16,}")
_SWITCH_RE = re.compile(r"(?<=\s)/(?=[a-z?][a-z0-9?-]*(?:[:=\s]|$))")


def _launch_args(text: str, ctx: HostContext) -> str:
    text = " ".join(text.replace('"', "").split())
    text = _SWITCH_RE.sub("-", text)
    if _PS_RE.search(text):
        text = _ENC_FLAG_RE.sub("-encodedcommand", text)
        text = _ENC_PAYLOAD_RE.sub(r"\1<b64>", text)
    return text


_KNOWN_EXTENSIONS = frozenset(
    "exe dll sys bat cmd ps1 vbs vbe js jse wsf hta lnk tmp dat log msi cpl scr com ini xml".split()
)
_CLICKONCE_RE = re.compile(r"(?<=\\)([a-z0-9]{8})\.([a-z0-9]{3})(?=\\|$)")


def _clickonce(text: str, ctx: HostContext) -> str:
    def replace(m: re.Match[str]) -> str:
        if m.group(2) not in _KNOWN_EXTENSIONS and is_random_name(m.group(1)):
            return "<rand>"
        return m.group(0)

    return _CLICKONCE_RE.sub(replace, text)


_RANDOM_RE = re.compile(r"(?<![a-z0-9])[a-z0-9]{8,}(?![a-z0-9])")


def _random_name(text: str, ctx: HostContext) -> str:
    return _RANDOM_RE.sub(lambda m: "<rand>" if is_random_name(m.group(0)) else m.group(0), text)


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    description: str
    fields: frozenset[str]
    apply: Callable[[str, HostContext], str]


RULES: tuple[Rule, ...] = (
    Rule("casefold", "fold case", _ALL_FIELDS, _casefold),
    Rule("env-vars", "expand profile and system variables", _ALL_FIELDS, _env_vars),
    Rule("user-profile", r"C:\Users\<name> to %userprofile%", _ALL_FIELDS, _user_profile),
    Rule("drive-letter", "drive letters to %drive%", _ALL_FIELDS, _drive_letter),
    Rule("sid", "user SIDs to <sid>", _ALL_FIELDS, _sid),
    Rule("guid", "GUIDs to <guid>", _ALL_FIELDS, _guid),
    Rule("version", "dotted version segments to <ver>", _ALL_FIELDS, _version),
    Rule("host-name", "the host's own name to <host>", _ALL_FIELDS, _host_name),
    Rule("user-name", "the host's user names to <user>", _ALL_FIELDS, _user_name),
    Rule(
        "launch-args",
        "quotes, spacing, switch prefix, encoded PowerShell payloads",
        frozenset({FIELD_LAUNCH}),
        _launch_args,
    ),
    Rule("clickonce-segment", "8.3 random store folders to <rand>", _ALL_FIELDS, _clickonce),
    Rule("random-name", "random-looking tokens to <rand>", _ALL_FIELDS, _random_name),
)
RULE_NAMES = tuple(r.name for r in RULES)
RULES_BY_NAME = {r.name: r for r in RULES}


class Canonical(NamedTuple):
    text: str
    fired: tuple[str, ...]


def canonicalize(text: str, ctx: HostContext = NO_CONTEXT, field: str = FIELD_PATH) -> Canonical:
    """Run every rule that applies to ``field`` in order; report which ones changed the text."""
    fired: list[str] = []
    for rule in RULES:
        if field not in rule.fields:
            continue
        updated = rule.apply(text, ctx)
        if updated != text:
            fired.append(rule.name)
            text = updated
    return Canonical(text.strip(), tuple(fired))


def apply_rule(name: str, text: str, ctx: HostContext = NO_CONTEXT) -> str:
    """Apply a single named rule (used by the per-rule tests)."""
    return RULES_BY_NAME[name].apply(text, ctx)


# ------------------------------------------------------------------------------------- keys

KEY_SEPARATOR = " | "


class Key(NamedTuple):
    """What a stack counts: (category, entry location, image path, launch string)."""

    category: str
    location: str
    image: str
    launch: str

    @property
    def text(self) -> str:
        return KEY_SEPARATOR.join(self)


def raw_key(entry: Entry) -> Key:
    return Key(entry.category, entry.location, entry.image_path, entry.launch_string)


def canonical_key(entry: Entry, ctx: HostContext) -> tuple[Key, tuple[str, ...]]:
    location = canonicalize(entry.location, ctx, FIELD_LOCATION)
    image = canonicalize(entry.image_path, ctx, FIELD_PATH)
    launch = canonicalize(entry.launch_string, ctx, FIELD_LAUNCH)
    fired = {*location.fired, *image.fired, *launch.fired}
    key = Key(entry.category.strip().lower(), location.text, image.text, launch.text)
    return key, tuple(name for name in RULE_NAMES if name in fired)
