from __future__ import annotations

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from rarestack.canon import (
    FIELD_LAUNCH,
    RULE_NAMES,
    HostContext,
    apply_rule,
    canonical_key,
    canonicalize,
    entropy,
    is_random_name,
)
from rarestack.models import Entry

CHROME = r"C:\Users\alice\AppData\Local\Google\Chrome\Application\121.0.6167.85\chrome.exe"
CHROME_CANON = r"%userprofile%\appdata\local\google\chrome\application\<ver>\chrome.exe"

PATH_CASES = [
    (CHROME, CHROME_CANON),
    (r"C:\Windows\System32\svchost.exe", r"%drive%\windows\system32\svchost.exe"),
    (r"D:\Tools\Agent\agent.exe", r"%drive%\tools\agent\agent.exe"),
    (
        r"%APPDATA%\Microsoft\Teams\Teams.exe",
        r"%userprofile%\appdata\roaming\microsoft\teams\teams.exe",
    ),
    (r"%LOCALAPPDATA%\Slack\slack.exe", r"%userprofile%\appdata\local\slack\slack.exe"),
    (r"%HOMEDRIVE%%HOMEPATH%\Downloads\x.exe", r"%userprofile%\downloads\x.exe"),
    (r"%ProgramFiles(x86)%\Foo\foo.exe", r"%drive%\program files (x86)\foo\foo.exe"),
    (r"%SystemRoot%\system32\cmd.exe", r"%drive%\windows\system32\cmd.exe"),
    (r"C:\Users\Public\Desktop\x.exe", r"%drive%\users\public\desktop\x.exe"),
    (r"C:\Documents and Settings\bob\Start Menu\a.exe", r"%userprofile%\start menu\a.exe"),
    (
        r"C:\ProgramData\Agent\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}\run.exe",
        r"%drive%\programdata\agent\<guid>\run.exe",
    ),
    (
        r"C:\Program Files\Slack\app-4.36.140\slack.exe",
        r"%drive%\program files\slack\app-<ver>\slack.exe",
    ),
    (r"C:\Windows\Temp\a1b2c3d4e5f6a7b8.tmp", r"%drive%\windows\temp\<rand>.tmp"),
    (
        r"C:\Users\carol\AppData\Local\Apps\2.0\4yl6vyk9.v3r\0q3zd2zv.lxt\app.exe",
        r"%userprofile%\appdata\local\apps\2.0\<rand>\<rand>\app.exe",
    ),
    (r"C:\Program Files\Python312\python.exe", r"%drive%\program files\python312\python.exe"),
    (r"C:\Windows\System32\drivers\ntfs.sys", r"%drive%\windows\system32\drivers\ntfs.sys"),
]


@pytest.mark.parametrize(("raw", "expected"), PATH_CASES)
def test_path_table(raw, expected):
    assert canonicalize(raw).text == expected


def test_spec_chrome_example_exact():
    assert canonicalize(CHROME).text == CHROME_CANON


def test_rule_list_is_ordered_and_named():
    assert RULE_NAMES == (
        "casefold",
        "env-vars",
        "user-profile",
        "drive-letter",
        "sid",
        "guid",
        "version",
        "host-name",
        "user-name",
        "launch-args",
        "clickonce-segment",
        "random-name",
    )


@pytest.mark.parametrize(
    ("rule", "text", "expected"),
    [
        ("casefold", "C:\\Windows\\SYSTEM32", "c:\\windows\\system32"),
        ("env-vars", "%appdata%\\x", "%userprofile%\\appdata\\roaming\\x"),
        ("env-vars", "%temp%\\x", "%userprofile%\\appdata\\local\\temp\\x"),
        ("user-profile", "c:\\users\\dave\\x", "%userprofile%\\x"),
        ("user-profile", "c:\\users\\public\\x", "c:\\users\\public\\x"),
        ("drive-letter", "e:\\data\\x", "%drive%\\data\\x"),
        ("drive-letter", "http://host/x", "http://host/x"),
        ("sid", "hku\\s-1-5-21-111-222-333-1001\\run", "hku\\<sid>\\run"),
        ("guid", "task {3f2504e0-4f89-11d3-9a0c-0305e82c3301} x", "task <guid> x"),
        ("version", "app-1.2.3 and 10.0.19041.1", "app-<ver> and <ver>"),
        ("version", "v1.2 stays", "v1.2 stays"),
        ("random-name", "dir\\ab3dk9x2pq\\f.exe", "dir\\<rand>\\f.exe"),
        ("random-name", "dir\\microsoft\\f.exe", "dir\\microsoft\\f.exe"),
        ("clickonce-segment", "\\4yl6vyk9.v3r\\x", "\\<rand>\\x"),
        ("clickonce-segment", "\\install1.exe\\x", "\\install1.exe\\x"),
    ],
)
def test_each_rule_alone(rule, text, expected):
    assert apply_rule(rule, text) == expected


def test_host_and_user_rules_use_context():
    ctx = HostContext("fin-0042", ("jsmith",))
    assert apply_rule("host-name", "agent --host fin-0042 \\\\fin-0042\\share", ctx) == (
        "agent --host <host> \\\\<host>\\share"
    )
    assert apply_rule("user-name", "tool --owner jsmith", ctx) == "tool --owner <user>"
    assert apply_rule("user-name", "tool --owner jsmithers", ctx) == "tool --owner jsmithers"


def test_placeholders_are_never_rewritten():
    ctx = HostContext("host", ("user", "guid"))
    text = "<host> <user> <guid> %userprofile%"
    assert apply_rule("host-name", text, ctx) == text
    assert apply_rule("user-name", text, ctx) == text


@pytest.mark.parametrize(
    ("launch", "expected"),
    [
        ('"C:\\a b\\x.exe" /silent  /v:1', "%drive%\\a b\\x.exe -silent -v:1"),
        ("cmd.exe /c echo hi", "cmd.exe -c echo hi"),
        ("wscript.exe //b run.vbs", "wscript.exe //b run.vbs"),
        (
            "powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAGkAdwByACAAaAB0AHQAcAA6AC8ALwAx",
            "powershell.exe -nop -w hidden -encodedcommand <b64>",
        ),
        (
            "powershell -e SQBFAFgAIAAoAGkAdwByACAAaAB0AHQAcAA6AC8ALwAx",
            "powershell -encodedcommand <b64>",
        ),
        (
            "powershell -ExecutionPolicy Bypass -File x.ps1",
            "powershell -executionpolicy bypass -file x.ps1",
        ),
    ],
)
def test_launch_string_normalisation(launch, expected):
    assert canonicalize(launch, field=FIELD_LAUNCH).text == expected


def test_launch_rule_only_applies_to_launch_field():
    assert canonicalize("a  /b", field="path").text == "a  /b"


def test_fired_rules_are_recorded_in_rule_order():
    result = canonicalize(CHROME)
    assert result.fired == ("casefold", "user-profile", "version")


def test_key_records_rules_across_fields():
    entry = Entry(
        "h-1", r"HKCU\Run", "x", True, "Logon", "alice", "", "", CHROME, "", CHROME, "", "", ""
    )
    key, fired = canonical_key(entry, HostContext("h-1", ("alice",)))
    assert key.image == CHROME_CANON
    assert key.category == "logon"
    assert fired == ("casefold", "user-profile", "version")


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("a1b2c3d4e5f6", True),
        ("4yl6vyk9", True),
        ("x8k2m9q4zp1w", True),
        ("deadbeef", False),
        ("python312", False),
        ("office16", False),
        ("20240115", False),
        ("microsoft", False),
        ("short1a", False),
        ("kb5034441", False),
    ],
)
def test_is_random_name(token, expected):
    assert is_random_name(token) is expected


def test_entropy_values():
    assert entropy("aaaa") == 0.0
    assert entropy("abcd") == pytest.approx(2.0)


# ------------------------------------------------------------------ transformation properties

NAME = st.from_regex(r"[a-z]{2,6}[0-9]{2,4}", fullmatch=True)
PATH_TEMPLATES = [
    "C:\\Users\\{user}\\AppData\\Local\\Apps\\app.exe",
    '"C:\\Program Files\\Inv\\agent.exe" --host {host} --owner {user}'
    " --unc \\\\{host}\\data\\{user}",
    "%APPDATA%\\Vendor\\{host}\\cfg.exe --profile {user}",
    "C:\\Program Files\\Chat\\app-1.2.3\\chat.exe /user:{user} /machine:{host}",
]
TEXT_STRATEGY = st.sampled_from(PATH_TEMPLATES)
SAMPLES = PATH_TEMPLATES + [CHROME, "powershell -enc SQBFAFgAIAAoAGkAdwByACAAaAB0AHQAcAA6AC8ALwAx"]


@given(text=st.one_of(st.sampled_from(SAMPLES), st.text(max_size=80)))
def test_canonicalisation_is_idempotent(text):
    for field in ("path", "launch", "location"):
        once = canonicalize(text, field=field).text
        assert canonicalize(once, field=field).text == once


@given(
    template=TEXT_STRATEGY,
    users=st.tuples(NAME, NAME),
    hosts=st.tuples(NAME, NAME),
    upper=st.booleans(),
)
def test_keys_ignore_user_and_host_names(template, users, hosts, upper):
    assume(len({users[0], users[1], hosts[0], hosts[1]}) == 4)

    def render(user: str, host: str) -> str:
        text = template.format(user=user, host=host)
        return text.upper() if upper else text

    keys = []
    for user, host in (
        (users[0], hosts[0]),
        (users[1], hosts[1]),
    ):
        ctx = HostContext(host, (user,))
        keys.append(
            (
                canonicalize(render(user, host), ctx, "path").text,
                canonicalize(render(user, host), ctx, "launch").text,
            )
        )
    assert keys[0] == keys[1]


@given(text=st.text(alphabet="abcdef0123456789-{}\\.% ", max_size=60))
def test_canonical_output_never_contains_a_raw_guid(text):
    assert (
        "{3f2504e0-4f89-11d3-9a0c-0305e82c3301}"
        not in canonicalize(text + "{3F2504E0-4F89-11D3-9A0C-0305E82C3301}").text
    )


def test_distinct_encoded_powershell_payloads_share_one_launch_string():
    """Known limit: every payload of 16+ characters collapses to <b64>, and quotes are dropped."""
    first = canonicalize(
        "powershell -enc SQBFAFgAIAAoAGkAdwByACAAaAB0AHQAcAA6AC8ALwAx", field=FIELD_LAUNCH
    )
    second = canonicalize(
        'powershell -enc "ZQBjAGgAbwAgAGEAbgBvAHQAaABlAHIAIABwAGEAeQBsAG8AYQBk"', field=FIELD_LAUNCH
    )
    assert first.text == second.text == "powershell -encodedcommand <b64>"
