"""CRS source resilience: data files that move upstream, and downloads that fail.

CRS v4.31.0 deleted scanners-user-agents.data and windows-powershell-commands.data and put
the same lists inline as @rx regexes in rules 913100 and 932120. A missing upstream file
must never stop the build.
"""
import re
import urllib.error
from pathlib import Path

import generate
import pytest
import yaml

CFG = {"actions": {}, "decodedUrlProperty": "urlRaw", "decodedPathProperty": "pathRaw"}
SCANNER = ("scanners-user-agents.data", ("crs-913-scanner-user-agents", "ua", 913100))
POWERSHELL = ("windows-powershell-commands.data", ("crs-932-powershell", "args", 932120))


def not_found(url: str) -> str:
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]


def serves(text: str):
    return lambda url: text


def inline(rid: int, variables: str, rx: str) -> dict[int, dict]:
    return {rid: {"vars": variables, "op": "@rx " + rx, "chained": False, "pl": None}}


def matches(rule: dict, value: str) -> bool:
    return re.search(rule["when"]["matches"], value) is not None


def test_data_file_present_builds_list_rule() -> None:
    notes: list[str] = []
    rule, origin = generate.data_list_rule(*SCANNER, serves("# c\nsqlmap\nnikto\n"), {}, "v4.30.0",
                                           CFG, notes)
    assert rule["name"] == "crs-913-scanner-user-agents"
    assert rule["when"]["reqHeader"] == "user-agent"
    assert matches(rule, "Mozilla/5.0 sqlmap/1.7")
    assert "scanners-user-agents.data" in origin and "2 entries" in origin
    assert notes == []


def test_missing_data_file_falls_back_to_inline_regex_for_ua() -> None:
    notes: list[str] = []
    parsed = inline(913100, "REQUEST_HEADERS:User-Agent", "(?i)nikto|sqlmap")
    rule, origin = generate.data_list_rule(*SCANNER, not_found, parsed, "v4.31.0", CFG, notes)
    assert matches(rule, "sqlmap/1.7")
    assert not matches(rule, "Mozilla/5.0 (Windows NT 10.0)")
    assert "inline regex of rule 913100" in origin
    assert any("scanners-user-agents.data" in n and "913100" in n for n in notes)


def test_missing_data_file_falls_back_to_inline_regex_for_args() -> None:
    parsed = inline(932120, "ARGS_NAMES|ARGS", r"(?:^|[^\-0-9a-z])(?:powershell(?:\.exe)?|Get-Process)\b")
    rule, _ = generate.data_list_rule(*POWERSHELL, not_found, parsed, "v4.31.0", CFG, [])
    assert rule["when"]["reqProperty"] == "urlRaw"
    assert matches(rule, "/content/x.html?cmd=powershell.exe+-enc")
    assert not matches(rule, "/content/powershell.html")  # path only, not an argument


@pytest.mark.parametrize("parsed", [
    {},                                                                    # rule gone too
    {913100: {"vars": "REQUEST_HEADERS", "op": "@pmFromFile x.data", "chained": False, "pl": None}},
    {913100: {"vars": "REQUEST_HEADERS", "op": "@rx a", "chained": True, "pl": None}},
])
def test_missing_data_file_without_usable_rule_returns_none(parsed: dict) -> None:
    notes: list[str] = []
    assert generate.data_list_rule(*SCANNER, not_found, parsed, "v4.31.0", CFG, notes) == (None, None)
    assert any("crs-913-scanner-user-agents" in n for n in notes)


def test_network_error_is_noted_not_raised() -> None:
    def down(url: str) -> str:
        raise urllib.error.URLError("timed out")

    notes: list[str] = []
    assert generate.data_list_rule(*SCANNER, down, {}, "v4.31.0", CFG, notes) == (None, None)
    assert notes


def test_fetch_conf_rules_skips_failed_files_and_reports_them() -> None:
    conf = 'SecRule ARGS "@rx foo" "id:941100,phase:2,block"\n'

    def fetch(url: str) -> str:
        return not_found(url) if "942" in url else conf

    notes: list[str] = []
    parsed, failed = generate.fetch_crs_conf(fetch, {"941": "A-941.conf", "942": "B-942.conf"},
                                             "v4.31.0", notes)
    assert 941100 in parsed
    assert failed == ["B-942.conf"]
    assert any("B-942.conf" in n for n in notes)


def test_keep_previous_restores_only_missing_rules(tmp_path: Path) -> None:
    prev = tmp_path / "cdn.yaml"
    prev.write_text(yaml.safe_dump({"data": {"trafficFilters": {"rules": [
        {"name": "crs-932-powershell", "when": {"reqProperty": "urlRaw", "matches": "old"}, "action": "log"},
        {"name": "crs-913-scanner-user-agents", "when": {"reqHeader": "user-agent", "matches": "old"},
         "action": "block"},
    ]}}}))
    fresh = {"name": "crs-913-scanner-user-agents", "when": {}, "action": "block"}
    sections = {"crs-913-scanner-user-agents": [fresh]}
    origin: dict[str, str] = {}
    notes: list[str] = []
    generate.keep_previous({"crs-932-powershell", "crs-913-scanner-user-agents", "unknown-rule"},
                           sections, origin, notes, prev)
    assert sections["crs-932-powershell"][0]["when"]["matches"] == "old"
    assert sections["crs-913-scanner-user-agents"] == [fresh]  # freshly built rule wins
    assert "unknown-rule" not in sections
    assert origin["crs-932-powershell"].startswith("previous build")
    assert len(notes) == 1


def test_keep_previous_without_previous_file_is_a_no_op(tmp_path: Path) -> None:
    sections: dict = {}
    generate.keep_previous({"crs-932-powershell"}, sections, {}, [], tmp_path / "missing.yaml")
    assert sections == {}


def test_every_data_list_rule_lives_in_a_fetched_conf_file() -> None:
    """The inline-regex fallback only works if the rule's .conf file is parsed."""
    families = {str(rid)[:3] for _, _, rid in generate.CRS_DATA_LISTS.values()}
    assert families <= set(generate.CRS_CONF_FILES)
