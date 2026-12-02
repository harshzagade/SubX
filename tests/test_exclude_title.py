"""Tests for the ``--exclude-title`` result filter.

``excluded_title()`` lives in stdlib-only ``subx/filters.py`` and
``filter_excluded_title_results()`` in stdlib-only
``subx/results.py``; both are tested directly. The CLI fail-fast
(``--exclude-title`` without ``--titles`` exits 2; a bad glob exits
2) and the end-to-end filtering (a parking-page title drops its row
from the JSON output) are tested by driving the real ``main()``
with a fake ``Validator`` -- click, rich and dnspython are not
installed where the suite runs, so this module installs minimal
stubs for them before importing ``subx.cli`` (same approach as the
exclude-cname tests).
"""

import json
import logging
import sys
import types

import pytest

from subx.filters import excluded_title, parse_exclude_patterns
from subx.results import filter_excluded_title_results


def test_excluded_title_glob_match():
    compiled = parse_exclude_patterns(["*parked*"])
    assert excluded_title("Parked Domain", compiled) is True
    assert excluded_title("Welcome to Example", compiled) is False


def test_excluded_title_case_insensitive_and_full_match():
    compiled = parse_exclude_patterns(["*PARKED*"])
    assert excluded_title("this domain is parked", compiled) is True
    # A glob without a trailing star only matches titles ENDING in
    # the pattern: "*parked" hides "This domain is parked" but not
    # "Parked Domain".
    compiled = parse_exclude_patterns(["*parked"])
    assert excluded_title("Parked Domain", compiled) is False
    assert excluded_title("This domain is parked", compiled) is True


def test_excluded_title_never_drops_title_less_rows():
    compiled = parse_exclude_patterns(["*"])
    assert excluded_title(None, compiled) is False
    assert excluded_title("", compiled) is False
    assert excluded_title("anything", []) is False


def test_filter_drops_matching_title_rows_only():
    rows = [
        ("a.example.com", "200", "Brute", "203.0.113.5", ""),
        ("b.example.com", "200", "Brute", "198.51.100.2", ""),
        # No recorded title: never dropped, whatever the patterns say.
        ("c.example.com", "200", "Brute", "192.0.2.9", ""),
        ("d.example.com", "No HTTP", "Brute", "192.0.2.10", ""),
    ]
    titles = {
        "a.example.com": "Parked Domain",
        "b.example.com": "Welcome",
        "c.example.com": "",
    }
    kept = filter_excluded_title_results(
        rows, parse_exclude_patterns(["*parked*"]), titles)
    assert [r[0] for r in kept] == [
        "b.example.com", "c.example.com", "d.example.com"]


def test_filter_matches_titles_under_normalized_keys():
    # --resume seeds titles under normalized (lowercased, dot-free)
    # names; the filter must still find them for a mixed-case row.
    rows = [("A.EXAMPLE.COM.", "200", "Passive", "203.0.113.5", "")]
    titles = {"a.example.com": "Parked Domain"}
    kept = filter_excluded_title_results(
        rows, parse_exclude_patterns(["*parked*"]), titles)
    assert kept == []


def _install_stubs():
    click = types.ModuleType("click")

    class Command:
        pass

    def _identity_decorator(*dargs, **dkwargs):
        def wrap(fn):
            return fn

        return wrap

    class _DummyType:
        def __init__(self, *args, **kwargs):
            pass

    click.Command = Command
    click.command = _identity_decorator
    click.version_option = _identity_decorator
    click.argument = _identity_decorator
    click.option = _identity_decorator
    click.Path = _DummyType
    click.FloatRange = _DummyType
    click.IntRange = _DummyType
    click.Choice = _DummyType

    rich = types.ModuleType("rich")

    class _StatusCtx:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class Console:
        def __init__(self, *args, **kwargs):
            self.printed = []

        def print(self, *args, **kwargs):
            self.printed.append(" ".join(str(a) for a in args))

        def status(self, text):
            return _StatusCtx()

    rich_console = types.ModuleType("rich.console")
    rich_console.Console = Console

    class Table:
        def __init__(self, *args, **kwargs):
            self.rows = []

        def add_column(self, *args, **kwargs):
            pass

        def add_row(self, *args):
            self.rows.append(args)

    rich_table = types.ModuleType("rich.table")
    rich_table.Table = Table

    class _Progress:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def add_task(self, desc, total=None):
            return 0

        def update(self, task, advance=0):
            pass

    class _Column:
        def __init__(self, *args, **kwargs):
            pass

    rich_progress = types.ModuleType("rich.progress")
    rich_progress.Progress = _Progress
    for name in ("SpinnerColumn", "TextColumn", "BarColumn",
                 "TimeElapsedColumn", "MofNCompleteColumn"):
        setattr(rich_progress, name, _Column)

    class RichHandler(logging.Handler):
        def __init__(self, *args, **kwargs):
            super().__init__()

        def emit(self, record):
            pass

    rich_logging = types.ModuleType("rich.logging")
    rich_logging.RichHandler = RichHandler

    rich_panel = types.ModuleType("rich.panel")
    rich_panel.Panel = _Column

    dns = types.ModuleType("dns")
    resolver_mod = types.ModuleType("dns.resolver")
    exception_mod = types.ModuleType("dns.exception")

    class _DNSException(Exception):
        pass

    resolver_mod.Resolver = object
    resolver_mod.NXDOMAIN = _DNSException
    resolver_mod.NoAnswer = _DNSException
    resolver_mod.Timeout = _DNSException
    exception_mod.DNSException = _DNSException
    dns.resolver = resolver_mod
    dns.exception = exception_mod

    for mod_name, mod in (
        ("click", click),
        ("rich", rich),
        ("rich.console", rich_console),
        ("rich.table", rich_table),
        ("rich.progress", rich_progress),
        ("rich.logging", rich_logging),
        ("rich.panel", rich_panel),
        ("dns", dns),
        ("dns.resolver", resolver_mod),
        ("dns.exception", exception_mod),
    ):
        sys.modules[mod_name] = mod


_install_stubs()

import subx.cli  # noqa: E402  (import after stub installation)


class _TitleValidator:
    """Fake Validator: every subdomain is live; titles per subdomain."""

    TITLES = {
        "a.example.com": "Parked Domain",
        "b.example.com": "Welcome",
        "c.example.com": "",
    }

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set(kwargs.get("wildcard_ips") or ())
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        return (["203.0.113.5"], "200", None)

    def fetch_title(self, sub):
        return self.TITLES.get(sub, "")


def _run_main(monkeypatch, **kwargs):
    monkeypatch.setattr(subx.cli, "Validator", _TitleValidator)
    params = dict(
        domain="example.com",
        wordlist=None,
        threads=1,
        timeout=5.0,
        http_timeout=3.0,
        dns_retries=1,
        http_retries=1,
        source_timeout=15.0,
        resolver=None,
        output=None,
        no_passive=True,
        no_brute=False,
        exclude_sub=(),
        no_http=False,
        only_live=False,
        verbose=False,
        quiet=True,
        exclude_status=None,
        exclude_ip=None,
        no_wildcard_check=False,
        wildcard_ips=None,
        exclude_cname=(),
        exclude_title=(),
        fetch_titles=False,
    )
    params.update(kwargs)
    return subx.cli.main(**params)


def test_exclude_title_without_titles_exits_2(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, exclude_title=("*parked*",))
    assert exc.value.code == 2


def test_bad_exclude_title_pattern_exits_2(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, fetch_titles=True,
                  exclude_title=("",))
    assert exc.value.code == 2


def test_end_to_end_parked_title_row_dropped_from_json(
        monkeypatch, tmp_path):
    words = tmp_path / "words.txt"
    words.write_text("a\nb\nc\n")
    out = tmp_path / "out.json"
    _run_main(monkeypatch, wordlist=str(words), fetch_titles=True,
              exclude_title=("*parked*",), output=str(out))
    data = json.loads(out.read_text())
    assert [r["subdomain"] for r in data["results"]] == [
        "b.example.com", "c.example.com"]
    assert data["results"][0]["title"] == "Welcome"
