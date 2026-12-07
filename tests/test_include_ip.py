"""Tests for ``--include-ip`` result filtering.

``subx/results.py`` is stdlib-only, so these tests exercise
``parse_include_ip_networks()`` and ``filter_included_ip_results()``
(the helpers the CLI applies after dedupe/sort) directly, without
needing click.
"""

import json
import logging
import sys
import time
import types

import pytest

from subx.results import (
    filter_included_ip_results,
    parse_include_ip_networks,
)


def test_parse_cidr_and_bare_ip():
    networks = parse_include_ip_networks("203.0.113.0/24, 198.51.100.7")
    assert [str(n) for n in networks] == ["203.0.113.0/24", "198.51.100.7/32"]


def test_parse_ipv6():
    networks = parse_include_ip_networks("2001:db8::/32")
    assert str(networks[0]) == "2001:db8::/32"


def test_parse_rejects_junk_and_host_bits():
    for bad in ("", "abc", "203.0.113.0/33", "203.0.113.7/24",
                "203.0.113.0/24,abc", "203.0.113.999"):
        with pytest.raises(ValueError):
            parse_include_ip_networks(bad)


def test_filter_keeps_only_rows_with_matching_ip():
    rows = [
        ("a.example.com", "200", "Brute", "203.0.113.5", ""),
        ("b.example.com", "200", "Brute", "198.51.100.2", ""),
        # One in-range IP plus one outside: row is still KEPT,
        # because the pipeline sees the row's whole IP set.
        ("c.example.com", "200", "Brute", "192.0.2.9, 203.0.113.200", ""),
    ]
    kept = filter_included_ip_results(
        rows, parse_include_ip_networks("203.0.113.0/24"))
    assert [r[0] for r in kept] == ["a.example.com", "c.example.com"]


def test_filter_drops_dns_only_and_unparseable_rows():
    # DNS-only rows carry no parseable IP, so they are always dropped
    # by an include filter -- there is nothing to match.
    rows = [
        ("a.example.com", "No HTTP", "Passive", "", ""),
        ("b.example.com", "200", "Brute", "not-an-ip", ""),
        ("c.example.com", "200", "Brute", "203.0.113.1", ""),
    ]
    kept = filter_included_ip_results(
        rows, parse_include_ip_networks("203.0.113.0/24"))
    assert [r[0] for r in kept] == ["c.example.com"]


def test_filter_version_mismatch_ignored():
    rows = [
        ("a.example.com", "200", "Brute", "2001:db8::1", ""),
        ("b.example.com", "200", "Brute", "203.0.113.1", ""),
    ]
    # IPv4 filter must not keep the IPv6 row or crash on it.
    kept = filter_included_ip_results(
        rows, parse_include_ip_networks("203.0.113.0/24"))
    assert [r[0] for r in kept] == ["b.example.com"]
    # IPv6 filter keeps only the IPv6 row.
    kept = filter_included_ip_results(
        rows, parse_include_ip_networks("2001:db8::/32"))
    assert [r[0] for r in kept] == ["a.example.com"]


# ---------------------------------------------------------------------------
# CLI wiring tests
# ---------------------------------------------------------------------------
# click, rich, and dnspython are not installed where the suite runs, so
# minimal stubs are installed before importing subx.cli (same approach
# as the exclude-ip and include-status tests).


def _install_stubs():
    if "click" in sys.modules:
        return  # already installed by another test module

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


class _FakeConsole:
    def __init__(self):
        self.printed = []

    def print(self, *args, **kwargs):
        self.printed.append(" ".join(str(a) for a in args))


class _FakeLog:
    def info(self, *args, **kwargs):
        pass

    def warning(self, *args, **kwargs):
        pass

    def error(self, *args, **kwargs):
        pass


class _FakeValidator:
    wildcard_filtered = 0
    dns_cache_hits = 0
    http_probe_retries = 0


class _CountingValidator:
    """Fake Validator that never touches DNS."""

    instances = []

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set(kwargs.get("wildcard_ips") or ())
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0
        self.wildcard_probes = 0
        _CountingValidator.instances.append(self)

    def detect_wildcard(self, domain):
        self.wildcard_probes += 1
        return set()

    def validate(self, sub, check_http=True):
        raise AssertionError("no candidates: validate must not run")


def test_render_applies_include_ip_to_output_file(tmp_path):
    from subx.cli import render_results

    out_file = tmp_path / "out.json"
    results = [
        ("www.example.com", "200", "Brute", "203.0.113.5", ""),
        ("mail.example.com", "200", "Passive", "198.51.100.2", ""),
        ("dns.example.com", "No HTTP", "Passive", "", ""),
    ]
    found = {
        "www.example.com": "Brute",
        "mail.example.com": "Passive",
        "dns.example.com": "Passive",
    }
    from subx.results import parse_include_ip_networks
    render_results(
        _FakeConsole(), _FakeLog(), results, found, _FakeValidator(),
        str(out_file), False, True, time.time(),
        include_ip=parse_include_ip_networks("203.0.113.0/24"),
    )
    data = json.loads(out_file.read_text())
    assert [r["subdomain"] for r in data["results"]] == ["www.example.com"]
    # The stats block still reports what validation produced, not
    # what survived the display filter.
    assert data["stats"]["validated"] == 3


def _base_main_kwargs(**overrides):
    kwargs = dict(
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
        no_brute=True,
        exclude_sub=(),
        no_http=False,
        only_live=False,
        verbose=False,
        quiet=True,
        exclude_status=None,
        exclude_ip=None,
        include_ip=None,
        no_wildcard_check=False,
        wildcard_ips=None,
        exclude_cname=(),
        include_status=None,
    )
    kwargs.update(overrides)
    return kwargs


def test_bad_include_ip_value_exits_2(monkeypatch):
    monkeypatch.setattr(subx.cli, "Validator", _CountingValidator)
    with pytest.raises(SystemExit) as exc:
        subx.cli.main(**_base_main_kwargs(include_ip="not-an-ip"))
    assert exc.value.code == 2


def test_include_ip_with_exclude_ip_exits_2(monkeypatch):
    monkeypatch.setattr(subx.cli, "Validator", _CountingValidator)
    with pytest.raises(SystemExit) as exc:
        subx.cli.main(
            **_base_main_kwargs(
                include_ip="203.0.113.0/24",
                exclude_ip="198.51.100.0/24",
            )
        )
    assert exc.value.code == 2
