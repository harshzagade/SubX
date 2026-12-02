"""Tests for the ``--sort-by {name,status,ip}`` row ordering.

``sort_results()`` in ``subx/results.py`` takes a ``sort_by`` key:
``name`` (the default) sorts by subdomain, ``status`` sorts by HTTP
status first (numeric codes ascending, then the DNS-only labels) so
live hosts come first, and ``ip`` sorts by the row's first resolved
IP (IPv4 numerically, then IPv6, rows with no IP last) so hosts
sharing an address group together. ``render_results()`` applies the
chosen order to the table, quiet output, and saved files alike, and
records it in the JSON ``stats`` block as ``sort_by``.

click, rich, dnspython and requests are not installed where the suite
runs, so this module installs minimal stubs for them before importing
``subx.cli`` (same approach as test_max_results.py). The render-level
tests drive the real ``main()`` with a fake ``Validator``.
"""

import json
import logging
import sys
import time
import types

import pytest

from subx.results import sort_results


# ---------------------------------------------------------------------------
# Unit tests: sort_results() with each key
# ---------------------------------------------------------------------------

def _rows():
    return [
        ("zebra.example.com", "200", "Brute", "192.0.2.10", ""),
        ("apple.example.com", "404", "Brute", "192.0.2.2", ""),
        ("mango.example.com", "No HTTP", "Passive", "2001:db8::1", ""),
        ("berry.example.com", "301", "Brute", "", ""),
    ]


def test_sort_by_name_is_default_and_case_insensitive():
    rows = [
        ("B.example.com", "200", "Brute", "192.0.2.1", ""),
        ("a.example.com", "200", "Brute", "192.0.2.2", ""),
    ]
    assert [r[0] for r in sort_results(rows)] == [
        "a.example.com", "B.example.com"]
    assert [r[0] for r in sort_results(rows, sort_by="name")] == [
        "a.example.com", "B.example.com"]


def test_sort_by_status_numeric_first_then_dns_only():
    ordered = [r[0] for r in sort_results(_rows(), sort_by="status")]
    assert ordered == [
        "zebra.example.com",   # 200
        "berry.example.com",   # 301
        "apple.example.com",   # 404
        "mango.example.com",   # No HTTP
    ]


def test_sort_by_status_ties_break_on_subdomain():
    rows = [
        ("z.example.com", "200", "Brute", "192.0.2.1", ""),
        ("a.example.com", "200", "Brute", "192.0.2.2", ""),
        ("m.example.com", "N/A", "Passive", "", ""),
        ("b.example.com", "N/A", "Passive", "", ""),
    ]
    assert [r[0] for r in sort_results(rows, sort_by="status")] == [
        "a.example.com", "z.example.com", "b.example.com",
        "m.example.com"]


def test_sort_by_ip_ipv4_numeric_then_ipv6_then_no_ip():
    ordered = [r[0] for r in sort_results(_rows(), sort_by="ip")]
    assert ordered == [
        "apple.example.com",   # 192.0.2.2
        "zebra.example.com",   # 192.0.2.10 (numeric: 2 < 10, not lexical)
        "mango.example.com",   # 2001:db8::1
        "berry.example.com",   # no IP
    ]


def test_sort_by_ip_first_ip_decides_multi_ip_rows():
    rows = [
        ("a.example.com", "200", "Brute", "192.0.2.9, 192.0.2.1", ""),
        ("b.example.com", "200", "Brute", "192.0.2.3", ""),
    ]
    assert [r[0] for r in sort_results(rows, sort_by="ip")] == [
        "b.example.com", "a.example.com"]


def test_sort_by_ip_ties_break_on_subdomain():
    rows = [
        ("z.example.com", "200", "Brute", "192.0.2.1", ""),
        ("a.example.com", "200", "Brute", "192.0.2.1", ""),
    ]
    assert [r[0] for r in sort_results(rows, sort_by="ip")] == [
        "a.example.com", "z.example.com"]


def test_sort_by_unknown_key_raises():
    with pytest.raises(ValueError, match="unknown sort key"):
        sort_results(_rows(), sort_by="bogus")


def test_sort_by_empty_input():
    assert sort_results([], sort_by="status") == []
    assert sort_results([], sort_by="ip") == []


# ---------------------------------------------------------------------------
# Stubs (installed into sys.modules before importing subx.cli)
# ---------------------------------------------------------------------------

def _install_stubs():
    # --- click ---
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

    # --- rich ---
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

    # --- dns (import-time only; the fake Validator never touches it) ---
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
from subx.cli import render_results  # noqa: E402


# ---------------------------------------------------------------------------
# Render-level tests: render_results() with a collecting fake log
# ---------------------------------------------------------------------------

class _FakeConsole:
    def __init__(self):
        self.printed = []

    def print(self, *args, **kwargs):
        self.printed.append(" ".join(str(a) for a in args))


class _CollectingLog:
    def __init__(self):
        self.infos = []

    def info(self, *args, **kwargs):
        self.infos.append(" ".join(str(a) for a in args))

    def warning(self, *args, **kwargs):
        pass

    def error(self, *args, **kwargs):
        pass


class _FakeValidator:
    wildcard_filtered = 0
    dns_cache_hits = 0
    http_probe_retries = 0


def _render(tmp_path, rows, sort_by):
    out_file = tmp_path / "out.json"
    console = _FakeConsole()
    log = _CollectingLog()
    found = {r[0]: "Brute" for r in rows}
    render_results(console, log, list(rows), found, _FakeValidator(),
                   str(out_file), False, False, time.time(),
                   sort_by=sort_by)
    return json.loads(out_file.read_text())


def test_render_sort_by_status_orders_json_and_records_key(tmp_path):
    data = _render(tmp_path, _rows(), "status")
    assert [r["subdomain"] for r in data["results"]] == [
        "zebra.example.com", "berry.example.com", "apple.example.com",
        "mango.example.com"]
    assert data["stats"]["sort_by"] == "status"


def test_render_sort_by_ip_orders_json_and_records_key(tmp_path):
    data = _render(tmp_path, _rows(), "ip")
    assert [r["subdomain"] for r in data["results"]] == [
        "apple.example.com", "zebra.example.com", "mango.example.com",
        "berry.example.com"]
    assert data["stats"]["sort_by"] == "ip"


def test_render_default_sort_by_name_records_key(tmp_path):
    data = _render(tmp_path, _rows(), "name")
    assert [r["subdomain"] for r in data["results"]] == [
        "apple.example.com", "berry.example.com", "mango.example.com",
        "zebra.example.com"]
    assert data["stats"]["sort_by"] == "name"


# ---------------------------------------------------------------------------
# End-to-end tests: the --sort-by flag threads through main()
# ---------------------------------------------------------------------------

class _MainFakeValidator:
    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        ips = {
            "www.example.com": (["192.0.2.10"], "200"),
            "mail.example.com": (["192.0.2.2"], "404"),
            "ftp.example.com": (["192.0.2.3"], "200"),
        }[sub]
        return (ips[0], ips[1], None)


def _run_main(monkeypatch, tmp_path, sort_by=None):
    monkeypatch.setattr(subx.cli, "Validator", _MainFakeValidator)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\nmail\nftp\n")
    out_file = tmp_path / "out.json"
    console = subx.cli.console
    console.printed.clear()
    kwargs = dict(
        domain="example.com",
        wordlist=str(wordlist),
        threads=1,
        timeout=5.0,
        http_timeout=3.0,
        dns_retries=1,
        http_retries=1,
        source_timeout=15.0,
        resolver=None,
        output=str(out_file),
        no_passive=True,
        no_brute=False,
        exclude_sub=(),
        no_http=False,
        only_live=False,
        verbose=False,
        quiet=True,
    )
    if sort_by is not None:
        kwargs["sort_by"] = sort_by
    subx.cli.main(**kwargs)
    return json.loads(out_file.read_text())


def test_main_sort_by_status_puts_live_first(monkeypatch, tmp_path):
    data = _run_main(monkeypatch, tmp_path, sort_by="status")
    assert [r["subdomain"] for r in data["results"]] == [
        "ftp.example.com", "www.example.com", "mail.example.com"]
    assert data["stats"]["sort_by"] == "status"


def test_main_sort_by_ip_groups_by_address(monkeypatch, tmp_path):
    data = _run_main(monkeypatch, tmp_path, sort_by="ip")
    assert [r["subdomain"] for r in data["results"]] == [
        "mail.example.com", "ftp.example.com", "www.example.com"]
    assert data["stats"]["sort_by"] == "ip"


def test_main_default_sort_by_name(monkeypatch, tmp_path):
    data = _run_main(monkeypatch, tmp_path)
    assert [r["subdomain"] for r in data["results"]] == [
        "ftp.example.com", "mail.example.com", "www.example.com"]
    assert data["stats"]["sort_by"] == "name"
