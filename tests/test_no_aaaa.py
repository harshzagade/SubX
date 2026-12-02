"""Tests for the ``--no-aaaa`` flag: skip AAAA lookups entirely.

With ``Validator(no_aaaa=True)`` only A records are queried -- one
DNS query saved per candidate (plus the AAAA half of each wildcard
probe) -- at the cost that a v6-only name is then a miss, not a hit.
The stub resolver is rdtype-aware (same approach as test_aaaa.py):
A and AAAA answers live in separate maps, and every query is logged
so the tests can assert no AAAA query was ever issued.

click, rich, dnspython and requests are not installed where the suite
runs, so the end-to-end section installs minimal stubs for them
before importing ``subx.cli`` (same approach as
test_max_results.py).
"""

import json
import logging
import sys
import types

import pytest


def _install_dns_stub(a_map, aaaa_map=None, cname_map=None, calls=None):
    dns = types.ModuleType("dns")
    resolver_mod = types.ModuleType("dns.resolver")
    exception_mod = types.ModuleType("dns.exception")

    class NXDOMAIN(Exception):
        pass

    class NoAnswer(Exception):
        pass

    class Timeout(Exception):
        pass

    class DNSException(Exception):
        pass

    class FakeRdata:
        def __init__(self, ip):
            self._ip = ip

        def __str__(self):
            return self._ip

    class FakeCnameRdata:
        def __init__(self, target):
            self.target = target

    class FakeResolver:
        def __init__(self):
            self.timeout = None
            self.lifetime = None

        def resolve(self, name, rdtype):
            if calls is not None:
                calls.append((str(name).rstrip(".").lower(),
                              str(rdtype).upper()))
            key = str(name).rstrip(".").lower()
            rtype = str(rdtype).upper()
            if rtype == "CNAME":
                targets = (cname_map or {}).get(key)
                if targets:
                    return [FakeCnameRdata(t) for t in targets]
                raise NoAnswer(key)
            table = a_map if rtype == "A" else (aaaa_map or {})
            if key in table:
                return [FakeRdata(ip) for ip in table[key]]
            raise NoAnswer(key)

    resolver_mod.Resolver = FakeResolver
    resolver_mod.NXDOMAIN = NXDOMAIN
    resolver_mod.NoAnswer = NoAnswer
    resolver_mod.Timeout = Timeout
    exception_mod.DNSException = DNSException
    dns.resolver = resolver_mod
    dns.exception = exception_mod

    for mod_name, mod in (
        ("dns", dns),
        ("dns.resolver", resolver_mod),
        ("dns.exception", exception_mod),
    ):
        sys.modules[mod_name] = mod


@pytest.fixture()
def validator_factory():
    def make(a_map, aaaa_map=None, cname_map=None, **kwargs):
        calls = []
        _install_dns_stub(a_map, aaaa_map, cname_map, calls)
        import importlib

        import subx.validator

        importlib.reload(subx.validator)
        return subx.validator.Validator(**kwargs), calls

    yield make
    for mod_name in ("dns", "dns.resolver", "dns.exception"):
        sys.modules.pop(mod_name, None)


def test_no_aaaa_never_queries_aaaa(validator_factory):
    v, calls = validator_factory(
        {"www.example.com": ["192.0.2.10"]},
        {"www.example.com": ["2001:db8::1"]},
        no_aaaa=True,
    )
    ips, _, _ = v.validate("www.example.com", check_http=False)
    assert ips == ["192.0.2.10"]
    assert not any(rdtype == "AAAA" for _, rdtype in calls)
    # CNAME probe + A lookup only (no AAAA lookup).
    assert len(calls) == 2


def test_no_aaaa_dual_stack_reports_a_only(validator_factory):
    v, _ = validator_factory(
        {"www.example.com": ["192.0.2.10"]},
        {"www.example.com": ["2001:db8::1", "2001:db8::2"]},
        no_aaaa=True,
    )
    ips, status, alias = v.validate("www.example.com", check_http=False)
    assert ips == ["192.0.2.10"]
    assert status == "N/A"
    assert alias is None


def test_no_aaaa_ipv6_only_host_is_a_miss(validator_factory):
    # The documented trade-off: with --no-aaaa a v6-only name is a
    # miss, since A is the only type queried.
    v, _ = validator_factory(
        {},
        {"v6.example.com": ["2001:db8::2"]},
        no_aaaa=True,
    )
    assert v.validate("v6.example.com", check_http=False) is None


def test_no_aaaa_default_still_queries_aaaa(validator_factory):
    v, calls = validator_factory(
        {"www.example.com": ["192.0.2.10"]},
        {"www.example.com": ["2001:db8::1"]},
    )
    ips, _, _ = v.validate("www.example.com", check_http=False)
    assert ips == ["192.0.2.10", "2001:db8::1"]
    assert ("www.example.com", "AAAA") in calls


def test_no_aaaa_wildcard_probe_skips_aaaa(monkeypatch, validator_factory):
    # Both probes use the same fixed random label, so the v6-only
    # wildcard answer agrees across probes and would be detected --
    # unless --no-aaaa skips the AAAA half of each probe.
    v, calls = validator_factory(
        {},
        {"zzq.example.com": ["2001:db8::9"]},
        no_aaaa=True,
    )
    monkeypatch.setattr(v, "_random_label", lambda: "zzq")
    assert v.detect_wildcard("example.com") == set()
    assert not any(rdtype == "AAAA" for _, rdtype in calls)


def test_wildcard_probe_finds_v6_wildcard_without_flag(
        monkeypatch, validator_factory):
    v, _ = validator_factory(
        {},
        {"zzq.example.com": ["2001:db8::9"]},
    )
    monkeypatch.setattr(v, "_random_label", lambda: "zzq")
    assert v.detect_wildcard("example.com") == {"2001:db8::9"}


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


# ---------------------------------------------------------------------------
# End-to-end test: the --no-aaaa flag threads through main()
# ---------------------------------------------------------------------------

class _RecordingFakeValidator:
    seen_kwargs = {}

    def __init__(self, *args, **kwargs):
        type(self).seen_kwargs = dict(kwargs)
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        return (["93.184.216.34"], "200", None)


def test_main_no_aaaa_reaches_validator(monkeypatch, tmp_path):
    monkeypatch.setattr(subx.cli, "Validator", _RecordingFakeValidator)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\n")
    out_file = tmp_path / "out.json"
    console = subx.cli.console
    console.printed.clear()
    subx.cli.main(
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
        no_aaaa=True,
    )
    assert _RecordingFakeValidator.seen_kwargs.get("no_aaaa") is True
    data = json.loads(out_file.read_text())
    assert [r["subdomain"] for r in data["results"]] == ["www.example.com"]


def test_main_default_no_aaaa_is_false(monkeypatch, tmp_path):
    monkeypatch.setattr(subx.cli, "Validator", _RecordingFakeValidator)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\n")
    out_file = tmp_path / "out.json"
    console = subx.cli.console
    console.printed.clear()
    subx.cli.main(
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
    assert _RecordingFakeValidator.seen_kwargs.get("no_aaaa") is False
