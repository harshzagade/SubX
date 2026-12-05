"""Tests for the ``--https-only`` flag: the HTTP probe tries only HTTPS,
never falling back to plain HTTP, so a host that answers only on HTTP
is reported "No HTTP".

The structure follows test_no_follow_redirects.py: dns/requests stubs
in-file, a validator_factory fixture for unit tests, and a CLI wiring
test at the bottom using the same full click/rich/dns stubs as
test_skip_passive.py.
"""

import json
import logging
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# DNS stub installer (unit tests only -- shared with the validator fixture)
# ---------------------------------------------------------------------------

def _install_dns_stub(resolve_map):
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

    class FakeResolver:
        def __init__(self):
            self.timeout = None
            self.lifetime = None
            self.port = 53

        def resolve(self, name, rdtype):
            key = str(name).rstrip(".").lower()
            if str(rdtype).upper() == "CNAME":
                raise NoAnswer(key)
            if key in resolve_map:
                return [FakeRdata(ip) for ip in resolve_map[key]]
            raise NXDOMAIN(key)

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
    def make(resolve_map, **kwargs):
        _install_dns_stub(resolve_map)
        import importlib
        import subx.validator
        importlib.reload(subx.validator)
        return subx.validator.Validator(**kwargs)

    yield make
    for mod_name in ("dns", "dns.resolver", "dns.exception"):
        sys.modules.pop(mod_name, None)


# ---------------------------------------------------------------------------
# Fake requests module for unit tests
# ---------------------------------------------------------------------------

class _FakeRequests:
    """Stand-in for ``requests``.

    HTTPS URLs return 200; HTTP URLs return 200 as well, so we can
    distinguish whether the HTTP fallback was attempted by inspecting
    ``calls``. The url attribute always equals the requested URL so no
    final_url is recorded.
    """

    class RequestException(Exception):
        pass

    class ConnectionError(RequestException):
        pass

    class Timeout(RequestException):
        pass

    def __init__(self, https_status=200, http_status=200,
                 https_raises=False):
        self.calls = []
        self._https_status = https_status
        self._http_status = http_status
        self._https_raises = https_raises

    def get(self, url, **kwargs):
        self.calls.append(url)
        if url.startswith("https://"):
            if self._https_raises:
                raise self.ConnectionError("refused")
            return types.SimpleNamespace(
                status_code=self._https_status,
                url=url,
                content=b"",
                history=[],
            )
        # plain HTTP
        return types.SimpleNamespace(
            status_code=self._http_status,
            url=url,
            content=b"",
            history=[],
        )


def _patched_requests(monkeypatch, fake):
    module = sys.modules["subx.validator"]
    monkeypatch.setattr(module, "requests", fake)
    return module


# ---------------------------------------------------------------------------
# Validator unit tests
# ---------------------------------------------------------------------------

class TestHttpsOnlyValidator:
    def test_https_only_never_calls_http(self, validator_factory, monkeypatch):
        """With https_only=True the probe never touches http://."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              https_only=True)
        fake = _FakeRequests()
        _patched_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == 200
        # Only the HTTPS URL was tried.
        assert all(url.startswith("https://") for url in fake.calls)
        assert any("http://" not in url for url in fake.calls)
        http_calls = [u for u in fake.calls if u.startswith("http://")]
        assert http_calls == []

    def test_https_only_http_host_reports_no_http(
            self, validator_factory, monkeypatch):
        """A host that only answers on HTTP is reported 'No HTTP' with https_only."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              https_only=True)
        # HTTPS raises (refused), HTTP would succeed but should not be tried.
        fake = _FakeRequests(https_raises=True, http_status=200)
        _patched_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == "No HTTP"
        # Confirm HTTP was not tried.
        http_calls = [u for u in fake.calls if u.startswith("http://")]
        assert http_calls == []

    def test_default_still_falls_back_to_http(
            self, validator_factory, monkeypatch):
        """Without https_only, the probe falls back to HTTP when HTTPS fails."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]})
        assert v.https_only is False
        # HTTPS fails, HTTP succeeds.
        fake = _FakeRequests(https_raises=True, http_status=200)
        _patched_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == 200
        http_calls = [u for u in fake.calls if u.startswith("http://")]
        assert http_calls == ["http://www.example.com"]

    def test_fetch_title_https_only_never_calls_http(
            self, validator_factory, monkeypatch):
        """fetch_title with https_only never tries http://."""

        class _FakeRequestsTitle:
            class RequestException(Exception):
                pass
            class ConnectionError(RequestException):
                pass
            class Timeout(RequestException):
                pass

            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                return types.SimpleNamespace(
                    status_code=200,
                    url=url,
                    content=b"<html><head><title>Test</title></head></html>",
                    history=[],
                )

        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              https_only=True)
        fake = _FakeRequestsTitle()
        _patched_requests(monkeypatch, fake)
        title = v.fetch_title("www.example.com")
        assert title == "Test"
        http_calls = [u for u in fake.calls if u.startswith("http://")]
        assert http_calls == []

    def test_fetch_title_default_falls_back_to_http(
            self, validator_factory, monkeypatch):
        """fetch_title without https_only falls back to HTTP when HTTPS fails."""

        class _FailHttpsRequests:
            class RequestException(Exception):
                pass
            class ConnectionError(RequestException):
                pass
            class Timeout(RequestException):
                pass

            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                if url.startswith("https://"):
                    raise self.ConnectionError("refused")
                return types.SimpleNamespace(
                    status_code=200,
                    url=url,
                    content=b"<html><head><title>HTTP Title</title></head></html>",
                    history=[],
                )

        v = validator_factory({"www.example.com": ["192.0.2.10"]})
        fake = _FailHttpsRequests()
        _patched_requests(monkeypatch, fake)
        title = v.fetch_title("www.example.com")
        assert title == "HTTP Title"
        http_calls = [u for u in fake.calls if u.startswith("http://")]
        assert http_calls == ["http://www.example.com"]


# ---------------------------------------------------------------------------
# Full click/rich/dns stubs for CLI wiring tests
# ---------------------------------------------------------------------------

def _install_stubs():
    click = types.ModuleType("click")

    def _identity_decorator(*dargs, **dkwargs):
        def wrap(fn):
            return fn
        return wrap

    class _DummyType:
        def __init__(self, *args, **kwargs):
            pass

    click.Command = object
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

import subx.cli  # noqa: E402


# ---------------------------------------------------------------------------
# CLI wiring tests: --https-only reaches Validator, only https:// called.
# ---------------------------------------------------------------------------

class TestHttpsOnlyCli:
    def _run_main(self, monkeypatch, tmp_path, https_only=False,
                  no_http=False):
        captured = {}
        https_urls = []

        class FakeValidator:
            def __init__(self, *args, **kwargs):
                captured.update(kwargs)
                self.wildcard_ips = set()
                self.wildcard_filtered = 0
                self.dns_cache_hits = 0
                self.final_urls = {}
                self.redirect_counts = {}
                self.body_hashes = {}

            def detect_wildcard(self, domain):
                return set()

            def validate(self, sub, check_http=True):
                # Record any HTTP probe we "would" make.
                if check_http:
                    proto = "https" if captured.get("https_only") else "both"
                    https_urls.append((sub, proto))
                return (["93.184.216.34"], 200, None)

        class FakeEnumerator:
            def __init__(self, domain, source_timeout=None,
                         only_sources=None):
                self.domain = domain
                self.log = None
                self.source_counts = {}

            def passive_enumerate(self):
                return {"www.example.com"}

        monkeypatch.setattr(subx.cli, "Validator", FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", FakeEnumerator)

        out_file = tmp_path / "out.json"
        subx.cli.main(
            domain="example.com",
            wordlist=None,
            threads=1,
            timeout=5.0,
            http_timeout=3.0,
            dns_retries=1,
            http_retries=1,
            source_timeout=15.0,
            resolver=None,
            output=str(out_file),
            no_passive=False,
            no_brute=True,
            exclude_sub=(),
            no_http=no_http,
            only_live=False,
            verbose=False,
            quiet=True,
            only_source=(),
            https_only=https_only,
        )
        return captured, out_file

    def test_https_only_reaches_validator(self, monkeypatch, tmp_path):
        captured, out_file = self._run_main(
            monkeypatch, tmp_path, https_only=True)
        assert captured.get("https_only") is True
        data = json.loads(out_file.read_text())
        assert [r["subdomain"] for r in data["results"]] == ["www.example.com"]

    def test_https_only_false_by_default(self, monkeypatch, tmp_path):
        captured, _out_file = self._run_main(monkeypatch, tmp_path)
        assert captured.get("https_only") is False

    def test_https_only_plus_no_http_exits_2(self, monkeypatch, tmp_path):
        """--https-only combined with --no-http fails fast with exit 2."""
        monkeypatch.setattr(subx.cli, "Validator", lambda **kw: None)
        monkeypatch.setattr(subx.cli, "Enumerator", lambda **kw: None)
        with pytest.raises(SystemExit) as exc_info:
            self._run_main(monkeypatch, tmp_path,
                           https_only=True, no_http=True)
        assert exc_info.value.code == 2
