"""Tests for the ``--probe-path`` flag: the HTTP probe uses a custom path
(e.g. '/healthz') instead of the root '/' for both the status check and
the title fetch, so application health endpoints can be targeted.

Structure mirrors test_https_only.py: a dns-stub-based ``validator_factory``
fixture for unit tests, a ``_FakeRequests`` class that records probe URLs,
and CLI wiring tests at the bottom using the same full stub pattern.
"""

import json
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# DNS stub installer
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
            # port attribute required by Validator.__init__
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
    """Stand-in for ``requests``. Records every URL passed to get().

    By default all URLs return 200. Setting ``https_raises=True`` makes
    HTTPS attempts raise ConnectionError, leaving HTTP as the fallback.
    """

    class RequestException(Exception):
        pass

    class ConnectionError(RequestException):
        pass

    class Timeout(RequestException):
        pass

    def __init__(self, https_raises=False, status=200):
        self.calls = []
        self._https_raises = https_raises
        self._status = status

    def get(self, url, **kwargs):
        self.calls.append(url)
        if url.startswith("https://") and self._https_raises:
            raise self.ConnectionError("refused")
        return types.SimpleNamespace(
            status_code=self._status,
            url=url,
            content=b"<html><head><title>Probe Page</title></head></html>",
            history=[],
        )


def _patch_requests(monkeypatch, fake):
    """Patch ``requests`` on the already-reloaded ``subx.validator`` module."""
    module = sys.modules["subx.validator"]
    monkeypatch.setattr(module, "requests", fake)
    return module


# ---------------------------------------------------------------------------
# Validator unit tests
# ---------------------------------------------------------------------------

class TestProbePathValidator:
    # ------------------------------------------------------------------
    # Test 1: default probe_path is '/'
    # ------------------------------------------------------------------
    def test_default_probe_path_is_root(self, validator_factory):
        """Validator defaults to '/' when no probe_path is passed."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]})
        assert v.probe_path == "/"

    # ------------------------------------------------------------------
    # Test 2: default '/' produces root URL in validate()
    # ------------------------------------------------------------------
    def test_default_probes_root_url(self, validator_factory, monkeypatch):
        """With probe_path='/' the probe URL is the bare host URL (no trailing slash)."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]})
        fake = _FakeRequests()
        _patch_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == 200
        # The first successful probe must be exactly the HTTPS root URL.
        assert fake.calls[0] == "https://www.example.com"

    # ------------------------------------------------------------------
    # Test 3: custom path is used in both HTTPS and HTTP attempts
    # ------------------------------------------------------------------
    def test_custom_path_used_in_https_and_http(
            self, validator_factory, monkeypatch):
        """With probe_path='/healthz', HTTPS tries that path; HTTP fallback also uses it."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              probe_path="/healthz")
        # HTTPS fails → HTTP fallback must carry the path too.
        fake = _FakeRequests(https_raises=True)
        _patch_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == 200
        # Both probe URLs must carry the path.
        assert "https://www.example.com/healthz" in fake.calls
        assert "http://www.example.com/healthz" in fake.calls
        # No probe should ever use the root path.
        assert "https://www.example.com/" not in fake.calls
        assert "http://www.example.com/" not in fake.calls

    # ------------------------------------------------------------------
    # Test 4: https_only + custom path only probes HTTPS with the path
    # ------------------------------------------------------------------
    def test_https_only_with_custom_path(self, validator_factory, monkeypatch):
        """https_only=True with a custom path probes only the HTTPS URL with that path."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              https_only=True, probe_path="/ping")
        fake = _FakeRequests()
        _patch_requests(monkeypatch, fake)
        ips, status, alias = v.validate("www.example.com", check_http=True)
        assert status == 200
        assert fake.calls == ["https://www.example.com/ping"]

    # ------------------------------------------------------------------
    # Test 5: fetch_title() uses the same custom path
    # ------------------------------------------------------------------
    def test_fetch_title_uses_custom_path(self, validator_factory, monkeypatch):
        """fetch_title() must use the same probe_path as validate()."""
        v = validator_factory({"www.example.com": ["192.0.2.10"]},
                              probe_path="/about")
        fake = _FakeRequests()
        _patch_requests(monkeypatch, fake)
        title = v.fetch_title("www.example.com")
        assert title == "Probe Page"
        # Title fetch must use the custom path, not root.
        assert fake.calls[0] == "https://www.example.com/about"
        assert all("/about" in url for url in fake.calls)

    # ------------------------------------------------------------------
    # Test 6: empty string raises ValueError
    # ------------------------------------------------------------------
    def test_empty_probe_path_raises(self, validator_factory):
        """An empty probe_path fails fast with ValueError."""
        with pytest.raises(ValueError, match="must not be empty"):
            validator_factory({}, probe_path="")

    # ------------------------------------------------------------------
    # Test 7: path without leading slash raises ValueError
    # ------------------------------------------------------------------
    def test_no_leading_slash_raises(self, validator_factory):
        """A probe_path without a leading '/' fails fast with ValueError."""
        with pytest.raises(ValueError, match="must start with '/'"):
            validator_factory({}, probe_path="healthz")

    # ------------------------------------------------------------------
    # Test 8: whitespace-only string raises ValueError
    # ------------------------------------------------------------------
    def test_whitespace_only_raises(self, validator_factory):
        """A probe_path of only whitespace strips to '' and raises ValueError."""
        with pytest.raises(ValueError, match="must not be empty"):
            validator_factory({}, probe_path="   ")

    # ------------------------------------------------------------------
    # Test 9: non-string raises ValueError
    # ------------------------------------------------------------------
    def test_non_string_raises(self, validator_factory):
        """A non-string probe_path fails fast with ValueError."""
        with pytest.raises(ValueError, match="must be a string"):
            validator_factory({}, probe_path=42)

    # ------------------------------------------------------------------
    # Test 10: None is treated as default '/'
    # ------------------------------------------------------------------
    def test_none_means_default(self, validator_factory):
        """probe_path=None is treated as '/', not an error."""
        v = validator_factory({}, probe_path=None)
        assert v.probe_path == "/"

    # ------------------------------------------------------------------
    # Test 11: leading/trailing whitespace is stripped
    # ------------------------------------------------------------------
    def test_whitespace_stripped(self, validator_factory):
        """Surrounding whitespace is stripped before validation."""
        v = validator_factory({}, probe_path="  /healthz  ")
        assert v.probe_path == "/healthz"


# ---------------------------------------------------------------------------
# Full click/rich/dns stubs for CLI wiring tests
# ---------------------------------------------------------------------------

def _install_cli_stubs():
    """Install minimal click, rich, and dns stubs so subx.cli can be imported."""
    import logging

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


_install_cli_stubs()

import subx.cli  # noqa: E402


# ---------------------------------------------------------------------------
# CLI wiring tests
# ---------------------------------------------------------------------------

class TestProbePathCli:
    """Verify --probe-path is wired through the CLI to Validator."""

    def _run_main(self, monkeypatch, tmp_path,
                  probe_path="/", no_http=False):
        """Run subx.cli.main() with a fake Validator/Enumerator.

        Returns (captured_kwargs, out_path) where captured_kwargs is
        the dict of kwargs passed to FakeValidator.__init__.
        """
        captured = {}
        probed_urls = []

        class FakeValidator:
            def __init__(self, **kwargs):
                captured.update(kwargs)
                self.wildcard_ips = set()
                self.wildcard_filtered = 0
                self.dns_cache_hits = 0
                self.final_urls = {}
                self.redirect_counts = {}
                self.body_hashes = {}
                self.cert_expires_days = {}
                self.http_probe_retries = 0
                # Expose the probe_path the CLI passed in.
                self._probe_path = kwargs.get("probe_path", "/")

            def detect_wildcard(self, domain):
                return set()

            def validate(self, sub, check_http=True):
                if check_http:
                    # Record what URL the real Validator would probe.
                    probed_urls.append(
                        f"https://{sub}{self._probe_path}"
                    )
                return (["93.184.216.34"], 200, None)

            def fetch_title(self, sub):
                return ""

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
            probe_path=probe_path,
        )
        return captured, out_file, probed_urls

    # ------------------------------------------------------------------
    # CLI Test 1: custom path reaches Validator constructor
    # ------------------------------------------------------------------
    def test_custom_path_reaches_validator(self, monkeypatch, tmp_path):
        """--probe-path '/healthz' is forwarded to Validator as probe_path='/healthz'."""
        captured, out_file, probed_urls = self._run_main(
            monkeypatch, tmp_path, probe_path="/healthz")
        assert captured.get("probe_path") == "/healthz"
        # The fake validator recorded the URL it would have probed.
        assert any("/healthz" in url for url in probed_urls)

    # ------------------------------------------------------------------
    # CLI Test 2: default '/' reaches Validator as '/'
    # ------------------------------------------------------------------
    def test_default_path_reaches_validator(self, monkeypatch, tmp_path):
        """When --probe-path is omitted the Validator receives '/'."""
        captured, _out, _urls = self._run_main(monkeypatch, tmp_path)
        assert captured.get("probe_path") == "/"

    # ------------------------------------------------------------------
    # CLI Test 3: --probe-path + --no-http exits 2
    # ------------------------------------------------------------------
    def test_probe_path_plus_no_http_exits_2(self, monkeypatch, tmp_path):
        """--probe-path with --no-http fails fast with exit code 2."""
        with pytest.raises(SystemExit) as exc_info:
            self._run_main(monkeypatch, tmp_path,
                           probe_path="/healthz", no_http=True)
        assert exc_info.value.code == 2

    # ------------------------------------------------------------------
    # CLI Test 4: default '/' + --no-http does NOT exit 2
    # (root path is the neutral default; only a custom path is meaningless)
    # ------------------------------------------------------------------
    def test_default_path_with_no_http_is_ok(self, monkeypatch, tmp_path):
        """probe_path='/' (the default) with --no-http is not an error."""
        # Should not raise -- the fail-fast only fires for non-default paths.
        captured, _out, _urls = self._run_main(
            monkeypatch, tmp_path, probe_path="/", no_http=True)
        assert captured.get("probe_path") == "/"

    # ------------------------------------------------------------------
    # CLI Test 5: scan results include the probed subdomain
    # ------------------------------------------------------------------
    def test_results_include_subdomain(self, monkeypatch, tmp_path):
        """The output JSON carries the subdomain, confirming the scan ran."""
        _captured, out_file, _urls = self._run_main(
            monkeypatch, tmp_path, probe_path="/status")
        data = json.loads(out_file.read_text())
        subdomains = [r["subdomain"] for r in data["results"]]
        assert "www.example.com" in subdomains
