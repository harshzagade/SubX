"""Tests for the remote wordlist (``-w https://...``).

``load_wordlist_from_url()`` / ``is_remote_wordlist()`` live in
stdlib-only ``subx/wordlist.py`` and are tested directly against a
real local HTTP server (no network beyond loopback). The CLI wiring
(a failed fetch fails fast with exit 2; a fetched list flows into
the brute-force phase) is tested by driving the real ``main()`` with
a fake ``Validator`` -- click, rich and dnspython are not installed
where the suite runs, so this module installs minimal stubs for
them before importing ``subx.cli`` (same approach as the
exclude-cname tests).
"""

import http.server
import logging
import sys
import threading
import types

import pytest

from subx.wordlist import (is_remote_wordlist, load_wordlist_from_url,
                           DEFAULT_REMOTE_WORDLIST_MAX_BYTES)


def test_is_remote_wordlist_only_urls():
    assert is_remote_wordlist("https://example.com/words.txt") is True
    assert is_remote_wordlist("http://127.0.0.1:8000/words.txt") is True
    assert is_remote_wordlist("HTTPS://EXAMPLE.COM/W.TXT") is True
    assert is_remote_wordlist("/path/to/words.txt") is False
    assert is_remote_wordlist("words.txt") is False
    assert is_remote_wordlist("-") is False
    assert is_remote_wordlist(None) is False


class _WordlistHandler(http.server.BaseHTTPRequestHandler):
    """Serves one fixed wordlist body; behaviour set per test."""

    body = b"api\nwww\n\nMAIL\n"
    status = 200
    declare_length = True

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Type", "text/plain")
        if self.declare_length:
            self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        if self.status == 200:
            self.wfile.write(self.body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def wordlist_server():
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), _WordlistHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/words.txt"
    server.shutdown()
    server.server_close()


def test_fetch_success_normalizes_like_local_file(wordlist_server):
    words = load_wordlist_from_url(wordlist_server)
    assert words == ["api", "www", "mail"]


def test_fetch_http_error_raises_value_error(wordlist_server, monkeypatch):
    monkeypatch.setattr(_WordlistHandler, "status", 404)
    monkeypatch.setattr(_WordlistHandler, "body", b"not found")
    with pytest.raises(ValueError, match="HTTP 404"):
        load_wordlist_from_url(wordlist_server)


def test_fetch_declared_length_over_cap_raises_before_reading(
        wordlist_server, monkeypatch):
    monkeypatch.setattr(_WordlistHandler, "body", b"x" * 50)
    with pytest.raises(ValueError, match="over the .* cap"):
        load_wordlist_from_url(wordlist_server, max_bytes=10)


def test_fetch_streaming_over_cap_raises_value_error(
        wordlist_server, monkeypatch):
    # No Content-Length: the cap must still trip while streaming.
    monkeypatch.setattr(_WordlistHandler, "declare_length", False)
    monkeypatch.setattr(_WordlistHandler, "body", b"a" * 100 + b"\n")
    with pytest.raises(ValueError, match="exceeds the .* cap"):
        load_wordlist_from_url(wordlist_server, max_bytes=10)


def test_fetch_connection_refused_raises_value_error():
    with pytest.raises(ValueError, match="fetch failed"):
        load_wordlist_from_url("http://127.0.0.1:9/words.txt", timeout=2.0)


def test_default_cap_is_10_mib():
    assert DEFAULT_REMOTE_WORDLIST_MAX_BYTES == 10 * 1024 * 1024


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


class _RecordingValidator:
    """Fake Validator that records probed subdomains; never hits DNS."""

    instances = []

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set(kwargs.get("wildcard_ips") or ())
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0
        self.validated = []
        _RecordingValidator.instances.append(self)

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        self.validated.append(sub)
        return None


def _run_main(monkeypatch, **kwargs):
    monkeypatch.setattr(subx.cli, "Validator", _RecordingValidator)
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
    )
    params.update(kwargs)
    return subx.cli.main(**params)


def test_cli_failed_fetch_exits_2(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch,
                  wordlist="http://127.0.0.1:9/words.txt")
    assert exc.value.code == 2


def test_cli_fetched_list_flows_into_brute_force(
        monkeypatch, wordlist_server):
    _RecordingValidator.instances.clear()
    _run_main(monkeypatch, wordlist=wordlist_server)
    assert _RecordingValidator.instances
    validated = _RecordingValidator.instances[-1].validated
    assert sorted(validated) == [
        "api.example.com", "mail.example.com", "www.example.com"]
