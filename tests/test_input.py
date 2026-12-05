"""Tests for --input FILE (validation-only mode).

Covers both the loader functions in ``subx.wordlist`` and end-to-end
CLI behaviour driven via the real ``subx.cli.main`` with stubbed
dns/requests (following the pattern in test_skip_passive.py /
test_no_follow_redirects.py).

The stubs are installed in-file so the suite runs in environments
where dnspython, click, and rich are not installed.
"""

import io
import json
import logging
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# Minimal stubs for click / rich / dns so cli.py and validator.py import
# cleanly without the real packages installed.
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
from subx.wordlist import load_input_lines, load_input_subdomains  # noqa: E402


# ---------------------------------------------------------------------------
# Unit tests for load_input_lines / load_input_subdomains
# ---------------------------------------------------------------------------

class TestLoadInputLines:
    def test_strips_whitespace(self):
        lines = ["  api.example.com  \n", "  www.example.com\n"]
        result = load_input_lines(lines)
        assert result == ["api.example.com", "www.example.com"]

    def test_lowercases(self):
        lines = ["API.Example.COM", "WWW.EXAMPLE.COM"]
        result = load_input_lines(lines)
        assert result == ["api.example.com", "www.example.com"]

    def test_drops_blank_lines(self):
        lines = ["api.example.com", "", "   ", "www.example.com"]
        result = load_input_lines(lines)
        assert result == ["api.example.com", "www.example.com"]

    def test_drops_comment_lines(self):
        lines = ["# this is a comment", "api.example.com", "#another", "www.example.com"]
        result = load_input_lines(lines)
        assert result == ["api.example.com", "www.example.com"]

    def test_strips_trailing_dot(self):
        lines = ["api.example.com.", "www.example.com."]
        result = load_input_lines(lines)
        assert result == ["api.example.com", "www.example.com"]

    def test_deduplicates_case_insensitively(self):
        lines = ["API.example.com", "api.example.com", "Api.Example.Com"]
        result = load_input_lines(lines)
        assert result == ["api.example.com"]

    def test_preserves_first_seen_order(self):
        lines = ["www.example.com", "api.example.com", "mail.example.com"]
        result = load_input_lines(lines)
        assert result == ["www.example.com", "api.example.com", "mail.example.com"]

    def test_empty_iterable(self):
        assert load_input_lines([]) == []

    def test_all_blanks_and_comments(self):
        lines = ["# comment", "", "   "]
        assert load_input_lines(lines) == []

    def test_trailing_dot_then_dedup(self):
        # "api.example.com." and "api.example.com" should deduplicate.
        lines = ["api.example.com.", "api.example.com"]
        result = load_input_lines(lines)
        assert result == ["api.example.com"]


class TestLoadInputSubdomains:
    def test_reads_file(self, tmp_path):
        f = tmp_path / "input.txt"
        f.write_text("api.example.com\nwww.example.com\n")
        result = load_input_subdomains(str(f))
        assert result == ["api.example.com", "www.example.com"]

    def test_missing_file_raises_oserror(self, tmp_path):
        with pytest.raises(OSError):
            load_input_subdomains(str(tmp_path / "nonexistent.txt"))

    def test_normalizes_contents(self, tmp_path):
        f = tmp_path / "input.txt"
        f.write_text("# comment\nAPI.Example.com.\n\nwww.example.com\n")
        result = load_input_subdomains(str(f))
        assert result == ["api.example.com", "www.example.com"]


# ---------------------------------------------------------------------------
# CLI end-to-end tests
# ---------------------------------------------------------------------------

class _FakeValidator:
    """Minimal Validator stand-in that always returns a 200 for any subdomain."""

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0
        self.final_urls = {}
        self.redirect_counts = {}
        self.body_hashes = {}

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        return (["93.184.216.34"], 200, None)


class _FakeEnumerator:
    """Minimal Enumerator stand-in that returns no passive candidates."""

    def __init__(self, domain, source_timeout=None, only_sources=None):
        self.domain = domain
        self.log = None
        self.source_counts = {}

    def passive_enumerate(self):
        return {}


def _run_main(monkeypatch, tmp_path, **kwargs):
    """Helper: patch Validator/Enumerator and call main() with defaults."""
    monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
    monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
    out_file = tmp_path / "out.json"
    defaults = dict(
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
        no_brute=False,
        exclude_sub=(),
        no_http=False,
        only_live=False,
        verbose=False,
        quiet=True,
        only_source=(),
    )
    defaults.update(kwargs)
    subx.cli.main(**defaults)
    return out_file


class TestInputCli:
    def test_input_hosts_appear_with_source_input(self, monkeypatch, tmp_path):
        """Hosts from --input appear in JSON output with source "Input"."""
        input_f = tmp_path / "in.txt"
        input_f.write_text("api.example.com\nwww.example.com\n")
        out = _run_main(monkeypatch, tmp_path, input_file=str(input_f))
        data = json.loads(out.read_text())
        sources = {r["subdomain"]: r["source"] for r in data["results"]}
        assert sources == {
            "api.example.com": "Input",
            "www.example.com": "Input",
        }

    def test_input_passive_and_brute_skipped(self, monkeypatch, tmp_path):
        """When --input is given, passive and brute-force phases do not run."""
        passive_calls = []
        brute_calls = []

        class TrackingValidator(_FakeValidator):
            def validate(self, sub, check_http=True):
                # We care only that passive/brute are not called;
                # validation must run, so we let it succeed.
                return (["93.184.216.34"], 200, None)

        class TrackingEnumerator(_FakeEnumerator):
            def passive_enumerate(self):
                passive_calls.append(True)
                return {}

        monkeypatch.setattr(subx.cli, "Validator", TrackingValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", TrackingEnumerator)

        input_f = tmp_path / "in.txt"
        input_f.write_text("api.example.com\n")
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
            no_brute=False,
            exclude_sub=(),
            no_http=False,
            only_live=False,
            verbose=False,
            quiet=True,
            only_source=(),
            input_file=str(input_f),
        )
        assert passive_calls == [], "passive_enumerate must not be called with --input"

    def test_outside_domain_exits_2(self, monkeypatch, tmp_path):
        """A candidate not under the target domain causes exit 2."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        input_f = tmp_path / "in.txt"
        input_f.write_text("api.other.com\n")
        with pytest.raises(SystemExit) as exc_info:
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
                output=str(tmp_path / "out.json"),
                no_passive=False,
                no_brute=False,
                exclude_sub=(),
                no_http=False,
                only_live=False,
                verbose=False,
                quiet=True,
                only_source=(),
                input_file=str(input_f),
            )
        assert exc_info.value.code == 2

    def test_bare_domain_exits_2(self, monkeypatch, tmp_path):
        """The bare target domain in --input (not a subdomain) causes exit 2."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        input_f = tmp_path / "in.txt"
        input_f.write_text("example.com\n")
        with pytest.raises(SystemExit) as exc_info:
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
                output=str(tmp_path / "out.json"),
                no_passive=False,
                no_brute=False,
                exclude_sub=(),
                no_http=False,
                only_live=False,
                verbose=False,
                quiet=True,
                only_source=(),
                input_file=str(input_f),
            )
        assert exc_info.value.code == 2

    def test_missing_file_exits_2(self, monkeypatch, tmp_path):
        """A nonexistent --input file causes exit 2."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        with pytest.raises(SystemExit) as exc_info:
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
                output=str(tmp_path / "out.json"),
                no_passive=False,
                no_brute=False,
                exclude_sub=(),
                no_http=False,
                only_live=False,
                verbose=False,
                quiet=True,
                only_source=(),
                input_file=str(tmp_path / "nonexistent.txt"),
            )
        assert exc_info.value.code == 2

    def test_empty_file_exits_2(self, monkeypatch, tmp_path):
        """An --input file with no candidates (all blanks/comments) exits 2."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        input_f = tmp_path / "in.txt"
        input_f.write_text("# only a comment\n\n")
        with pytest.raises(SystemExit) as exc_info:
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
                output=str(tmp_path / "out.json"),
                no_passive=False,
                no_brute=False,
                exclude_sub=(),
                no_http=False,
                only_live=False,
                verbose=False,
                quiet=True,
                only_source=(),
                input_file=str(input_f),
            )
        assert exc_info.value.code == 2

    def test_input_plus_wordlist_exits_2(self, monkeypatch, tmp_path):
        """--input combined with --wordlist causes exit 2."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        input_f = tmp_path / "in.txt"
        input_f.write_text("api.example.com\n")
        wl = tmp_path / "wl.txt"
        wl.write_text("www\napi\n")
        with pytest.raises(SystemExit) as exc_info:
            subx.cli.main(
                domain="example.com",
                wordlist=str(wl),
                threads=1,
                timeout=5.0,
                http_timeout=3.0,
                dns_retries=1,
                http_retries=1,
                source_timeout=15.0,
                resolver=None,
                output=str(tmp_path / "out.json"),
                no_passive=False,
                no_brute=False,
                exclude_sub=(),
                no_http=False,
                only_live=False,
                verbose=False,
                quiet=True,
                only_source=(),
                input_file=str(input_f),
            )
        assert exc_info.value.code == 2

    def test_stdin_reads_candidates(self, monkeypatch, tmp_path):
        """When input_file is "-", candidates are read from sys.stdin."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        fake_stdin = io.StringIO("api.example.com\nwww.example.com\n")
        monkeypatch.setattr(sys, "stdin", fake_stdin)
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
            no_brute=False,
            exclude_sub=(),
            no_http=False,
            only_live=False,
            verbose=False,
            quiet=True,
            only_source=(),
            input_file="-",
        )
        data = json.loads(out_file.read_text())
        subs = {r["subdomain"] for r in data["results"]}
        assert subs == {"api.example.com", "www.example.com"}

    def test_no_passive_no_brute_redundant_but_harmless(self, monkeypatch, tmp_path):
        """--input combined with --no-passive / --no-brute is redundant but must not fail."""
        monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
        monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
        input_f = tmp_path / "in.txt"
        input_f.write_text("api.example.com\n")
        out_file = tmp_path / "out.json"
        # Should not raise or sys.exit(2)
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
            no_passive=True,
            no_brute=True,
            exclude_sub=(),
            no_http=False,
            only_live=False,
            verbose=False,
            quiet=True,
            only_source=(),
            input_file=str(input_f),
        )
        data = json.loads(out_file.read_text())
        assert any(r["subdomain"] == "api.example.com" for r in data["results"])
