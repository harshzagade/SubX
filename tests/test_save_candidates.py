"""Tests for --save-candidates FILE (raw candidate dump).

Covers the ``save_candidates()`` helper in ``subx.results`` and
end-to-end CLI behaviour driven via the real ``subx.cli.main`` with
stubbed dns/requests (following the pattern in test_input.py).

The stubs are installed in-file so the suite runs in environments
where dnspython, click, and rich are not installed.
"""

import logging
import sys
import types

import pytest

from subx.results import save_candidates  # noqa: E402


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


# ---------------------------------------------------------------------------
# Unit tests for save_candidates
# ---------------------------------------------------------------------------

class TestSaveCandidates:
    def test_sorts_dedupes_and_normalizes(self, tmp_path):
        out = tmp_path / "candidates.txt"
        written = save_candidates(
            out,
            [
                "WWW.Example.COM.",
                "  api.example.com  ",
                "www.example.com",
                "dev.example.com.",
            ],
        )
        assert written == 3
        assert out.read_text(encoding="utf-8") == (
            "api.example.com\n"
            "dev.example.com\n"
            "www.example.com\n"
        )

    def test_empty_input_writes_empty_file(self, tmp_path):
        out = tmp_path / "empty.txt"
        assert save_candidates(out, []) == 0
        assert out.read_text(encoding="utf-8") == ""

    def test_drops_blank_names(self, tmp_path):
        out = tmp_path / "candidates.txt"
        assert save_candidates(out, ["", "   ", "api.example.com"]) == 1
        assert out.read_text(encoding="utf-8") == "api.example.com\n"

    def test_missing_parent_dir_raises_oserror(self, tmp_path):
        with pytest.raises(OSError):
            save_candidates(
                tmp_path / "does_not_exist" / "candidates.txt",
                ["a.example.com"],
            )


# ---------------------------------------------------------------------------
# CLI end-to-end tests
# ---------------------------------------------------------------------------

class _FakeValidator:
    """Minimal Validator stand-in that always returns a 200."""

    fail_on_first = False

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0
        self.http_probe_retries = 0
        self.final_urls = {}
        self.redirect_counts = {}
        self.body_hashes = {}
        self.cert_expires_days = {}
        self._calls = 0

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        self._calls += 1
        if self.fail_on_first and self._calls == 1:
            raise KeyboardInterrupt()
        return (["93.184.216.34"], 200, None)


class _FakeEnumerator:
    """Minimal Enumerator stand-in returning configured passive subs."""

    passive_subs = []

    def __init__(self, domain, source_timeout=None, only_sources=None):
        self.domain = domain
        self.log = None
        self.source_counts = {}
        self.source_failures = {}

    def passive_enumerate(self):
        return list(self.passive_subs)


def _run_main(monkeypatch, tmp_path, **kwargs):
    """Helper: patch Validator/Enumerator and call main() with defaults."""
    monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
    monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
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
        output=None,
        no_passive=False,
        no_brute=True,
        exclude_sub=(),
        no_http=True,
        only_live=False,
        verbose=False,
        quiet=True,
        only_source=(),
        no_wildcard_check=True,
        input_file=None,
        save_candidates=None,
    )
    defaults.update(kwargs)
    subx.cli.main(**defaults)


class TestSaveCandidatesCli:
    def test_saves_passive_and_wordlist_candidates(self, monkeypatch,
                                                   tmp_path):
        """Passive + brute-force candidates land in the file, sorted."""
        wordlist_file = tmp_path / "words.txt"
        wordlist_file.write_text("admin\n", encoding="utf-8")
        cand_file = tmp_path / "raw_candidates.txt"
        _FakeEnumerator.passive_subs = ["api.example.com",
                                        "blog.example.com"]
        _FakeValidator.fail_on_first = False

        _run_main(monkeypatch, tmp_path, wordlist=str(wordlist_file),
                  no_brute=False, save_candidates=str(cand_file))

        assert cand_file.read_text(encoding="utf-8") == (
            "admin.example.com\n"
            "api.example.com\n"
            "blog.example.com\n"
        )

    def test_saves_input_mode_candidates(self, monkeypatch, tmp_path):
        """--input candidates are dumped too (no passive/brute phases)."""
        in_file = tmp_path / "input.txt"
        in_file.write_text("cdn.example.com\napp.example.com\n",
                           encoding="utf-8")
        cand_file = tmp_path / "from_input.txt"
        _FakeEnumerator.passive_subs = []
        _FakeValidator.fail_on_first = False

        _run_main(monkeypatch, tmp_path, input_file=str(in_file),
                  save_candidates=str(cand_file))

        assert cand_file.read_text(encoding="utf-8") == (
            "app.example.com\n"
            "cdn.example.com\n"
        )

    def test_unwritable_path_exits_2(self, monkeypatch, tmp_path):
        """A bad --save-candidates path fails fast with exit 2."""
        bad_path = tmp_path / "missing_dir" / "candidates.txt"
        _FakeEnumerator.passive_subs = ["a.example.com"]
        _FakeValidator.fail_on_first = False

        with pytest.raises(SystemExit) as exc_info:
            _run_main(monkeypatch, tmp_path,
                      save_candidates=str(bad_path))

        assert exc_info.value.code == 2

    def test_file_survives_interrupt_during_validation(self, monkeypatch,
                                                       tmp_path):
        """The dump happens before validation, so a Ctrl-C during the
        validation phase still leaves a complete candidates file.
        main() catches KeyboardInterrupt and exits 130."""
        cand_file = tmp_path / "interrupted.txt"
        _FakeEnumerator.passive_subs = ["z.example.com", "a.example.com"]
        _FakeValidator.fail_on_first = True

        with pytest.raises(SystemExit) as exc_info:
            _run_main(monkeypatch, tmp_path,
                      save_candidates=str(cand_file))

        assert exc_info.value.code == 130
        assert cand_file.read_text(encoding="utf-8") == (
            "a.example.com\n"
            "z.example.com\n"
        )
