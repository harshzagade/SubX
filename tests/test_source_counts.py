"""Tests for per-source candidate counts in the scan summary.

``Enumerator.source_counts`` records how many candidates each passive
source contributed (0 for a source that returned nothing or failed,
so a silently dead source is visible), ``render_results()`` prints
them as a ``Passive sources:`` line next to ``Sources:`` and carries
them in the JSON ``stats`` block as ``passive_source_counts``.

click, rich, dnspython and requests are not installed where the suite
runs, so this module installs minimal stubs for them before importing
``subx.cli`` (same approach as test_status_breakdown.py). The
render-level tests drive the real ``main()`` with fake Enumerator and
Validator classes.
"""

import json
import logging
import sys
import types
import unittest
from unittest.mock import patch

import requests

from subx.enumerator import Enumerator


def _quiet_enumerator(**kwargs):
    enumerator = Enumerator("example.com", **kwargs)
    # Silence logging; the tests assert on return values and counters.
    enumerator.log = logging.getLogger("subx.test")
    enumerator.log.addHandler(logging.NullHandler())
    return enumerator


def _patch_all_sources(enumerator, **overrides):
    """Patch every passive source method so no test makes a real HTTP
    request; unlisted sources return an empty set."""
    patchers = []
    for method in ("_crtsh", "_hackertarget", "_alienvault", "_urlscan"):
        patchers.append(patch.object(
            enumerator, method,
            return_value=overrides.get(method, set())))
    for p in patchers:
        p.start()
    return patchers


class TestSourceCounts(unittest.TestCase):
    def test_counts_recorded_per_source_including_zero(self):
        enumerator = _quiet_enumerator()
        patchers = _patch_all_sources(
            enumerator,
            _crtsh={"a.example.com", "b.example.com"},
            _hackertarget={"c.example.com"},
        )
        try:
            result = enumerator.passive_enumerate()
        finally:
            for p in patchers:
                p.stop()

        self.assertEqual(result, {
            "a.example.com", "b.example.com", "c.example.com"})
        # Sources that returned nothing still record 0 -- a dead
        # source must show up in the summary, not vanish from it.
        self.assertEqual(enumerator.source_counts, {
            "crt.sh": 2, "HackerTarget": 1, "AlienVault": 0,
            "urlscan.io": 0})

    def test_failed_source_counts_zero_and_is_recorded(self):
        enumerator = _quiet_enumerator()
        patchers = _patch_all_sources(
            enumerator, _hackertarget={"b.example.com"})
        try:
            with patch.object(enumerator, "_crtsh",
                              side_effect=requests.Timeout("slow")):
                result = enumerator.passive_enumerate()
        finally:
            for p in patchers:
                p.stop()

        self.assertEqual(result, {"b.example.com"})
        self.assertEqual(enumerator.source_counts["crt.sh"], 0)
        self.assertIn("crt.sh", enumerator.source_failures)

    def test_overlap_credited_to_both_sources(self):
        # A candidate found by two sources counts for both: the
        # per-source total can exceed the number of unique
        # candidates, and the summary must not hide that.
        enumerator = _quiet_enumerator()
        patchers = _patch_all_sources(
            enumerator,
            _crtsh={"shared.example.com"},
            _alienvault={"shared.example.com"},
        )
        try:
            result = enumerator.passive_enumerate()
        finally:
            for p in patchers:
                p.stop()

        self.assertEqual(result, {"shared.example.com"})
        self.assertEqual(enumerator.source_counts["crt.sh"], 1)
        self.assertEqual(enumerator.source_counts["AlienVault"], 1)

    def test_only_source_restricts_recorded_counts(self):
        enumerator = _quiet_enumerator(only_sources=["crtsh"])
        patchers = _patch_all_sources(
            enumerator, _crtsh={"a.example.com"})
        try:
            result = enumerator.passive_enumerate()
        finally:
            for p in patchers:
                p.stop()

        self.assertEqual(result, {"a.example.com"})
        self.assertEqual(enumerator.source_counts, {"crt.sh": 1})

    def test_counts_empty_before_passive_enumerate(self):
        self.assertEqual(Enumerator("example.com").source_counts, {})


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
# Render-level tests: the Passive sources line and the JSON stats block.
# ---------------------------------------------------------------------------

class _FakeEnumerator:
    # crt.sh contributes 2 (api + cdn), AlienVault 1 (api again --
    # the overlap is credited to both), the other two nothing.
    # Counts are filled in by passive_enumerate(), like the real
    # Enumerator, so --no-passive leaves them empty.
    def __init__(self, domain, source_timeout=None, only_sources=None):
        self.source_failures = {}
        self.source_counts = {}

    def passive_enumerate(self):
        self.source_counts = {
            "crt.sh": 2, "HackerTarget": 0, "AlienVault": 1,
            "urlscan.io": 0}
        return {"api.example.com", "cdn.example.com"}


class _FakeValidator:
    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        return (["93.184.216.34"], 200, None)


def _run_main(monkeypatch, tmp_path, no_passive=False):
    monkeypatch.setattr(subx.cli, "Enumerator", _FakeEnumerator)
    monkeypatch.setattr(subx.cli, "Validator", _FakeValidator)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\nmail\nftp\n")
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
        no_passive=no_passive,
        no_brute=False,
        exclude_sub=(),
        no_http=False,
        only_live=False,
        verbose=False,
        quiet=False,
    )
    return out_file, console


def test_passive_sources_line_printed_and_json_stats_match(
        monkeypatch, tmp_path):
    out_file, console = _run_main(monkeypatch, tmp_path)
    text = "\n".join(console.printed)
    # Zero-count sources are listed too -- that is the point: a
    # silently dead source must be visible, not omitted.
    assert ("Passive sources: crt.sh: 2, HackerTarget: 0, "
            "AlienVault: 1, urlscan.io: 0") in text
    # The existing Sources line (per result-row source label) is
    # still there alongside it.
    assert "Sources: Passive: 2, Brute: 3" in text

    data = json.loads(out_file.read_text())
    assert data["stats"]["passive_source_counts"] == {
        "crt.sh": 2, "HackerTarget": 0, "AlienVault": 1, "urlscan.io": 0,
    }


def test_no_passive_means_no_line_and_empty_stats(monkeypatch, tmp_path):
    out_file, console = _run_main(monkeypatch, tmp_path, no_passive=True)
    text = "\n".join(console.printed)
    assert "Passive sources:" not in text

    data = json.loads(out_file.read_text())
    assert data["stats"]["passive_source_counts"] == {}


if __name__ == "__main__":
    unittest.main()
