"""Tests for the ``--max-candidates N`` candidate cap.

``cap_candidates()`` in ``subx/results.py`` keeps the first N entries
(in sorted / lexicographic order) from the raw candidate dict and
reports how many were hidden.  The cap is applied in ``main()`` after
passive + brute-force enumeration and before ``--save-candidates`` and
validation, so both the dump file and the validation phase see the
reduced set.  The JSON ``stats`` block carries ``max_candidates`` and
``hidden_by_max_candidates``.

click, rich, dnspython and requests are not installed where the suite
runs, so this module installs minimal stubs before importing
``subx.cli`` (same approach used by test_max_results.py and
test_save_candidates.py).  The end-to-end tests drive the real
``main()`` with fake ``Validator`` and ``Enumerator`` stand-ins.
"""

import json
import logging
import sys
import types

import pytest

from subx.results import cap_candidates


# ---------------------------------------------------------------------------
# Unit tests: cap_candidates()
# ---------------------------------------------------------------------------

def test_none_is_noop_keeps_all():
    """None max_candidates returns a copy with all entries preserved."""
    d = {"b.example.com": "Passive", "a.example.com": "Brute"}
    result, hidden = cap_candidates(d, None)
    assert hidden == 0
    assert result == d
    # Must be a new dict (not the same object)
    assert result is not d


def test_n_larger_than_size_keeps_all():
    """N >= len(candidates) returns all entries and hides nothing."""
    d = {"b.example.com": "Passive", "a.example.com": "Brute"}
    result, hidden = cap_candidates(d, 10)
    assert hidden == 0
    assert set(result) == {"a.example.com", "b.example.com"}


def test_n_equal_to_size_keeps_all():
    """N == len(candidates) is an exact fit — zero hidden."""
    d = {"b.example.com": "Passive", "a.example.com": "Brute"}
    result, hidden = cap_candidates(d, 2)
    assert hidden == 0
    assert set(result) == {"a.example.com", "b.example.com"}


def test_sorted_first_n_selection():
    """With N=2 out of 4, keeps the two lexicographically smallest keys."""
    d = {
        "d.example.com": "Passive",
        "b.example.com": "Brute",
        "c.example.com": "Both",
        "a.example.com": "Passive",
    }
    result, hidden = cap_candidates(d, 2)
    assert list(result.keys()) == ["a.example.com", "b.example.com"]
    assert hidden == 2


def test_n_equals_one():
    """N=1 keeps only the alphabetically first candidate."""
    d = {
        "www.example.com": "Brute",
        "api.example.com": "Passive",
        "cdn.example.com": "Brute",
    }
    result, hidden = cap_candidates(d, 1)
    assert list(result.keys()) == ["api.example.com"]
    assert hidden == 2


def test_empty_dict_no_error():
    """Empty input always returns empty dict and 0 hidden."""
    result, hidden = cap_candidates({}, 5)
    assert result == {}
    assert hidden == 0


def test_source_labels_preserved():
    """The source label for each kept key is not changed."""
    d = {
        "c.example.com": "Both",
        "a.example.com": "Passive",
        "b.example.com": "Brute",
    }
    result, hidden = cap_candidates(d, 2)
    assert result["a.example.com"] == "Passive"
    assert result["b.example.com"] == "Brute"
    assert hidden == 1


def test_input_dict_not_mutated():
    """cap_candidates never modifies the original dict."""
    original = {
        "z.example.com": "Passive",
        "a.example.com": "Brute",
        "m.example.com": "Both",
    }
    snapshot = dict(original)
    cap_candidates(original, 1)
    assert original == snapshot


# ---------------------------------------------------------------------------
# Stubs (installed into sys.modules before importing subx.cli)
# ---------------------------------------------------------------------------

def _install_stubs():
    # Only install if not already present (another test module may have
    # installed them first in this process).
    if "click" in sys.modules:
        return

    # --- click ---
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

    # --- dns (import-time only; fake Validator never touches it) ---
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
# End-to-end helpers
# ---------------------------------------------------------------------------

class _FakeValidator:
    """Minimal Validator stand-in that always returns a 200."""

    def __init__(self, *args, **kwargs):
        self.wildcard_ips = set()
        self.wildcard_filtered = 0
        self.dns_cache_hits = 0
        self.http_probe_retries = 0
        self.final_urls = {}
        self.redirect_counts = {}
        self.body_hashes = {}
        self.cert_expires_days = {}

    def detect_wildcard(self, domain):
        return set()

    def validate(self, sub, check_http=True):
        return (["93.184.216.34"], 200, None)


class _FakeEnumerator:
    """Minimal Enumerator stand-in returning configured passive subs."""

    # Overridden per-test via the class attribute
    passive_subs = []

    def __init__(self, domain, source_timeout=None, only_sources=None):
        self.domain = domain
        self.log = None
        self.source_counts = {}
        self.source_failures = {}

    def passive_enumerate(self):
        return list(self.passive_subs)


def _run_main(monkeypatch, tmp_path, **kwargs):
    """Patch Validator/Enumerator and call main() with safe defaults."""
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
        max_candidates=None,
    )
    defaults.update(kwargs)
    subx.cli.main(**defaults)


# ---------------------------------------------------------------------------
# End-to-end tests: --max-candidates wired through main()
# ---------------------------------------------------------------------------

def test_e2e_cap_keeps_first_n_sorted_candidates(monkeypatch, tmp_path):
    """--max-candidates 2 caps validation to the two alphabetically first."""
    _FakeEnumerator.passive_subs = [
        "www.example.com",
        "api.example.com",
        "cdn.example.com",
    ]
    out_file = tmp_path / "out.json"
    _run_main(monkeypatch, tmp_path,
              output=str(out_file), max_candidates=2)
    data = json.loads(out_file.read_text())
    # api < cdn < www  — cap keeps api + cdn
    assert [r["subdomain"] for r in data["results"]] == [
        "api.example.com", "cdn.example.com"
    ]


def test_e2e_stats_carry_max_candidates_and_hidden_count(monkeypatch,
                                                          tmp_path):
    """JSON stats must expose max_candidates and hidden_by_max_candidates."""
    _FakeEnumerator.passive_subs = [
        "z.example.com",
        "a.example.com",
        "m.example.com",
        "b.example.com",
    ]
    out_file = tmp_path / "out.json"
    _run_main(monkeypatch, tmp_path,
              output=str(out_file), max_candidates=2)
    stats = json.loads(out_file.read_text())["stats"]
    assert stats["max_candidates"] == 2
    assert stats["hidden_by_max_candidates"] == 2


def test_e2e_no_flag_stats_are_none_and_zero(monkeypatch, tmp_path):
    """Without --max-candidates, stats fields are None / 0."""
    _FakeEnumerator.passive_subs = ["api.example.com", "www.example.com"]
    out_file = tmp_path / "out.json"
    _run_main(monkeypatch, tmp_path, output=str(out_file))
    stats = json.loads(out_file.read_text())["stats"]
    assert stats["max_candidates"] is None
    assert stats["hidden_by_max_candidates"] == 0


def test_e2e_cap_larger_than_set_hides_nothing(monkeypatch, tmp_path):
    """N >= total candidates → all validated, hidden_by_max_candidates=0."""
    _FakeEnumerator.passive_subs = ["api.example.com", "www.example.com"]
    out_file = tmp_path / "out.json"
    _run_main(monkeypatch, tmp_path,
              output=str(out_file), max_candidates=100)
    data = json.loads(out_file.read_text())
    assert len(data["results"]) == 2
    assert data["stats"]["hidden_by_max_candidates"] == 0


def test_e2e_cap_interacts_with_save_candidates(monkeypatch, tmp_path):
    """--save-candidates sees the capped set, not the full one."""
    _FakeEnumerator.passive_subs = [
        "z.example.com",
        "a.example.com",
        "m.example.com",
    ]
    cand_file = tmp_path / "candidates.txt"
    _run_main(monkeypatch, tmp_path,
              save_candidates=str(cand_file), max_candidates=2)
    # save_candidates sorts the capped dict; only a + m survive
    lines = cand_file.read_text().splitlines()
    assert lines == ["a.example.com", "m.example.com"]
