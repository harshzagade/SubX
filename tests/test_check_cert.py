"""Tests for ``--check-cert``: TLS certificate expiry recording.

``Validator.check_cert`` fetches the leaf certificate after a
successful HTTPS probe (stdlib ``ssl`` + ``socket``, unverified
context -- dates are read, never trusted) and records whole days
until ``notAfter`` in ``Validator.cert_expires_days``; the CLI
surfaces it as a ``cert_expires_days`` field in the JSON output and
flags certs expiring within 30 days in the scan summary.

dnspython may not be installed where the suite runs, so these tests
stub the ``dns``/``dns.resolver``/``dns.exception`` modules, following
the pattern in test_body_hash.py. ``requests``, ``ssl`` and ``socket``
are stubbed on the reloaded ``subx.validator`` module (never in
``sys.modules``, so ``@patch('requests.get')`` tests in other files
keep working) -- no real network anywhere. The ``render_results``
tests drive the real ``subx.cli.render_results`` with the same
minimal click/rich/dns stubs as test_body_hash.py, installed at
module level below.
"""

import datetime
import importlib
import json
import logging
import sys
import time
import types

import pytest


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


class _FakeRequests:
    """Stand-in for ``requests`` serving a fixed status per host.

    ``https_hosts``/``http_hosts`` map a hostname to a
    ``(status, body)`` pair; a host absent from the map refuses the
    connection, so an HTTPS-only host and an HTTP-only host are both
    expressible. Redirects are never followed by the fake (empty
    ``history``), matching a direct 200 probe. Patched onto the
    reloaded ``subx.validator`` module with monkeypatch (the
    test_body_hash.py pattern), never into ``sys.modules``.
    """

    class RequestException(Exception):
        pass

    class ConnectionError(RequestException):
        pass

    class Timeout(RequestException):
        pass

    def __init__(self, https_hosts=None, http_hosts=None):
        self.https_hosts = https_hosts or {}
        self.http_hosts = http_hosts or {}

    def _response(self, url):
        scheme, rest = url.split("://", 1)
        host = rest.split("/", 1)[0]
        hosts = (self.https_hosts if scheme == "https"
                 else self.http_hosts)
        if host not in hosts:
            raise self.ConnectionError(f"refused: {host}")
        status, body = hosts[host]
        return types.SimpleNamespace(
            status_code=status, url=url, content=body.encode("utf-8"),
            history=[])

    def get(self, url, **kwargs):
        return self._response(url)

    def head(self, url, **kwargs):
        return self._response(url)


def _patched_requests(monkeypatch, fake):
    module = sys.modules["subx.validator"]
    monkeypatch.setattr(module, "requests", fake)
    return module


def _format_not_after_and_expected_days(delta_days):
    """Build a ``notAfter`` string the way ``ssl.getpeercert`` does.

    Real ``notAfter`` values look like ``"Dec 31 23:59:59 2026 GMT"``
    (``%b %d %H:%M:%S %Y %Z``) -- no weekday, no comma. The expected
    day count is computed by parsing the string back with the same
    format the implementation uses, so the whole-day truncation
    matches exactly; the asserts still allow a 1-day race at a
    midnight boundary.
    """
    target = datetime.datetime.now(
        datetime.timezone.utc) + datetime.timedelta(days=delta_days)
    not_after_str = target.strftime("%b %d %H:%M:%S %Y GMT")
    parsed = datetime.datetime.strptime(
        not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    return not_after_str, (parsed - now).days


def _install_ssl_socket_stubs(monkeypatch, validator_mod,
                              not_after_str=None, raise_exc=None):
    """Stub ``ssl``/``socket`` on the validator module.

    ``_fetch_cert_expiry`` calls ``socket.create_connection`` as a
    context manager and ``ctx.wrap_socket`` as a context manager,
    then ``getpeercert()``; the fakes match that call shape.
    ``raise_exc`` makes every step raise it, so a failed cert fetch
    never touches the network and never fails the scan.
    """

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def getpeercert(self):
            if raise_exc is not None:
                raise raise_exc
            return {"notAfter": not_after_str}

    class FakeSSLContext:
        def __init__(self, protocol=None):
            self.check_hostname = True
            self.verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            if raise_exc is not None:
                raise raise_exc
            return FakeConn()

    fake_ssl = types.SimpleNamespace(
        PROTOCOL_TLS_CLIENT=0,
        CERT_NONE=0,
        SSLContext=FakeSSLContext,
    )

    def create_connection(addr, timeout=None):
        if raise_exc is not None:
            raise raise_exc
        return FakeConn()

    fake_socket = types.SimpleNamespace(create_connection=create_connection)
    monkeypatch.setattr(validator_mod, "ssl", fake_ssl)
    monkeypatch.setattr(validator_mod, "socket", fake_socket)


@pytest.fixture
def validator_factory(monkeypatch):
    def _make(resolve_map=None, https_hosts=None, http_hosts=None,
              **kwargs):
        _install_dns_stub(
            resolve_map or {"www.example.com": ["93.184.216.34"]})
        import subx.validator

        importlib.reload(subx.validator)
        _patched_requests(
            monkeypatch, _FakeRequests(https_hosts, http_hosts))
        return subx.validator.Validator(**kwargs), subx.validator

    yield _make
    for mod_name in ("dns", "dns.resolver", "dns.exception"):
        sys.modules.pop(mod_name, None)


def test_cert_expiry_recorded_positive_days(monkeypatch,
                                            validator_factory):
    not_after_str, expected_days = _format_not_after_and_expected_days(90)
    v, v_mod = validator_factory(
        https_hosts={"www.example.com": (200, "<html>ok</html>")},
        check_cert=True,
    )
    _install_ssl_socket_stubs(monkeypatch, v_mod,
                              not_after_str=not_after_str)

    ips, status, alias = v.validate("www.example.com")
    assert status == 200
    assert "www.example.com" in v.cert_expires_days
    recorded = v.cert_expires_days["www.example.com"]
    assert isinstance(recorded, int) and not isinstance(recorded, bool)
    assert abs(recorded - expected_days) <= 1


def test_expired_cert_records_negative_days(monkeypatch,
                                            validator_factory):
    not_after_str, expected_days = _format_not_after_and_expected_days(-5)
    v, v_mod = validator_factory(
        https_hosts={"www.example.com": (200, "<html>ok</html>")},
        check_cert=True,
    )
    _install_ssl_socket_stubs(monkeypatch, v_mod,
                              not_after_str=not_after_str)

    ips, status, alias = v.validate("www.example.com")
    assert status == 200
    assert v.cert_expires_days["www.example.com"] < 0
    assert abs(v.cert_expires_days["www.example.com"]
               - expected_days) <= 1


def test_cert_fetch_failure_preserves_http_status(monkeypatch,
                                                  validator_factory):
    v, v_mod = validator_factory(
        https_hosts={"www.example.com": (200, "<html>ok</html>")},
        check_cert=True,
    )
    _install_ssl_socket_stubs(monkeypatch, v_mod,
                              raise_exc=OSError("socket failed"))

    ips, status, alias = v.validate("www.example.com")
    assert status == 200
    # A failed fetch records nothing: no data, not newer truth.
    assert "www.example.com" not in v.cert_expires_days


def test_no_cert_fetch_on_http_only_host(monkeypatch, validator_factory):
    v, v_mod = validator_factory(
        http_hosts={"www.example.com": (200, "<html>http only</html>")},
        check_cert=True,
    )
    _install_ssl_socket_stubs(
        monkeypatch, v_mod, not_after_str="Dec 31 23:59:59 2026 GMT")

    ips, status, alias = v.validate("www.example.com")
    assert status == 200
    assert "www.example.com" not in v.cert_expires_days


def test_no_cert_fetch_when_check_cert_false(monkeypatch,
                                             validator_factory):
    not_after_str, _ = _format_not_after_and_expected_days(60)
    v, v_mod = validator_factory(
        https_hosts={"www.example.com": (200, "<html>ok</html>")},
        check_cert=False,
    )
    _install_ssl_socket_stubs(monkeypatch, v_mod,
                              not_after_str=not_after_str)

    ips, status, alias = v.validate("www.example.com")
    assert status == 200
    assert "www.example.com" not in v.cert_expires_days


def test_load_resumed_results_cert_expires_days(tmp_path):
    from subx.results import load_resumed_results

    resume_file = tmp_path / "resume.json"
    payload = {
        "results": [
            {"subdomain": "soon.example.com", "status": 200,
             "source": "Brute", "ips": "1.1.1.1", "cname": "",
             "cert_expires_days": 12},
            {"subdomain": "none.example.com", "status": 200,
             "source": "Brute", "ips": "1.1.1.2", "cname": "",
             "cert_expires_days": None},
            {"subdomain": "badstr.example.com", "status": 200,
             "source": "Brute", "ips": "1.1.1.3", "cname": "",
             "cert_expires_days": "12"},
            {"subdomain": "boolval.example.com", "status": 200,
             "source": "Brute", "ips": "1.1.1.4", "cname": "",
             "cert_expires_days": True},
        ]
    }
    resume_file.write_text(json.dumps(payload), encoding="utf-8")

    _, _, _, _, _, resumed_cert_days = load_resumed_results(
        str(resume_file))
    assert resumed_cert_days == {"soon.example.com": 12}


# ---------------------------------------------------------------------------
# Render: the ``cert_expires_days`` field in JSON output, and the
# expiring-certs summary line.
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


def test_render_results_json_cert_field_and_summary(tmp_path):
    from subx.cli import render_results

    out_file = tmp_path / "out.json"
    results = [
        ("www.example.com", "200", "Brute", "93.184.216.34", ""),
        ("mail.example.com", "No HTTP", "Passive", "93.184.216.35", ""),
    ]
    found = {"www.example.com": "Brute",
             "mail.example.com": "Passive"}
    console = _FakeConsole()
    render_results(
        console, _FakeLog(), results, found, _FakeValidator(),
        str(out_file), False, False, time.time(),
        cert_expires_days={"www.example.com": 15},
    )
    data = json.loads(out_file.read_text())
    by_sub = {r["subdomain"]: r for r in data["results"]}
    assert by_sub["www.example.com"]["cert_expires_days"] == 15
    assert by_sub["mail.example.com"]["cert_expires_days"] is None
    assert any("1 cert(s) expiring within 30 days." in line
               for line in console.printed)


def test_render_results_no_summary_line_when_certs_healthy(tmp_path):
    from subx.cli import render_results

    out_file = tmp_path / "out.json"
    results = [
        ("www.example.com", "200", "Brute", "93.184.216.34", ""),
    ]
    found = {"www.example.com": "Brute"}
    console = _FakeConsole()
    render_results(
        console, _FakeLog(), results, found, _FakeValidator(),
        str(out_file), False, False, time.time(),
        cert_expires_days={"www.example.com": 90},
    )
    assert not any("expiring within 30 days" in line
                    for line in console.printed)


import subx.cli  # noqa: E402  (import after stub installation)
