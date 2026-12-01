import requests
import re
import logging

class Enumerator:
    DEFAULT_SOURCE_TIMEOUT = 15.0
    #: Retries after a transient passive-source HTTP failure
    #: (connection error / timeout) before the source is dropped.
    DEFAULT_SOURCE_RETRIES = 1

    #: Passive sources, keyed by canonical short name. Each value is
    #: (display name, method name). ``normalize_source_name`` accepts
    #: either spelling (plus the ``crt``/``otx`` shorthands) so
    #: ``--only-source`` is forgiving about what the user types.
    SOURCES = {
        "crtsh": ("crt.sh", "_crtsh"),
        "hackertarget": ("HackerTarget", "_hackertarget"),
        "alienvault": ("AlienVault", "_alienvault"),
        "urlscan": ("urlscan.io", "_urlscan"),
    }
    #: Extra spellings accepted by ``normalize_source_name``.
    SOURCE_ALIASES = {
        "crt": "crtsh",
        "otx": "alienvault",
    }

    @classmethod
    def normalize_source_name(cls, name):
        """Map a user-typed source name to its canonical key.

        Accepts the canonical key (``crtsh``), the display name
        (``crt.sh``, ``urlscan.io``), and the ``crt``/``otx``
        shorthands, case-insensitively. Raises ``ValueError`` naming
        the valid sources for anything else, so a typo fails fast
        instead of silently querying nothing.
        """
        key = str(name).strip().lower()
        if key in cls.SOURCES:
            return key
        if key in cls.SOURCE_ALIASES:
            return cls.SOURCE_ALIASES[key]
        for canonical, (display, _method) in cls.SOURCES.items():
            if key == display.lower():
                return canonical
        valid = ", ".join(sorted(cls.SOURCES))
        raise ValueError(
            f"unknown passive source {name!r}; valid sources: {valid}"
        )

    def __init__(self, domain, source_timeout=None, source_retries=None,
                 only_sources=None):
        self.domain = domain
        if source_timeout is None:
            source_timeout = self.DEFAULT_SOURCE_TIMEOUT
        if source_timeout <= 0:
            raise ValueError("source_timeout must be positive")
        self.source_timeout = source_timeout
        if source_retries is None:
            source_retries = self.DEFAULT_SOURCE_RETRIES
        if not isinstance(source_retries, int) or source_retries < 0:
            raise ValueError("source_retries must be a non-negative integer")
        self.source_retries = source_retries
        # Restrict the passive phase to the named sources (None = all
        # four), for debugging or when one source is rate-limiting.
        # Names are normalized up front so a typo fails fast at
        # construction instead of silently querying nothing.
        if only_sources is None:
            self.only_sources = None
        else:
            self.only_sources = frozenset(
                self.normalize_source_name(s) for s in only_sources
            )
        self.log = logging.getLogger("subx.enumerator")
        # Sources that ultimately failed, name -> error text. The CLI
        # reports this count in the scan summary so a silently dropped
        # source is visible instead of disappearing into a debug log.
        self.source_failures = {}
        # Candidates each passive source contributed, display name ->
        # count, in SOURCES order. A source that returned nothing (or
        # failed outright) records 0, so the summary shows it instead
        # of silently omitting it -- that is the whole point: a dead
        # source must be visible, not invisible. Counts are per
        # source, so a candidate found by two sources is credited to
        # both; the per-source total can therefore exceed the number
        # of unique candidates.
        self.source_counts = {}

    def passive_enumerate(self):
        """Passive enumeration using multiple sources"""
        subdomains = set()

        sources = [
            (display, getattr(self, method))
            for key, (display, method) in self.SOURCES.items()
            if self.only_sources is None or key in self.only_sources
        ]
        if self.only_sources is not None:
            enabled = ", ".join(name for name, _ in sources)
            self.log.debug(f"Only-source filter: querying {enabled} only.")

        for name, func in sources:
            self.log.debug(f"Querying [bold cyan]{name}[/bold cyan]...")
            found = None
            last_error = None
            for attempt in range(self.source_retries + 1):
                try:
                    found = func()
                    break
                except requests.RequestException as e:
                    # Transient HTTP failure: one retry, then drop.
                    last_error = e
                    if attempt < self.source_retries:
                        self.log.debug(
                            f"Retrying [bold cyan]{name}[/bold cyan] "
                            f"after transient failure: {e}")
                except Exception as e:
                    # Anything else (bad payload, parse error) is not
                    # transient, so retrying would just repeat it.
                    last_error = e
                    break
            if found is None:
                self.source_failures[name] = str(last_error)
                self.source_counts[name] = 0
                self.log.error(f"Error querying {name}: {last_error}")
            else:
                self.source_counts[name] = len(found)
                self.log.debug(f"Found [green]{len(found)}[/green] candidates from {name}.")
                subdomains.update(found)

        return subdomains

    def _alienvault(self):
        subdomains = set()
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
        try:
            response = requests.get(url, timeout=self.source_timeout)
            if response.status_code == 200:
                data = response.json()
                for entry in data.get('passive_dns', []):
                    sub = entry.get('hostname', '').lower()
                    if sub.endswith(self.domain):
                        subdomains.add(sub)
        except requests.RequestException:
            raise
        except Exception:
            pass
        return subdomains

    def _crtsh(self):
        subdomains = set()
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        # Regex to ensure the subdomain is a valid format (no spaces, valid characters)
        domain_regex = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
        try:
            response = requests.get(url, timeout=self.source_timeout)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name_value = entry['name_value']
                    for sub in name_value.split('\n'):
                        sub = sub.strip().lower()
                        if sub.endswith(self.domain) and '*' not in sub:
                            # Final check: is it a valid domain format?
                            if domain_regex.match(sub):
                                subdomains.add(sub)
        except requests.RequestException:
            raise
        except Exception:
            pass
        return subdomains

    def _urlscan(self):
        """Query urlscan.io's search API for subdomains of the target.

        The public search endpoint needs no API key (anonymous use is
        rate-limited); only the first page of results (up to 100) is
        read, matching the other sources' single-request behaviour.
        Each result's ``page.domain`` is the scanned site's hostname.
        """
        subdomains = set()
        url = f"https://urlscan.io/api/v1/search/?q=domain%3A{self.domain}"
        try:
            response = requests.get(url, timeout=self.source_timeout)
            if response.status_code == 200:
                data = response.json()
                for entry in data.get('results', []):
                    sub = entry.get('page', {}).get('domain', '').lower()
                    if sub.endswith(self.domain):
                        subdomains.add(sub)
        except requests.RequestException:
            raise
        except Exception:
            pass
        return subdomains

    def _hackertarget(self):
        subdomains = set()
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            response = requests.get(url, timeout=self.source_timeout)
            if response.status_code == 200:
                for line in response.text.split('\n'):
                    if ',' in line:
                        sub = line.split(',')[0]
                        if sub.endswith(self.domain):
                            subdomains.add(sub.strip().lower())
        except requests.RequestException:
            raise
        except Exception:
            pass
        return subdomains
