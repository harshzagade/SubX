"""Wordlist loading and normalization for SubX's brute-force phase.

Deliberately stdlib-only so this module stays importable (and
unit-testable) in environments where the CLI dependencies (click,
rich) are not installed.
"""

import urllib.error
import urllib.request


#: Maximum size of a remotely fetched wordlist (10 MiB). Public
#: subdomain lists (e.g. SecLists' top-1M) run to a few megabytes, so
#: the cap admits realistic lists while bounding how much an
#: attacker-controlled URL can make a scan download and hold in
#: memory. Fetches over the cap fail fast instead of truncating
#: silently -- a half-downloaded list would silently miss candidates.
DEFAULT_REMOTE_WORDLIST_MAX_BYTES = 10 * 1024 * 1024

#: Timeout in seconds for a remote wordlist fetch.
DEFAULT_REMOTE_WORDLIST_TIMEOUT = 15.0


def is_remote_wordlist(value):
    """Return True when ``value`` names a wordlist to fetch over HTTP.

    Only ``http://`` and ``https://`` URLs count; anything else
    (a local path, ``-`` for stdin) is a local wordlist. ``http://``
    is accepted alongside ``https://`` so local mirrors and test
    servers work -- the fetched text is only candidate labels, never
    executed, so transport encryption is a nicety, not a requirement.
    """
    if not isinstance(value, str):
        return False
    lowered = value.lower()
    return (lowered.startswith("http://")
            or lowered.startswith("https://"))


def load_words_from_lines(lines):
    """Normalize an iterable of wordlist lines into candidate words.

    Lines are stripped of surrounding whitespace, lowercased, and
    blank lines are dropped, preserving order. This is the shared
    normalization for both file wordlists and stdin (``-w -``), so a
    piped list behaves exactly like the same words in a file.
    """
    return [line.strip().lower() for line in lines if line.strip()]


def load_wordlist(path):
    """Read brute-force candidate words from ``path``.

    Lines are stripped of surrounding whitespace, lowercased, and
    blank lines are dropped, preserving file order. Raises the usual
    ``OSError`` when the file cannot be read.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return load_words_from_lines(f)


def load_wordlist_from_url(url, timeout=DEFAULT_REMOTE_WORDLIST_TIMEOUT,
                           max_bytes=DEFAULT_REMOTE_WORDLIST_MAX_BYTES):
    """Fetch brute-force candidate words from an ``http(s)://`` URL.

    The body is read in chunks and decoded as UTF-8 (replacement
    characters for bad bytes), then normalized exactly like a local
    file via ``load_words_from_lines`` -- so a remote list behaves
    identically to the same words in a file or on stdin.

    Raises ``ValueError`` (never a bare ``URLError``/``HTTPError``)
    when the fetch fails, the server answers with an error status,
    or the body exceeds ``max_bytes`` -- the CLI fails fast on those
    instead of scanning with an empty or half-downloaded wordlist.
    A declared ``Content-Length`` over the cap is rejected before any
    body bytes are read; a lying (or absent) length is still caught
    by the streaming byte count.
    """
    request = urllib.request.Request(
        url, headers={"User-Agent": "SubX (subdomain enumeration)"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            declared = None
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    declared = int(length)
                except ValueError:
                    declared = None
            if declared is not None and declared > max_bytes:
                raise ValueError(
                    f"remote wordlist at {url} declares {declared} bytes, "
                    f"over the {max_bytes}-byte cap")
            chunks = []
            total = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"remote wordlist at {url} exceeds the "
                        f"{max_bytes}-byte cap")
                chunks.append(chunk)
    except urllib.error.HTTPError as e:
        raise ValueError(
            f"remote wordlist fetch failed: {url} returned "
            f"HTTP {e.code}") from e
    except urllib.error.URLError as e:
        raise ValueError(
            f"remote wordlist fetch failed: {url}: {e.reason}") from e
    except OSError as e:
        raise ValueError(
            f"remote wordlist fetch failed: {url}: {e}") from e
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return load_words_from_lines(text.splitlines())


def dedupe_case_variants(words):
    """Drop case-variant duplicates from a wordlist, keeping first-seen order.

    Wordlists assembled from multiple sources often contain the same
    label in different cases (``Admin`` vs ``admin``); DNS is
    case-insensitive, so probing both wastes queries. Comparison folds
    case and the surviving spelling is the lowercased word.

    Returns ``(unique_words, dropped_count)``.
    """
    seen = set()
    unique = []
    for word in words:
        key = word.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(key)
    return unique, len(words) - len(unique)


def load_input_lines(lines):
    """Normalize an iterable of subdomain lines from ``--input FILE`` into candidates.

    Each line is stripped of surrounding whitespace, lowercased, and a
    trailing dot is removed (bare FQDNs sometimes end with a dot in
    zone files or tool output). Blank lines and comment lines starting
    with ``#`` are dropped. Duplicate entries, compared
    case-insensitively, are collapsed to the first-seen order so the
    candidate list is deterministic regardless of how the file was
    assembled -- the same dedup rule as ``dedupe_case_variants`` for
    wordlists, applied here because input files are likely to be
    assembled from tool output with their own case conventions.

    Returns a list of normalized candidate strings, preserving
    first-seen order.
    """
    seen = set()
    result = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Lowercase and strip trailing dot so comparisons are uniform.
        normalized = line.lower().rstrip(".")
        if not normalized:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def load_input_subdomains(path):
    """Read candidate subdomains from a file at ``path``.

    Opens the file and delegates normalization to ``load_input_lines``,
    so blank lines, comment lines (``#``), trailing dots, and
    case-variant duplicates are all stripped before the candidates
    reach the CLI. Any ``OSError`` (file not found, permission denied)
    propagates to the CLI, which reports it and exits with code 2.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return load_input_lines(f)


def skip_passive_hits(words, passive_subdomains, domain):
    """Drop brute-force words already discovered by passive sources.

    A word ``w`` is skipped when ``w.<domain>`` already appears among
    the passive hits, because the validation phase will validate that
    candidate exactly once anyway -- probing it again in the
    brute-force phase spends a DNS lookup plus an HTTP probe for a
    candidate that is already known. Comparison is case-insensitive
    (like DNS itself) and tolerates a trailing dot on either side, so
    ``WWW.example.com.`` still matches word ``www``.

    Only exact single-label matches are skipped: a passive hit such
    as ``a.www.example.com`` does not skip word ``www`` (that would
    be ``www.example.com``, a different host), and the bare target
    domain itself never matches a word.

    Returns ``(kept_words, skipped_words)``, both in input order.
    The caller's passive set is untouched; it should upgrade each
    skipped candidate's source to ``"Both"`` so the result table
    still records that the wordlist contained it.
    """
    domain_key = domain.strip().rstrip(".").lower()
    passive_keys = {
        str(name).strip().rstrip(".").lower()
        for name in passive_subdomains or []
    }
    kept = []
    skipped = []
    for word in words:
        candidate = f"{word.strip().lower()}.{domain_key}"
        if candidate in passive_keys:
            skipped.append(word)
        else:
            kept.append(word)
    return kept, skipped
