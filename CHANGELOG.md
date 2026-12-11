# Changelog

All notable changes to SubX are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- `--probe-path PATH` CLI flag: URL path appended to every HTTP/HTTPS probe instead of the root `/` (default: `/`), so a healthcheck endpoint (e.g. `/healthz`) can be targeted directly without custom tooling; title fetches (`--titles`) use the same path so the recorded title comes from the probed page, not the root; `--probe-path` + `--no-http` fails fast with exit 2. New `Validator(probe_path=...)` threaded through `validate()` and `fetch_title`; 16 new tests in `tests/test_probe_path.py` incl. end-to-end CLI wiring and the `--no-http` fail-fast; README updated.
- `--save-candidates FILE` CLI flag: dump the raw candidate list (one subdomain per line, sorted) to a file after collection and before validation, so wordlist/passive coverage can be debugged without re-running the scan; the dump happens before `--resume` filtering and validation, so an interrupt during validation still leaves a complete file, and an unwritable path fails fast with exit 2. New stdlib-only `save_candidates()` in `subx/results.py` (normalizes + dedupes, returns the written count); 8 new tests in `tests/test_save_candidates.py` incl. end-to-end CLI wiring and the interrupt case; README updated.
- `--include-ip IPS` CLI flag: the inverse of `--exclude-ip` — keep only result rows whose resolved IPs fall inside any comma-separated IP/CIDR range (e.g. `203.0.113.0/24`), applied after dedupe/sort so a merged row is matched on its full IP union; a bare IP counts as a single-host network, CIDRs with host bits set and junk values fail fast with exit 2, DNS-only rows are dropped (they carry no IP to keep), and combining it with `--exclude-ip` fails fast with exit 2. New stdlib-only `parse_include_ip_networks()` / `filter_included_ip_results()` in `subx/results.py` (sharing the CIDR/IP grammar with `parse_exclude_ip_networks()` via a shared helper); 9 new tests in `tests/test_include_ip.py`; README updated.
- `--check-cert` CLI flag: record days remaining until TLS certificate expiry for HTTPS hosts (stdlib-only `ssl` + `socket`, unverified context -- dates are read, never trusted) as a `cert_expires_days` field in the JSON output (null for DNS-only rows, HTTP-only rows, and failed fetches), flag certs expiring within 30 days in the scan summary, and carry prior values through `--resume`; `--check-cert` + `--no-http` fails fast with exit 2. New `Validator(check_cert=...)` / `Validator.cert_expires_days` in `subx/validator.py`, threaded through `render_results` (normal + KeyboardInterrupt paths); 8 new tests in `tests/test_check_cert.py`; README updated.
- `--input FILE` CLI flag: validation-only mode — read candidate subdomains from a file (one per line, `#` comments and blanks skipped, `-` reads stdin) instead of running passive enumeration and brute-forcing; every candidate must be a subdomain of the target (fails fast with exit 2 otherwise), duplicates collapse case-insensitively, and rows carry the source label `Input`. New `load_input_lines()` / `load_input_subdomains()` in `subx/wordlist.py`, threaded through `main()` with the passive/brute-force phases guarded off; `--input` + `--wordlist` fails fast with exit 2. 22 new tests in `tests/test_input.py` incl. end-to-end CLI wiring; README updated.
- `--https-only` CLI flag: probe HTTPS only during HTTP validation, never falling back to plain HTTP — a host answering only on HTTP is reported `No HTTP`; title fetches inherit the same restriction. New `Validator(https_only=...)` threaded through `validate()` and `fetch_title()`; `--https-only` + `--no-http` fails fast with exit 2. 8 new tests in `tests/test_https_only.py` incl. end-to-end CLI wiring; README updated.
- `--sort-by {name,status,ip}` CLI flag: sort output rows by HTTP status or first resolved IP instead of subdomain name — `status` puts live 200s before DNS-only rows (numeric codes ascending, then the DNS-only labels, subdomain as tie-break), `ip` groups hosts sharing an address (IPv4 numerically, then IPv6, rows with no IP last, subdomain as tie-break); the chosen key applies to the table, quiet output, and saved files alike and is recorded in the JSON `stats` block as `sort_by`. New `sort_results(results, sort_by=...)` + `SORT_BY_CHOICES` in `subx/results.py`, threaded through `render_results` (normal + KeyboardInterrupt paths); 14 new tests in `tests/test_sort_by.py`; README updated.
- `--no-aaaa` CLI flag: skip AAAA lookups entirely for targets known to be v4-only, saving one DNS query per candidate plus the AAAA half of each wildcard-detection probe; a v6-only name is then a miss, not a hit (documented trade-off). New `Validator(no_aaaa=...)` threaded through `_cached_dns` and `_probe_random_name`; 8 new tests in `tests/test_no_aaaa.py` incl. end-to-end CLI wiring; README updated.
- Per-source candidate counts in the scan summary: a `Passive sources:` line (e.g. `Passive sources: crt.sh: 12, HackerTarget: 5, AlienVault: 0, urlscan.io: 3`) printed next to `Sources:`, and a `passive_source_counts` map in the JSON `stats` block, so a silently dead source is visible at a glance. Every queried source is listed, including one that returned nothing or failed (count 0); a candidate found by two sources is credited to both, so the per-source total can exceed the unique candidate count. New `Enumerator.source_counts` in `subx/enumerator.py`, threaded through both render paths in `subx/cli.py`; 7 new tests in `tests/test_source_counts.py`; README updated.
- `--exclude-title GLOB` CLI flag: hide results whose recorded HTML `<title>` matches the glob (e.g. `--exclude-title '*parked*'`), repeatable and applied after dedupe like `--exclude-cname`, so parking-page noise can be cut from pipelines; it requires `--titles` (fails fast with exit 2 without it, since filtering on titles that were never recorded would silently hide nothing), rows with no recorded title are never dropped, and a bad (empty) glob fails fast with exit 2. New `excluded_title()` in `subx/filters.py` and `filter_excluded_title_results()` in `subx/results.py` (title lookup tries the row's subdomain, then its normalized form, since `--resume` seeds titles under normalized names), threaded through the normal and KeyboardInterrupt render paths with a hidden-count log line; 8 new tests in `tests/test_exclude_title.py` incl. an end-to-end JSON check; README updated.
- Remote wordlist: `--wordlist` now accepts an `https://` URL (e.g. `-w https://example.com/wordlist.txt`) and fetches the list instead of only reading local files or stdin; fetched text is normalized exactly like a file (lowercased, blanks dropped). The fetch is capped at 10 MiB (a declared `Content-Length` over the cap is rejected before any body bytes are read, and a lying or absent length is still caught by the streaming byte count) and fails fast with exit 2 on HTTP errors, oversize bodies, or network failures, instead of scanning with an empty or half-downloaded list. New `load_wordlist_from_url()` / `is_remote_wordlist()` in `subx/wordlist.py` (stdlib-only `urllib`, no new dependency); 9 new tests in `tests/test_remote_wordlist.py` incl. end-to-end CLI wiring against a local HTTP server; README updated.
- Per-phase timing in the scan summary: a `Phases:` line (e.g. `Phases: passive 1.23s, brute-force 4.56s, validation 7.89s`) printed next to `Finished in ...`, and a `phase_timings` map in the JSON `stats` block, so a slow scan shows where the time went. Skipped phases (`--no-passive` / `--no-brute`) are omitted, and a phase interrupted by Ctrl-C still records the time spent before the interrupt. New `format_phase_timings()` in `subx/results.py` (canonical passive -> brute-force -> validation order); 8 new tests in `tests/test_phase_timings.py`; README updated.
- `--max-results N` CLI flag: cap the rendered rows after dedupe/sort (e.g. `--max-results 50`) so huge scans stay readable; the cap applies last, after the other display filters, so the table, quiet output, and saved files all show the same first N rows, and the hidden count is logged plus recorded in the JSON `stats` block as `hidden_by_max_results` (with `max_results`), while `validated` still counts everything validation produced. New `cap_results()` in `subx/results.py` threaded through the normal and KeyboardInterrupt render paths; 11 new tests in `tests/test_max_results.py`; README updated.
- `--max-candidates N` CLI flag: cap the raw candidate list to the first N entries in sorted (lexicographic) order before validation (e.g. `--max-candidates 100`); the cap is applied after passive enumeration and brute-force are merged, before `--save-candidates` writes the dump and before the validation phase runs, so both the dump file and the validation phase see only the reduced set — ideal for a quick smoke scan of a huge target without touching the wordlist. When N is at least as large as the full set, nothing is hidden. The hidden count is logged and recorded in the JSON `stats` block as `hidden_by_max_candidates` (alongside `max_candidates`). New `cap_candidates()` in `subx/results.py` (never mutates the input dict, returns a fresh dict in all cases); 13 new tests in `tests/test_max_candidates.py` (8 unit tests for `cap_candidates`, 5 end-to-end CLI wiring tests); README updated.
- Wildcard detection for AAAA: each random-subdomain probe now resolves AAAA records alongside A records, so a v6-only wildcard (random names resolving to IPv6 addresses with no A record) is caught the same way the A-record one is; the two-probe agreement rule is unchanged and applies to the combined v4+v6 answer set. New `_probe_random_name()` probes both record types (each type's failure tolerated independently); `tests/test_wildcard_probes.py` stub is now rdtype-aware with 5 new v6 tests; README updated.
- Status breakdown in the scan summary: a `Statuses:` line (e.g. `Statuses: 200: 3, 301: 1, No HTTP: 2`) printed next to the per-source counts, and a `status_breakdown` map in the JSON `stats` block, so the 200/301/404 makeup is visible at a glance. New `count_statuses()` in `subx/results.py` (numeric codes ascending, then DNS-only labels alphabetically); counted after the display filters so it matches the rendered table. 6 new tests in `tests/test_status_breakdown.py`; README updated.
- `--dns-port PORT` CLI flag: query the resolver on a non-standard DNS port (dnspython `Resolver.port`, default 53) for resolvers that listen off port 53 (e.g. a local stub on 5353); applies to the system resolver and to `--resolver` alike, and is a no-op with `--doh` (DoH uses the port in its URL). New `Validator(dns_port=...)` (validated 1-65535, fails fast) threaded through `main()`; 13 new tests in `tests/test_dns_port.py`; README updated.
- `--dns-tcp` CLI flag: send DNS queries over TCP instead of UDP (dnspython `tcp=True`) for networks where UDP port 53 is filtered or truncated; the `tcp` kwarg is only passed when the flag is on, so the default call keeps the plain `resolve(name, rdtype)` shape, and it is a no-op with `--doh` (DoH already runs over TCP). New `Validator(dns_tcp=...)` threaded through `main()`; 6 new tests in `tests/test_dns_tcp.py`; README updated.
- `--include-status CODES` CLI flag: the inverse of `--exclude-status` — keep only result rows whose HTTP status is in the comma-separated list (e.g. `--include-status 200,301`), applied after dedupe like the other display filters so pipelines can focus on 200s; DNS-only rows (`No HTTP`/`N/A`) are dropped since they carry no code to keep, and combining it with `--exclude-status` fails fast with exit 2. New `parse_include_statuses()` (sharing the status-code grammar with `parse_exclude_statuses()` via a shared helper) and `filter_included_statuses()` in `subx/results.py`, threaded through the normal and KeyboardInterrupt render paths with a hidden-count log line. 9 new tests in `tests/test_include_status.py`; README updated.
- `--wildcard-ips IPS` CLI flag: supply known wildcard IPs (comma-separated, e.g. `"203.0.113.7,198.51.100.42"`) instead of running the two random-subdomain detection probes, for repeat scans of a target whose wildcard answers are already known; the IPs are validated up front (junk fails fast with exit 2) and handed to the validator at construction, so the validation-phase filter applies from the first candidate. Cannot be combined with `--no-wildcard-check` (exit 2). New `parse_wildcard_ips()` in `subx/results.py`; 7 new tests in `tests/test_wildcard_ips.py`; README updated.
- Response-body hash: every probe that gets a 2xx/3xx response
  records a short SHA-256 prefix of the response body (first 12 hex
  chars) on the validator (`Validator.body_hashes`) and surfaces it
  as a `body_hash` field in the JSON output (null for DNS-only rows
  and for `--head-only` probes, which carry no body), so identical
  pages across subdomains (default pages, parking pages) can be
  grouped without re-fetching; `--resume` carries prior hashes
  through. 8 new tests in `tests/test_body_hash.py`; README updated.
- `--head-only` CLI flag: HTTP probes use HEAD instead of GET (no
  body downloaded) when only the status code matters, for lighter
  scans; redirect following, the transient retry, the custom
  User-Agent, and the recorded final URL / hop count behave the
  same either way. New `Validator(head_only=...)` threaded through
  `_probe_http`; `--head-only` + `--titles` fails fast with exit 2,
  since a HEAD response carries no body to read a title from. 7 new
  tests in `tests/test_head_only.py`; README updated.
- `--user-agent STRING` CLI flag: send a custom User-Agent header on
  HTTP probes and title fetches instead of the python-requests
  default, which some WAFs block outright. New
  `Validator(user_agent=...)` threaded through `_probe_http` (so
  `--titles` fetches inherit it too); with none configured no
  `headers` kwarg is sent at all, so requests keeps its default
  agent, and a blank value fails fast. 6 new tests in
  `tests/test_user_agent.py`; README updated.
- Redirect hop count: every probe that gets a response records how
  many redirects it followed (`len(response.history)`, 0 for a direct
  response) on the validator (`Validator.redirect_counts`) and
  surfaces it as a `redirects` field in the JSON output (null for
  DNS-only rows), so long chains and redirect loops are visible to
  pipelines; `validate()`'s `(ips, status, alias)` return is
  unchanged, and `--resume` carries prior hop counts through. 7 new
  tests in `tests/test_redirect_counts.py`; README updated.
- `--no-follow-redirects` CLI flag: the HTTP probe reports the first
  response's status instead of following the redirect chain, so a 301
  stays a 301 and no final URL is recorded -- for pipelines that need
  the raw redirect rather than the landing page's 200. New
  `Validator(follow_redirects=...)` threaded through `_probe_http`
  (so `--titles` fetches inherit it too); default behaviour
  unchanged. 5 new tests in `tests/test_no_follow_redirects.py`;
  README updated.
- `--only-source NAME` CLI flag (repeatable): run just the named
  passive source(s) -- `crtsh`, `hackertarget`, `alienvault`, or
  `urlscan` (display names like `crt.sh`/`urlscan.io` and the `crt` /
  `otx` shorthands also work, case-insensitively) -- for debugging one
  source or when a source is rate-limiting; unknown names fail fast
  with exit 2. New `Enumerator.SOURCES` table +
  `normalize_source_name()` in `subx/enumerator.py`; skipped sources
  are never queried, retried, or counted as failures. 13 new tests
  in `tests/test_only_source.py`; README updated.
- Final URL after redirects: when a probe follows a redirect chain
  to a different host or path, the landing URL is recorded on the
  validator (`Validator.final_urls`, only when it differs from the
  probed URL) and shown in the results -- a `Final URL` table column
  (opt-in, only when at least one probe landed elsewhere), a
  `final_url` field in JSON, a `Final URL` column in CSV, and a
  `=> URL` suffix in txt; rows without a redirect carry null/blank.
  `validate()`'s `(ips, status, alias)` return is unchanged, and
  `--resume` carries prior `final_url` values through. 7 new tests
  in `tests/test_final_url.py` and `tests/test_final_url_cli.py`;
  README updated.
- `--resume FILE` CLI flag: continue an interrupted or repeated scan
  from a previous `-o` JSON output -- hosts already recorded there
  are not re-validated (skipped in the brute-force phase and dropped
  from the validation phase) and their prior rows, with titles, are
  merged into the new output, so the output still lists every host.
  Resume entries that are not candidates in this scan are ignored; a
  missing file, bad JSON, or a file that is not a SubX JSON output
  fails fast with exit 2. The JSON `stats` block gains a `resumed`
  count (rows carried over instead of re-validated). New stdlib-only
  `load_resumed_results()` in `subx/results.py`; 8 new tests in
  `tests/test_resume.py`; README updated.
- urlscan.io as a fourth passive source: `Enumerator._urlscan()`
  queries the public search API (no key needed; anonymous use is
  rate-limited) and collects each result's `page.domain`; only the
  first page of results (up to 100) is read, and transient HTTP
  failures are re-raised so the existing once-retry and
  source-failure accounting treat it like the other sources.
  7 new tests in `tests/test_urlscan.py`; README updated.
- `--delay SECONDS` CLI flag: per-worker pause between probes for
  stealthy scans against rate-limited targets (mirrors DurbX's
  `--delay`); `Validator(delay=...)` sleeps before each candidate's
  probe round (DNS + HTTP), so with N threads the aggregate rate is
  roughly N/delay probes per second, and the pause applies even on
  DNS misses so the rate stays steady. Negative values fail fast.
  7 new tests in `tests/test_delay.py` (Validator-level plus
  end-to-end CLI wiring driving the real `main()`); README updated.
- `--doh URL` CLI flag: sends all DNS queries to a DNS-over-HTTPS
  endpoint (e.g. `https://dns.cloudflare.com/dns-query`) via
  dnspython's `dns.query.https`, for networks where UDP port 53 is
  filtered; the URL must be `https://` with a host and fails fast
  otherwise, `--resolver` + `--doh` is rejected as a conflict, DoH
  timeouts are converted to `dns.resolver.Timeout` so the existing
  retry loop and no-cache rule treat them like UDP timeouts, and an
  empty answer raises `NoAnswer` like the resolver. 12 new tests in
  `tests/test_doh.py`; README updated.
- `--titles` CLI flag: records the HTML `<title>` of each live host
  in a new results column (Title column in the table, `title` field in
  JSON, Title column in CSV, `| title` suffix in txt); one extra GET
  per live row via a new `Validator.fetch_title()` (HTTPS first, then
  HTTP, reusing the probe's transient retry), failures leave the field
  blank, titles are entity-unescaped, whitespace-collapsed and cut to
  80 characters; `--titles` + `--no-http` fails fast with exit 2.
  13 new tests in `tests/test_titles.py`; README updated.
- `--exclude-ip IPS` CLI flag: hides results with a resolved IP inside
  any comma-separated IP/CIDR range (e.g. `203.0.113.0/24`), applied
  after dedupe/sort so a merged row is matched on its full IP union;
  a bare IP counts as a single-host network, CIDRs with host bits set
  and junk values fail fast with exit 2, and the hidden count is
  logged like `--exclude-status`. New stdlib-only
  `parse_exclude_ip_networks()` / `filter_excluded_ip_results()` in
  `subx/results.py`; 5 new tests in `tests/test_exclude_ip.py`;
  README updated.
- `--no-wildcard-check` CLI flag: skips the wildcard-detection probes
  entirely for targets already known to be non-wildcard, saving two
  DNS queries per scan; `validator.wildcard_ips` stays empty so the
  validation-phase filter lets everything through. 2 new stub-based
  end-to-end tests in `tests/test_no_wildcard_check.py` driving the
  real `main()`; README updated.
- JSON output gains a `stats` block: `{"results": [...], "stats":
  {...}}` where stats carries `duration_seconds`,
  `candidates_collected`, `validated` (rows validation produced,
  before `--only-live`/`--exclude-status` display filtering),
  `wildcard_filtered`, and `dns_cache_hits` for pipeline
  consumers. Existing JSON assertions in the takeover, interrupt,
  and skip-passive tests updated to the new shape; 2 new tests in
  `tests/test_json_stats.py`; README JSON example updated.
- `--exclude-status CODES` CLI flag: hides results whose HTTP status
  is in the comma-separated list (e.g. `403,404`), applied after
  dedupe/sort so a merged row's best status is what gets matched;
  DNS-only rows (`No HTTP`/`N/A`) are never dropped, invalid codes
  fail fast with exit 2, and the hidden count is logged like
  `--only-live`. New stdlib-only `parse_exclude_statuses()` /
  `filter_excluded_statuses()` in `subx/results.py`; 6 new tests in
  `tests/test_exclude_status.py`; README updated.
- Subdomain-takeover hints: when a candidate's CNAME alias points at
  a hosting service with a known dangling-record takeover vector
  (GitHub Pages, Heroku, AWS S3, Azure, Netlify, Vercel, Shopify,
  and more), the row is flagged as a possible takeover. New
  stdlib-only `subx/takeover.py` (`takeover_hint()` with suffix
  matching, specific suffixes beating generic ones, spoofed
  suffixes rejected) wired into `render_results()`: a `Takeover`
  column in the table (only when at least one row is flagged), a
  `takeover` field in JSON output, a `Takeover` column in CSV, a
  note in text output, and a summary count. Purely local pattern
  matching on the already-resolved alias -- no extra requests, and
  a hint is not proof of a takeable subdomain. 10 new tests in
  `tests/test_takeover.py` (including render-level JSON/txt/summary
  checks with stubbed click/rich/dns); README and CHANGELOG
  updated.
- HTTP probe retry: each HTTPS/HTTP probe is retried once on a
  transient connection error or timeout before the host is marked
  `No HTTP`, so a flaky network no longer kills live hosts.
  Non-transient failures (TLS errors, redirect loops) still fall
  through to the next protocol immediately. New
  `Validator._probe_http()` with a `http_retries` parameter
  (default 1, 0 disables) and a `--http-retries` CLI flag;
  retries are counted in `Validator.http_probe_retries` and
  reported in the scan summary. 7 new stub-based tests in
  `tests/test_http_retry.py`; README usage and options updated.
- `--resolver IP` CLI flag: all DNS queries go to a custom resolver
  (e.g. `1.1.1.1`) instead of the system resolver. `Validator`
  validates the IP up front with the stdlib `ipaddress` module
  (v4 or v6; garbage fails fast with exit 2) and builds the
  dnspython resolver with `configure=False` so the system
  resolv.conf nameservers are not consulted alongside it. 9 new
  stub-based tests in `tests/test_resolver.py`; README usage and
  CLI options updated.
- Passive-source retry: a passive source that fails with a transient
  HTTP error (connection error or timeout) is now retried once
  instead of being silently dropped on the first failure. The
  individual source methods re-raise `requests.RequestException`
  (other errors, e.g. bad payloads, still fail fast without a
  retry), `passive_enumerate()` retries only transient failures,
  and sources that still fail are recorded in the new
  `Enumerator.source_failures` dict and named in the CLI scan
  summary (`Passive source failures: N (...)`). 7 new tests in
  `tests/test_passive_retry.py`; README passive-enumeration
  section updated.
- Stdin wordlist: `-w -` reads brute-force candidates from stdin so
  SubX pipes cleanly from other recon tools
  (`assetfinder ... | subx example.com -w -`). New shared
  `load_words_from_lines()` in `subx/wordlist.py` (used by both the
  file and stdin paths, so normalization is identical); the `--wordlist`
  option no longer requires an existing path, since `-` is not a file.
  1 new test; README usage and CLI options updated.
- `--source-timeout SEC` CLI flag: the passive-source HTTP timeout was
  hard-coded at 15s; it is now a `FloatRange` option (default 15.0)
  threaded through `Enumerator(source_timeout=...)` to all three
  passive sources (crt.sh, HackerTarget, AlienVault), with a
  non-positive value rejected up front. 3 new tests in
  `tests/test_enumerator.py`; README passive-enumeration section and
  CLI options updated.
- AAAA (IPv6) resolution alongside A records: `Validator` now queries
  both record types on the CNAME-resolved final name and reports A
  addresses followed by AAAA addresses (deduplicated, in order), so
  IPv6-only hosts are no longer dropped as misses and dual-stack hosts
  show their full address set. A record type's definitive failure is
  tolerated on its own; only both types failing is a miss, and the
  wildcard filter applies to the combined set (all-IPs-wildcard drops,
  mixed unique/wildcard keeps). The combined result is cached per FQDN
  like before. 7 new rdtype-aware tests in `tests/test_aaaa.py`;
  `test_dns_cache.py` query counts updated (CNAME + A + AAAA = 3 per
  first validation); README validation section updated.
- Skip brute-force words already discovered by passive sources: a
  word whose candidate (`www.example.com`) is already a passive hit
  is no longer probed in the brute-force phase -- the validation phase
  validates every candidate exactly once anyway, so re-probing spent a
  DNS lookup plus an HTTP probe per word on large wordlists. Skipped
  candidates are upgraded to source `Both` (the wordlist contained them
  too) and the skipped count is logged. New stdlib-only
  `skip_passive_hits()` in `subx/wordlist.py` (exact single-label,
  case-insensitive, trailing-dot tolerant; deeper names like
  `a.www.example.com` do not skip `www`); 4 unit tests + 1 stub-based
  end-to-end test driving the real `main()`; README brute-force section
  updated.
- Graceful summary on KeyboardInterrupt: pressing Ctrl-C mid-scan no
  longer drops everything -- the results renderer was extracted into a
  shared `render_results()` used by both the normal and interrupt paths,
  so an interrupted scan prints a partial-results banner (validated vs
  collected candidate counts), renders the table for what was validated,
  and still writes the `-o` output file. Brute-force hits are now
  accumulated as validated rows during the phase (the validation phase
  re-checks everything fresh and supersedes them), and the process exits
  130 instead of 1. 3 stub-based end-to-end tests drive the real `main()`
  with a fake Validator (interrupt mid-brute-force, mid-validation, and
  the clean path); README documents the Ctrl-C behavior.
- Wordlist case-variant dedup before brute-forcing: wordlists merged
  from several sources often contain the same label in different cases
  (`Admin` vs `admin`); DNS is case-insensitive, so probing both wasted
  queries. New stdlib-only `subx/wordlist.py` (`load_wordlist()` +
  `dedupe_case_variants()`) collapses variants to one candidate in
  first-seen order, and the dropped count is logged. 6 new tests; README
  brute-force section updated.
- `--only-live` CLI flag: show only subdomains with a working HTTP
  service -- rows with `No HTTP`/`N/A` status are hidden from the
  table, quiet (`-q`) output, and saved `-o` files, which is what
  recon pipelines want when feeding into httpx/nuclei. The filter
  runs after dedupe/sort (so merged rows keep their best status), the
  hidden count is logged, and combining it with `--no-http` fails
  fast with exit 2. New `is_live_status()`/`filter_live_results()`
  helpers in `subx/results.py` with 6 tests (no click needed);
  custom `--help` screen and README CLI options/Features updated.
- Per-FQDN DNS resolution cache in `Validator`: the brute-force phase
  validates every wordlist candidate and the validation phase then
  re-validates all hits, so every brute-force hit used to be resolved
  twice (CNAME chain + A records). Resolved IPs and the CNAME alias are
  now cached per normalized name via the new `_cached_dns()` helper, so
  the validation phase reuses the brute-force phase's DNS work; dead
  names are cached too, while DNS timeouts are deliberately never
  cached (transient -- retried fresh next time). The wildcard filter
  still runs on every call against the cached IPs, so mid-scan updates
  of `wildcard_ips` are honored. Lookups and counter updates are
  thread-safe for the worker pools; `Validator.dns_cache_hits` tracks
  cache servings and the scan summary reports them. 7 stub-based unit
  tests (cache reuse, dead-name caching, timeout exclusion,
  wildcard-filter interplay, thread safety); README How-It-Works
  updated.
- Two-probe wildcard detection: `detect_wildcard()` now probes two
  independent random subdomains (`Validator.WILDCARD_PROBES`) and
  declares a wildcard only when at least two probes resolve AND agree
  on at least one IP (the agreed intersection becomes `wildcard_ips`).
  A lone resolving probe -- an anycast fluke -- is ignored, so one
  stray answer can no longer poison the filter and drop genuine
  subdomains for the whole scan. New `_probe_random_name()` helper and
  7 stub-based unit tests (agreement, disagreement, fluke, timeout,
  overlap). README "How It Works" + wildcard-behavior section updated.
- `--exclude-sub PATTERN` CLI flag (repeatable): skip brute-force
  candidates matching a glob before any DNS query is made -- e.g.
  `--exclude-sub '*.blog.*'` drops everything under noisy `blog`
  subtrees. Patterns match the full candidate subdomain,
  case-insensitively; empty patterns fail fast with exit 2; the count
  skipped is logged. Applies to brute-force only, not passive
  candidates. New stdlib-only `subx/filters.py`
  (`parse_exclude_patterns()`/`excluded_subdomain()`) with 9 unit
  tests; README How-It-Works updated.
- IDN/punycode support: unicode targets like `münchen.de` are converted
  to `xn--mnchen-3ya.de` before any DNS query, using only the stdlib
  `idna` codec (no new dependency). New `to_ascii_domain()` in
  `validator.py` lowercases, strips the trailing dot, and validates the
  ASCII form as a hostname (fail-fast `ValueError` on invalid input);
  the CLI converts the target up front and notes the conversion, and
  `Validator.validate()`/`detect_wildcard()` convert defensively for
  direct library callers. 13 new tests (conversion rules, punycode
  actually queried via the DNS stub).
- Retry-on-timeout policy for DNS queries: a single `dns.resolver.Timeout`  no longer kills a brute-force candidate -- every DNS lookup (CNAME
  probe, A records, wildcard probe) is retried up to `--dns-retries`
  times (default 1, `Validator(dns_retries=...)`; 0 disables, only
  non-negative integers accepted). Definitive answers (NXDOMAIN,
  NoAnswer) still fail fast on the first attempt and are never retried.
  5 new stub-based unit tests (timeout-then-success, exhausted retries,
  NXDOMAIN not retried, zero disables, invalid values rejected).
- `--http-timeout SEC` CLI flag: the 3-second HTTP/HTTPS probe timeout
  in the validation phase is now configurable (`Validator(http_timeout=...)`,
  default 3.0, values below 0.1 rejected like `--timeout`). Useful for
  slow targets (raise it) or fast noisy scans (lower it). README CLI
  options and How-It-Works updated; 5 new stub-based unit tests
  (default, custom, validation, timeout actually passed to
  `requests.get` on both the HTTPS and HTTP attempts).
- CNAME following in the DNS validation phase: candidates that are only
  a CNAME record (e.g. pointing at a CDN) are followed up to 5 hops --
  loops are cut at the first repeated name -- and the final target's A
  records are resolved, instead of the alias being dropped as a miss.
  `validate()` now returns `(ips, status, alias)`; the first CNAME
  target is reported in a new `CNAME` column in the results table and
  in JSON (`cname`), CSV, and text output, and flows through the
  dedupe/sort step (first non-empty alias wins on merge). The HTTP probe
  still targets the original subdomain so Host/TLS SNI stay correct,
  and the wildcard filter applies to the final target IPs. 9 new
  stub-based unit tests (chain, loop, depth cap, NXDOMAIN target,
  wildcard interplay, probe-target check).
- Wildcard-filter visibility: `Validator` now counts candidates dropped
  as wildcard false positives (`wildcard_filtered`, thread-safe) and the
  end-of-scan summary reports the count, so filtered scans are visible
  instead of silently short. 4 new stub-based unit tests covering the
  filter rule, mixed-IP keep, and counter thread safety.
- Dedupe + deterministic sort of results before display and file output
  (new `subx/results.py`): rows naming the same DNS host in different
  spellings (letter case, trailing dot) are collapsed into one row per
  host — merged rows keep the most informative status, the combined
  source label, and the union of observed IPs — and rows are sorted by
  subdomain so the table, `-q` output, and saved files (`-o`) all show
  the same clean, ordered list. 17 new unit tests.
- "In simple words" plain-language intro line at the top of the README.
- Detailed wildcard-domain behavior documentation in the README: the
  exact filtering rule (a candidate is dropped only when *all* resolved
  IPs are in the wildcard set; mixed wildcard+unique IPs are kept), the
  detection probe and its caveats, and guidance for full-wildcard
  targets (`--no-brute` for quiet passive-only scans).
- Real terminal screenshot of `subx --help` (`assets/screenshots/help.png`),
  replacing the old text-block capture.

### Fixed
- Corrected the Python version requirement in the README (badge and
  installation note said 3.10+, but the code uses no 3.7+ features and
  `pyproject.toml` declares `>=3.6`). Both now say Python 3.6+.
- Corrected README claims that did not match the code: removed a
  non-existent `--rate-limit` flag from examples, removed claims of
  async HTTP checks and connection pooling (validation is
  multi-threaded, not async), and corrected the thread-count
  description (configurable, default 10 — no hardcoded 10–100 range).
- Fixed the clone URL in the README to the correct
  `github.com/harshzagade/SubX`.

### Changed
- README rewritten for accuracy: "what it does" summary, honest
  feature list, verified installation steps, usage examples from real
  CLI flags only, and a Screenshots section containing only a real
  captured `subx --help` terminal output.
- README now documents wildcard-domain behavior (random-subdomain
  probe, wildcard IP filtering) and the meaning of result statuses
  (`No HTTP`, `N/A`).
- Replaced the fabricated sample-scan output with an honest
  description of the results table format.

### Added
- `--timeout` flag (seconds, default 5.0) to control the DNS resolution
  timeout used in all phases (wildcard probe, brute-force, validation).
  `Validator` now uses a dedicated `dns.resolver.Resolver` with the
  configured `timeout`/`lifetime` instead of dnspython's global
  defaults; non-positive values are rejected.
- This CHANGELOG file.

## [0.1.0] — 2026-06-05

### Added
- Initial professional release of SubX, a hybrid subdomain discovery
  tool combining passive OSINT enumeration with DNS brute-forcing.
- Passive enumeration from three sources in parallel: crt.sh
  (Certificate Transparency), HackerTarget, and AlienVault OTX.
- Active DNS brute-forcing with a bundled 84-entry wordlist and
  support for custom wordlists (`-w/--wordlist`).
- Wildcard DNS detection via a random-subdomain probe, with
  automatic filtering of wildcard false positives.
- DNS + HTTP/HTTPS validation of candidates (HTTPS first, then HTTP,
  3-second timeouts); per-subdomain status, source
  (Passive / Brute / Both), and resolved IP addresses.
- Multi-threaded validation with configurable thread count
  (`-t/--threads`, default 10).
- Custom output formats: JSON, CSV, and plain text (`-o/--output`).
- Rich terminal UI (logo, progress bars, colored results table),
  verbose logging (`-v`), and quiet pipe-friendly mode (`-q`).
- Error handling for passive enumeration sources (a failed source is
  skipped rather than aborting the scan).
- `TESTING_NOTES.md` documenting manual testing and code
  verification; unit test suite in `tests/`.
