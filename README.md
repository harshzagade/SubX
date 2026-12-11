# SubX

<p align="center">
  <img src="https://img.shields.io/badge/Version-0.1.0-blue.svg?style=flat-square">
  <img src="https://img.shields.io/badge/Python-3.6%2B-yellow.svg?style=flat-square">
  <img src="https://img.shields.io/badge/License-MIT-green.svg?style=flat-square">
</p>

> **In simple words:** websites are like buildings with many rooms. SubX finds all the hidden rooms — the subdomains of a site that most people never see.

**SubX** is a subdomain discovery tool for security professionals and bug bounty hunters. It finds subdomains of a target domain two ways: by querying passive OSINT sources (certificate transparency logs, DNS record aggregators, threat intel), and by actively brute-forcing DNS with a wordlist. Every candidate is then validated — DNS resolution, automatic wildcard filtering, and an HTTP/HTTPS service check — and the results are shown in a rich terminal table or exported to JSON, CSV, or plain text.

---

## ✨ Key Features

- **🔍 Hybrid Discovery**
  - **Passive enumeration:** queries crt.sh, HackerTarget, AlienVault OTX, and urlscan.io APIs in parallel
  - **Active brute-forcing:** DNS resolution against a bundled wordlist of 84 common subdomains (or your own)
  - **Wildcard detection:** automatically detects wildcard DNS and filters out false positives
- **⚡ Performance**
  - Multi-threaded validation with configurable thread count (default 10)
  - Short-timeout HTTP/HTTPS checks (HTTPS first, then HTTP)
  - Skip HTTP validation entirely (`--no-http`) for faster pure-DNS scans
  - `--resume FILE` continues an interrupted or repeated scan from a previous `-o` JSON output: hosts already recorded there are not re-validated, and their prior rows (with titles) are merged into the new output — ideal for picking up long scans where they left off
- **📊 Flexible Output**
  - Rich terminal table with progress bars and colored status codes
  - Export to JSON, CSV, or plain text for pipelines and further analysis
  - Quiet mode (`-q`) prints only subdomains — perfect for piping into httpx, nuclei, etc.
- **🛡️ Accuracy**
  - Two random-subdomain probes detect wildcard DNS before the scan starts
  - Status per subdomain: HTTP status code, `No HTTP` (resolves, no web service), or `N/A` (HTTP checks skipped)
  - IP address resolution and grouping per subdomain
  - `--only-live` shows only subdomains with a working HTTP service, hiding DNS-only rows — ideal for recon pipelines
  - `--only-source crtsh` runs just one passive source (crtsh, hackertarget, alienvault, or urlscan; repeatable) — for debugging a source or when one is rate-limiting
  - `--exclude-status 403,404` hides results with those HTTP status codes, applied after dedupe — ideal for cutting 403/404 noise from pipelines
  - `--include-status 200,301` keeps only results with those HTTP status codes (DNS-only rows are dropped, since they carry no code), applied after dedupe — ideal for pipelines that only care about 200s; cannot be combined with `--exclude-status`
  - `--exclude-ip 203.0.113.0/24` hides results whose resolved IPs fall in the given ranges — ideal for cutting CDN-blanketed noise from pipelines
  - `--include-ip 203.0.113.0/24` keeps only results whose resolved IPs fall in the given ranges — the inverse of `--exclude-ip`, for pipelines that only care about one network block; DNS-only rows are dropped, since they carry no IP to match; cannot be combined with `--exclude-ip`
  - `--exclude-cname '*.cloudfront.net'` hides results whose CNAME alias matches the glob (repeatable), applied after dedupe — ideal for cutting known CDN/alias noise from pipelines
  - `--exclude-title '*parked*'` hides results whose recorded HTML `<title>` matches the glob (repeatable), applied after dedupe — ideal for cutting parking-page noise from pipelines; requires `--titles`, and rows with no recorded title are never dropped
  - `--max-results 50` caps the rendered rows after dedupe/sort and notes how many were hidden — ideal for keeping huge scans readable; the hidden count is logged and recorded in the JSON `stats` block
  - `--sort-by status` sorts output rows by HTTP status instead of subdomain name (numeric codes first, then DNS-only rows) — ideal for triaging live hosts first; `--sort-by ip` sorts by first resolved IP instead, so hosts sharing an address group together; the chosen key is recorded in the JSON `stats` block as `sort_by`
  - `--no-wildcard-check` skips the wildcard-detection probes entirely for targets already known to be non-wildcard
  - `--titles` records each live host's HTML `<title>` in a new results column (one extra GET per live row, blank on any failure) — handy for telling lookalike subdomains apart at a glance
  - Redirects are followed and the final URL is recorded: when a probe's redirect chain lands on a different host or path than the subdomain probed, the results gain a `Final URL` column (and a `final_url` field in JSON, `Final URL` column in CSV, `=> URL` suffix in txt) so redirect chains stay visible instead of only the original name. The hop count is recorded too, as a `redirects` field in the JSON output (0 for a direct response, null for DNS-only rows), so long chains and redirect loops stand out without re-fetching; `--resume` carries prior hop counts through
  - `--no-follow-redirects` reports the first response's status instead of following the redirect chain — a 301 stays a 301 — so pipelines see the raw redirect rather than the landing page's 200
  - `--user-agent STRING` sends a custom User-Agent header on HTTP probes and title fetches instead of the python-requests default, which some WAFs block outright
  - The probe response body is hashed too: a `body_hash` field in the JSON output carries the first 12 hex chars of the SHA-256 of the body (null for DNS-only rows and for `--head-only` probes, which carry no body), so identical pages across subdomains — default pages, parking pages — can be grouped without re-fetching; `--resume` carries prior hashes through
  - `--doh URL` sends DNS queries to a DNS-over-HTTPS endpoint (e.g. Cloudflare's `https://dns.cloudflare.com/dns-query`) instead of UDP port 53 — for networks where port 53 is filtered
  - `--dns-tcp` sends DNS queries over TCP instead of UDP — for networks where UDP port 53 is filtered or truncated; a no-op with `--doh`, which already runs over TCP
  - `--dns-port PORT` queries the resolver on a non-standard DNS port (e.g. a local stub on 5353) instead of the standard port 53; a no-op with `--doh`, which uses the port in its URL
  - `--no-aaaa` skips AAAA lookups entirely — for targets known to be v4-only, saving one DNS query per candidate (plus the AAAA half of each wildcard probe); a v6-only name is then a miss, not a hit
  - `--input FILE` skips passive enumeration and brute-forcing entirely and validates only the subdomains listed in the file (one per line; `"-"` reads stdin) — ideal for re-validating a target list from another tool; source label in results is "Input"
  - `--https-only` probes HTTPS exclusively during HTTP validation, never falling back to plain HTTP — a host answering only on HTTP is reported "No HTTP"; ideal for TLS-strict pipelines
  - `--check-cert` records days remaining until TLS certificate expiry for each HTTPS host (a `cert_expires_days` field in the JSON output, null when unavailable) and flags certs expiring within 30 days in the scan summary; cannot be combined with `--no-http`
  - `--save-candidates FILE` dumps the raw candidate list (one subdomain per line, sorted) to a file after collection and before validation — ideal for debugging wordlist/passive coverage without re-running the scan; an unwritable path fails fast with exit 2

---

## 📦 Installation

Requires Python 3.6+ and internet access (passive sources are web APIs, and scans need DNS).

### Using pipx (recommended)
```bash
git clone https://github.com/harshzagade/SubX.git
cd SubX
pipx install .
```

### Using pip
```bash
git clone https://github.com/harshzagade/SubX.git
cd SubX
pip install .
```

### From source (development)
```bash
git clone https://github.com/harshzagade/SubX.git
cd SubX
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -e .
```

Dependencies: `requests`, `dnspython`, `rich`, `click` (see `requirements.txt`).

---

## 🚀 Quick Start

```bash
# Full scan: passive sources + wordlist brute-force + HTTP validation
subx example.com

# Faster scan: skip the HTTP service checks
subx example.com -t 50 --no-http

# Passive enumeration only (quietest — no DNS brute-forcing)
subx example.com --no-brute

# Save results to a file
subx example.com -o results.json

# Quiet mode: only subdomains, ready to pipe into other tools
subx example.com -q | httpx -silent
```

---

## 📖 Usage Examples

### Custom wordlist
```bash
subx example.com -w /path/to/wordlist.txt
```

### Remote wordlist
```bash
subx example.com -w https://example.com/wordlist.txt   # fetched over HTTPS (10 MiB cap); a failed fetch exits 2 instead of scanning with an empty list
```

### Wordlist from stdin
```bash
assetfinder example.com | subx example.com -w -   # candidates piped in, same normalization as a file
```

### Validate a list from a file
```bash
subx example.com --input subs.txt   # skips passive + brute-force, validates only the listed subdomains; '-' reads stdin
```

### Active brute-force only
```bash
subx example.com --no-passive -w custom.txt
```

### Passive enumeration only
```bash
subx example.com --no-brute
```

### Skip HTTP validation (faster, DNS-only results)
```bash
subx example.com --no-http -t 100
```

### Custom DNS resolver
```bash
subx example.com --resolver 1.1.1.1   # all DNS queries go to 1.1.1.1, not the system resolver (garbage IPs fail fast with exit 2)
```

### Custom DNS timeout
```bash
subx example.com --timeout 10
```

### Custom passive-source timeout
```bash
subx example.com --source-timeout 5   # each passive-source request times out after 5s (default: 15.0)
```

### Retry flaky DNS queries
```bash
subx example.com --dns-retries 2   # retry each timed-out DNS query twice (default: 1)
```

### Internationalized domain names
```bash
subx münchen.de   # converted to xn--mnchen-3ya.de (punycode) automatically
```
Unicode targets are normalized with the stdlib IDNA codec before any
DNS query, so internationalized domains scan without erroring out.

### Multiple output formats
```bash
subx example.com -o results.json   # JSON
subx example.com -o results.csv    # CSV
subx example.com -o results.txt    # plain text
```

### Verbose logging
```bash
subx example.com -v
```

### Interrupting a scan (Ctrl-C)
Pressing Ctrl-C no longer drops everything the scan found: SubX prints a
partial-results banner (how many candidates were validated before the
interrupt), renders the results table for what was validated, and still
writes the `-o` output file. The process exits with code 130 (the
standard interrupted-by-SIGINT status).

---

## 🖼️ Screenshots

Real terminal capture from SubX v0.1.0 (`subx --help` — the only command that runs without scanning anything):

![SubX --help](assets/screenshots/help.png)

A real scan prints a rich results table with columns **Subdomain**, **Status**, **Source** (Passive / Brute / Both), and **IP Addresses**, followed by a summary line (`Finished in Xs. Found N active subdomains.`), per-phase timings (`Phases: passive 1.23s, brute-force 4.56s, validation 7.89s` — skipped phases are omitted, and a phase interrupted by Ctrl-C still reports the time spent before the interrupt, so a slow scan shows where the time went), per-source counts (`Sources: ...`), a per-source candidate count (`Passive sources: crt.sh: 12, HackerTarget: 5, AlienVault: 0, urlscan.io: 3` — every queried source is listed, including one that returned nothing or failed, so a silently dead source is visible instead of disappearing), and a per-status breakdown (`Statuses: 200: 3, 301: 1, No HTTP: 2`) showing the 200/301/404 makeup at a glance. The JSON output carries the same per-phase timings in its `stats` block as `phase_timings` and the per-source counts as `passive_source_counts`.

---

## 🎯 How It Works

### 1. Wildcard Detection
Before anything else, SubX probes two random 15-character subdomains of the target for A and AAAA records. A wildcard is declared only when at least two probes resolve AND agree on at least one IP — a single resolving probe is treated as an anycast fluke and ignored, so one stray answer can no longer poison the filter for the whole scan. Probing AAAA as well as A catches v6-only wildcards, where random names resolve to IPv6 addresses but carry no A record. The agreed wildcard IPs are recorded, and any later result resolving only to wildcard IPs is dropped as a false positive. If no wildcard is found, a note is printed and scanning continues normally. When the wildcard IPs are already known (e.g. from a previous scan), `--wildcard-ips "203.0.113.7,198.51.100.42"` supplies them directly instead of running the two detection probes; each value must be a plain IP address (v4 or v6), and it cannot be combined with `--no-wildcard-check`.

### 2. Passive Enumeration
Four OSINT sources are queried in parallel (each with a configurable timeout, 15 seconds by default via `--source-timeout`; a source that fails with a transient HTTP error — connection error or timeout — is retried once, and a source that still fails is named in the scan summary's passive-source-failure count instead of silently disappearing):
- **crt.sh** — Certificate Transparency logs; subdomain names are validated against a strict domain regex and wildcard entries (`*.example.com`) are excluded
- **HackerTarget** — DNS record aggregation API
- **AlienVault OTX** — passive DNS records
- **urlscan.io** — website scan archive search (public search API, no key needed; first page of results, up to 100)

All unique subdomains found are combined.

`--only-source NAME` (repeatable) restricts the phase to just the named source(s) — `crtsh`, `hackertarget`, `alienvault`, or `urlscan` (display names like `crt.sh` and `urlscan.io` work too) — for debugging one source or when a source is rate-limiting; an unknown name fails fast with exit code 2. Without it, all four sources run.

### 3. Active Brute-Forcing
Each word from the wordlist is prefixed to the domain (`api.example.com`), resolved via DNS, and checked against the wildcard IP set. Subdomains found this way that were also found passively are tagged as source **Both**; otherwise **Passive** or **Brute**.

On noisy targets, `--exclude-sub PATTERN` (repeatable) skips brute-force candidates matching the glob — e.g. `--exclude-sub '*.blog.*'` drops everything under any `blog` subdomain before any DNS query is made. Patterns are matched against the full candidate name, case-insensitively; an invalid (empty) pattern fails fast with exit code 2. The flag applies to brute-force only, not passive candidates. For noise that only shows up after validation, `--exclude-cname GLOB` (repeatable) drops result rows whose CNAME alias matches the glob — e.g. `--exclude-cname '*.cloudfront.net'` hides every row aliased under CloudFront — applied after dedupe, so merged rows are matched on their final alias; rows with no alias are never dropped, and an invalid (empty) pattern fails fast with exit code 2. The same shape applies to page titles: `--exclude-title GLOB` (repeatable, requires `--titles`) drops rows whose recorded `<title>` matches the glob — e.g. `--exclude-title '*parked*'` hides parking pages — and rows with no recorded title are never dropped.

Case-variant duplicates in the wordlist (e.g. `Admin` and `admin`, common in wordlists merged from several sources) are collapsed to a single candidate before any DNS query is made — DNS is case-insensitive, so probing both would waste queries. The dropped count is logged.

Words already discovered by passive sources are skipped in the brute-force phase as well: probing `www.example.com` again when a passive source already returned it would spend a DNS lookup plus an HTTP probe for a candidate that is already known, and the validation phase validates every candidate exactly once anyway. Skipped candidates keep the **Both** source tag (the wordlist contained them too) — only the redundant probe is skipped, not the information. The skipped count is logged.

For rate-limited targets, `--delay SECONDS` pauses each worker thread between candidates (mirrors DurbX's `--delay`): with N threads the aggregate rate is roughly N/delay probes per second. The pause happens before each candidate's probe round, even for names that turn out to be misses, so the rate stays steady instead of bunching up on the live names.

### 4. Validation
Each candidate is resolved to its A records and its AAAA (IPv6) records and then probed: HTTPS first, then HTTP, with a 3-second timeout (configurable via `--http-timeout`). Each protocol's probe is retried once on a transient connection error or timeout (configurable via `--http-retries`, default 1, 0 disables) so a flaky network does not mark a live host `No HTTP`; non-transient probe failures fall through to the next protocol immediately, and retries are counted in the scan summary. A host with only AAAA records is a hit, not a miss, and the IP column shows A addresses followed by AAAA addresses; the wildcard filter drops a candidate only when *all* of its IPs (v4 and v6) are wildcard IPs, so a mixed unique-v4/wildcard-v6 host is kept. A 2xx/3xx response records the status code; a subdomain that resolves but has no web service shows `No HTTP`; with `--no-http` the status shows `N/A` and DNS-only results are returned. By default the probe follows redirects and reports the landing page's status; `--no-follow-redirects` reports the first response's status instead (a 301 stays a 301, and no final URL is recorded), so pipelines see the raw redirect rather than the landing page's 200. With `--head-only` the probe is a HEAD request instead of a GET -- lighter, since no body is downloaded -- for scans where only the status code matters; it cannot be combined with `--titles`, since a HEAD response carries no body to read a title from.

**CNAME aliases are followed, not dropped.** If a candidate is only a CNAME record (e.g. pointing at a CDN or a cloud load balancer), SubX follows the chain — up to 5 hops, loops cut at the first repeated name — and resolves the final target's A records, so the alias is no longer reported as a miss. The first CNAME target is reported in the results table's `CNAME` column (and in JSON/CSV/text output), while the HTTP probe still targets the original subdomain so the Host header and TLS SNI stay correct.

**Subdomain-takeover hints.** When a candidate's CNAME alias points at a hosting service with a known dangling-record takeover vector (GitHub Pages, Heroku, AWS S3, Azure, Netlify, Vercel, Shopify, and others — see `subx/takeover.py`), the results table gains a `Takeover` column flagging it as `possible: <service>`, the JSON output carries a `takeover` field, and the scan summary counts flagged rows. This is purely local pattern matching on the alias already resolved — no extra requests — and a hint is not proof: confirm the hosted resource is actually gone before acting on it.

**DNS results are cached per FQDN across phases.** Brute-forcing validates every wordlist candidate, and the validation phase then re-validates all hits — without a cache, every brute-force hit would be resolved twice (CNAME chain + A records). The `Validator` keeps a per-name cache of the resolved IPs and CNAME alias, so the validation phase reuses the brute-force phase's DNS work instead of repeating it; dead names are cached too, and DNS timeouts are never cached (they are retried fresh, since they are transient). The scan summary reports how many lookups were served from the cache.

### Wildcard-domain behavior in detail

- **Detection:** before scanning, SubX probes two random 15-character
  subdomains (A and AAAA records each) of the target. The target is treated as
  wildcard DNS only when **both** probes resolve **and** their answers
  agree on at least one IP; a lone resolving probe (an anycast fluke)
  is ignored. A yellow `Wildcard detected` warning shows the agreed
  IPs; if the probes do not agree, a blue `No wildcard detected` note
  is printed and scanning continues normally.
- **Filtering rule:** a candidate is dropped as a false positive only
  when **every** IP it resolves to is in the wildcard set. A subdomain
  that resolves to a mix of wildcard and unique IPs is **kept** — real
  services frequently sit behind the same CDN or load balancer as the
  wildcard, so partial matches are not filtered.
- **On a full-wildcard target** (every name resolves to the same IPs),
  brute-forcing adds little signal: passive enumeration still finds real
  named hosts from certificate logs, and `--no-brute` keeps the scan
  quiet and fast. The yellow wildcard warning is your cue that results
  passed through the filter.
- **Caveats:** the probes are A/AAAA lookups, so CNAME-based
  wildcards are not detected. Wildcards whose answers rotate per
  query (round-robin sinks returning disjoint IP sets per probe) will
  not be declared, since the probes must share at least one IP.
  Subdomains dropped by the filter never reach the results table or
  output files.
- **Summary:** when the filter drops candidates, the end-of-scan summary
  reports the count (e.g. `Filtered 37 wildcard false positive(s).`), so
  a filtered scan does not look identical to a clean one.

---

## 🔧 CLI Options

```
usage: subx [options] <domain>

positional arguments:
  domain                Target domain (e.g., example.com)

scan settings:
  -w, --wordlist PATH   Path to custom wordlist for brute-forcing ('-' reads from stdin, an https:// URL is fetched with a 10 MiB cap)
  -t, --threads NUM     Number of concurrent threads (default: 10)
  --timeout SEC         DNS resolution timeout in seconds (default: 5.0)
  --http-timeout SEC    Timeout in seconds for each HTTP/HTTPS probe request (default: 3.0)
  --probe-path PATH     URL path appended to every HTTP/HTTPS probe instead of the root "/" (default: /); title fetches (--titles) use the same path; cannot be combined with --no-http
  --dns-retries NUM     Retry attempts per DNS query after a timeout (default: 1)
  --http-retries NUM    Retry attempts per HTTP/HTTPS probe after a transient connection error or timeout (default: 1)
  --delay SEC           Pause in seconds between probes per worker thread, for stealthy scans against rate-limited targets (default: 0.0)
  --resolver IP         Custom DNS resolver IP (e.g. 1.1.1.1) instead of the system resolver
  --doh URL             DNS-over-HTTPS endpoint (e.g. https://dns.cloudflare.com/dns-query) instead of UDP DNS; cannot be combined with --resolver
  --dns-tcp             Send DNS queries over TCP instead of UDP (a no-op with --doh, which already uses TCP)
  --no-aaaa             Skip AAAA lookups entirely (for targets known to be v4-only; a v6-only name is then a miss)
  --dns-port PORT       DNS port to query the resolver on (default: 53; for resolvers listening off the standard port, e.g. a local stub on 5353; a no-op with --doh)
  --source-timeout SEC  Timeout per passive-source request (default: 15.0)

enumeration control:
  --no-passive         Disable passive source discovery
  --only-source NAME   Run only the named passive source(s) (crtsh, hackertarget, alienvault, urlscan; repeatable)
  --no-brute           Disable wordlist brute-forcing
  --input FILE         Validate only the subdomains listed in FILE (one per line; '-' reads stdin); passive and brute-force phases are skipped, source label is "Input"; cannot be combined with --wordlist
  --save-candidates FILE
                       Write the raw candidate list (one subdomain per line, sorted) to FILE after collection and before validation; an unwritable path fails fast with exit 2
  --exclude-sub GLOB   Skip brute-force candidates matching the glob (repeatable)
  --no-http            Skip HTTP/HTTPS service validation
  --only-live          Show only subdomains with a working HTTP service (hides DNS-only rows)
  --exclude-status CODES
                       Hide results whose HTTP status is in the comma-separated list (e.g. "403,404")
  --include-status CODES
                       Keep only results whose HTTP status is in the comma-separated list (e.g. "200,301"); DNS-only rows are dropped; cannot be combined with --exclude-status
  --exclude-ip IPS     Hide results with a resolved IP in the comma-separated IP/CIDR list (e.g. "203.0.113.0/24")
  --include-ip IPS     Keep only results with a resolved IP in the comma-separated IP/CIDR list (e.g. "203.0.113.0/24"); DNS-only rows are dropped; cannot be combined with --exclude-ip
  --exclude-cname GLOB Hide results whose CNAME alias matches the glob (e.g. "*.cloudfront.net"); repeatable, applied after dedupe
  --exclude-title GLOB Hide results whose recorded HTML title matches the glob (e.g. "*parked*"); repeatable, applied after dedupe; requires --titles
  --max-results N      Cap the rendered rows after dedupe/sort (e.g. "--max-results 50"); extra rows are hidden and the hidden count is logged and recorded in the JSON stats block
  --max-candidates N   Cap the candidate list to the first N in sorted order before validation (e.g. "--max-candidates 100"); the cap is applied after passive + brute-force merge, before --save-candidates and validation, so the dump file and the validation phase both see the reduced set; ideal for a quick smoke scan of a huge target; the hidden count is logged and recorded in the JSON stats block
  --sort-by CHOICE     Sort output rows by subdomain name, HTTP status, or first resolved IP (name, status, or ip; default: name)
  --no-wildcard-check  Skip wildcard detection entirely (for targets already known to be non-wildcard)
  --wildcard-ips IPS   Use these comma-separated wildcard IPs for filtering (e.g. "203.0.113.7,198.51.100.42") instead of running the detection probes; cannot be combined with --no-wildcard-check
  --no-follow-redirects
                       Report the first response status instead of following redirects (a 301 stays a 301)
  --head-only          Use HEAD instead of GET for HTTP probes (lighter, no body downloaded) when only the status code matters; cannot be combined with --titles
  --https-only         Probe HTTPS only during HTTP validation (never fall back to plain HTTP); a host answering only on HTTP is reported "No HTTP"; cannot be combined with --no-http
  --check-cert         Record days remaining until TLS certificate expiry for each HTTPS host (a `cert_expires_days` field in JSON, null when unavailable); certs expiring within 30 days are flagged in the scan summary; cannot be combined with --no-http
  --user-agent STRING  Send a custom User-Agent header on HTTP probes and title fetches instead of the python-requests default
  --titles             Record the HTML <title> of each live host in a new results column (one extra GET per live row)
  --resume FILE        Resume from a previous -o JSON output; skip re-validating hosts already recorded there

output & logging:
  -o, --output FILE    Save results to file (.json, .csv, .txt)
  -v, --verbose        Enable detailed query logging
  -q, --quiet          Output only discovered subdomains
  --version            Show version information
  -h, --help           Show this help message
```

---

## 🎨 Output Formats

Before display or saving, results are deduplicated (spelling variants of
the same DNS host, e.g. letter case or a trailing dot, are collapsed into
one row) and sorted — by subdomain by default, or by HTTP status / first
resolved IP with `--sort-by status` / `--sort-by ip` — so the table, quiet
output, and saved files all show the same clean list.

### JSON
```json
{
  "results": [
    {
      "subdomain": "api.example.com",
      "status": "200",
      "source": "Brute",
      "ips": "104.20.23.154, 172.66.147.243",
      "cname": null,
      "takeover": null,
      "title": "Example Site",
      "final_url": null,
      "redirects": 0,
      "body_hash": "9f86d081884c",
      "cert_expires_days": 87
    }
  ],
  "stats": {
    "duration_seconds": 12.34,
    "candidates_collected": 42,
    "validated": 18,
    "resumed": 0,
    "status_breakdown": {
      "200": 12,
      "301": 4,
      "No HTTP": 2
    },
    "passive_source_counts": {
      "crt.sh": 12,
      "HackerTarget": 5,
      "AlienVault": 0,
      "urlscan.io": 3
    },
    "wildcard_filtered": 2,
    "dns_cache_hits": 7,
    "sort_by": "name"
  }
}
```
The `stats` block reports scan totals for pipeline consumers:
wall-clock duration, candidates collected across phases, rows
validation produced (before `--only-live`/`--exclude-status`/
`--include-status` display filtering), rows carried over from a
`--resume` file instead of re-validated this run, the per-status
breakdown of the displayed rows (numeric codes ascending, then the
DNS-only labels), the per-source candidate counts (a candidate
found by two sources is credited to both, so the per-source total
can exceed the unique candidate count; a source that returned
nothing or failed records 0), wildcard false positives dropped, DNS results
reused from the cache, and the `--sort-by` key the rows are ordered by.

### CSV
```csv
Subdomain,Status,Source,IP Addresses
api.example.com,200,Brute,"104.20.23.154, 172.66.147.243"
www.example.com,301,Both,"172.66.147.243"
```

### Plain Text
```
api.example.com (200) - 104.20.23.154, 172.66.147.243
www.example.com (301) - 172.66.147.243
```

---

## 🔄 Integration Examples

### Chain with HTTPx
```bash
subx example.com -q | httpx -silent -status-code
```

### Chain with Nuclei
```bash
subx example.com -q | nuclei -t vulnerabilities/
```

### Export for further analysis
```bash
subx example.com -o subs.json
jq -r '.results[].subdomain' subs.json | httprobe
```

---

## 🏗️ Architecture

```
subx/
├── cli.py           # Command-line interface and argument parsing
├── enumerator.py    # Passive OSINT and DNS brute-forcing logic
├── filters.py       # --exclude-sub / --exclude-cname glob matching (stdlib-only)
├── wordlist.py      # wordlist loading + case-variant dedup (stdlib-only)
├── validator.py     # DNS resolution, wildcard detection, HTTP/HTTPS validation
├── utils.py         # Terminal UI, logging, and formatting
└── data/
    └── default_wordlist.txt  # Built-in subdomain wordlist (84 entries)
```

Tests live in `tests/` (run with `pytest`). See [TESTING_NOTES.md](./TESTING_NOTES.md) for verification details.

**Note:** SubX needs internet connectivity and a real domain to scan — localhost testing is not supported, and there is no built-in demo mode.

---

## 🛡️ Default Wordlist

SubX ships with a curated wordlist of 84 common subdomains, including:
- `www`, `mail`, `api`, `dev`, `staging`
- `admin`, `portal`, `vpn`, `blog`, `shop`

Located at: `subx/data/default_wordlist.txt`. Override it with `-w /path/to/wordlist.txt`.

---

## ⚡ Performance Tips

### Maximum speed (DNS only)
```bash
subx example.com -t 100 --no-http --no-passive
```

### Balanced scan
```bash
subx example.com -t 50
```

### Quiet passive-only enumeration
```bash
subx example.com --no-brute -q
```

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

## 👨‍💻 Author

**Harsh Zagade**
- GitHub: [@harshzagade](https://github.com/harshzagade)
- LinkedIn: [harsh-zagade](https://linkedin.com/in/harsh-zagade)

---

## 🙏 Acknowledgments

- Certificate Transparency Project
- HackerTarget API
- AlienVault OTX Community
- Bug bounty hunters worldwide

---

## ⚖️ Disclaimer

This tool is intended for authorized security research and bug bounty programs only. Always obtain proper authorization before scanning domains you do not own.

---

**Built with ❤️ for the bug bounty community**
