import click
import os
import json
import csv
import time
import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
try:
    from importlib import resources as pkg_resources
except ImportError:
    import importlib_resources as pkg_resources
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn, MofNCompleteColumn
from .enumerator import Enumerator
from .validator import Validator, to_ascii_domain
from .filters import parse_exclude_patterns, excluded_subdomain
from .wordlist import (load_wordlist, load_words_from_lines,
                      load_wordlist_from_url, is_remote_wordlist,
                      dedupe_case_variants, skip_passive_hits,
                      load_input_lines, load_input_subdomains)
from .results import (dedupe_results, sort_results, SORT_BY_CHOICES,
                      filter_live_results,
                      count_statuses, cap_results, cap_candidates,
                      format_phase_timings,
                      is_live_status, normalize_subdomain,
                      load_resumed_results,
                      parse_exclude_statuses, filter_excluded_statuses,
                      parse_include_statuses, filter_included_statuses,
                      parse_exclude_ip_networks, filter_excluded_ip_results,
                      parse_include_ip_networks, filter_included_ip_results,
                      parse_wildcard_ips,
                      filter_excluded_cname_results,
                      filter_excluded_title_results)
# Aliased: the main() parameter below is also named save_candidates,
# so the bare name would be shadowed inside main().
from .results import save_candidates as write_candidates_file
from .takeover import takeover_hint
from .utils import setup_logging, LOGO, console, RichHelpCommand
import urllib3

# Suppress insecure request warnings if verify=False is used in Validator
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_default_wordlist():
    """Get the path to the internal default wordlist."""
    try:
        # For Python 3.9+
        with pkg_resources.as_file(pkg_resources.files('subx.data').joinpath('default_wordlist.txt')) as f:
            return str(f)
    except Exception:
        base_dir = os.path.dirname(__file__)
        return os.path.join(base_dir, 'data', 'default_wordlist.txt')

def render_results(console, log, results, found_subdomains, validator,
                   output, only_live, quiet, start_time, interrupted=False,
                   exclude_status=None, exclude_ip=None, include_ip=None,
                   titles=None,
                   resumed_count=0, final_urls=None, redirect_counts=None,
                   body_hashes=None, exclude_cname=None,
                   exclude_title=None,
                   include_status=None, max_results=None, phase_timings=None,
                   sort_by="name",
                   passive_source_counts=None,
                   cert_expires_days=None,
                   max_candidates=None, hidden_by_max_candidates=0):
    """Display the results table/summary and save the output file.

    Shared by the normal end-of-scan path and the KeyboardInterrupt
    path: with ``interrupted=True`` a partial-results banner is printed
    (naming how many candidates were validated before the interrupt)
    and the output file is still written, so an interrupted scan no
    longer drops everything it found.

    ``titles`` maps subdomains to their recorded HTML ``<title>``
    (``--titles``); rows without one get an empty title. The Title
    column only appears in the table when at least one title was
    recorded, so scans without ``--titles`` keep the old table.
    ``resumed_count`` is how many rows came from a ``--resume`` file
    instead of this run's validation; it is reported in the JSON
    ``stats`` block so pipelines can tell fresh rows from resumed
    ones. ``final_urls`` maps subdomains to the URL the probe landed
    on after following redirects (only when it differs from the
    probed URL); the Final URL column follows the same opt-in rule
    as the Title column. ``redirect_counts`` maps subdomains to the
    number of redirects the probe followed (0 for a direct response);
    it appears as the ``redirects`` field in the JSON output only,
    so pipelines can spot long chains and redirect loops.
    ``body_hashes`` maps subdomains to the short SHA-256 prefix of
    the probe response body; it appears as the ``body_hash`` field in
    the JSON output only (null for DNS-only rows and for HEAD probes,
    which carry no body), so identical pages across subdomains can be
    grouped without re-fetching. ``exclude_cname`` is the compiled
    ``--exclude-cname`` glob list; rows whose CNAME alias matches are
    dropped after dedupe (like ``--exclude-status``/``--exclude-ip``),
    with the hidden count logged. ``exclude_title`` is the compiled
    ``--exclude-title`` glob list; rows whose recorded HTML title
    matches are dropped after dedupe (like ``--exclude-cname``), with
    the hidden count logged -- rows with no recorded title are never
    dropped. ``include_status`` is the compiled
    ``--include-status`` code set; only rows whose HTTP status is in
    it are kept (DNS-only rows carry no code, so they are dropped),
    with the hidden count logged. ``max_results`` is the
    ``--max-results`` cap: at most that many rows are rendered after
    the other display filters, with the hidden count logged and
    recorded in the JSON ``stats`` block; ``None`` means no cap.
    ``phase_timings`` maps phase name (``"passive"``,
    ``"brute-force"``, ``"validation"``) to elapsed seconds; skipped
    phases are absent, so they stay out of the summary. It is
    printed as a ``Phases:`` line next to ``Finished in ...`` and
    carried in the JSON ``stats`` block, so a slow scan shows where
    the time went. ``sort_by`` is the ``--sort-by`` key (``"name"``,
    ``"status"`` or ``"ip"``): it decides the row order for the
    table, quiet output, and saved files alike, and is recorded in
    the JSON ``stats`` block so pipelines know what order the rows
    are in. ``passive_source_counts`` maps each passive source's display name
    to the number of candidates it contributed this run
    (``Enumerator.source_counts``); a source that returned nothing
    or failed records 0, so a silently dead source is visible in
    the summary instead of disappearing. It is printed as a
    ``Passive sources:`` line next to ``Sources:`` and carried in
    the JSON ``stats`` block as ``passive_source_counts``. ``None``
    (or an empty dict, e.g. ``--no-passive``) prints no line.
    ``cert_expires_days`` maps subdomains to the days remaining until
    TLS certificate expiry (``--check-cert``); it appears as the
    ``cert_expires_days`` field in the JSON output (null for rows with
    no HTTPS probe or a failed cert fetch), and hosts expiring within
    30 days are counted in the summary line.
    """
    duration = time.time() - start_time
    if results:
        if interrupted:
            console.print(
                f"\n[bold yellow][!] Scan interrupted by user -- partial results "
                f"below ({len(results)} of {len(found_subdomains)} "
                f"candidate(s) validated).[/bold yellow]")
        # Collapse spelling variants of the same DNS host (letter case,
        # trailing dot) into one row, then sort by the --sort-by key,
        # so the table, quiet output, and saved files (-o) all show
        # the same clean, ordered list.
        results = sort_results(dedupe_results(results), sort_by=sort_by)
        # Validated count is captured before the display filters
        # (--only-live, --exclude-status) so the JSON stats block
        # reports what validation actually produced, not what survived
        # filtering for display.
        validated_count = len(results)

        if only_live:
            live_total = len(results)
            results = filter_live_results(results)
            hidden = live_total - len(results)
            if hidden:
                log.info(f"[dim]--only-live: hid {hidden} DNS-only row(s); showing {len(results)} live.[/dim]")

        if exclude_status:
            status_total = len(results)
            results = filter_excluded_statuses(results, exclude_status)
            hidden = status_total - len(results)
            if hidden:
                log.info(f"[dim]--exclude-status: hid {hidden} row(s) with excluded status code(s); "
                         f"showing {len(results)}.[/dim]")

        if include_status:
            status_total = len(results)
            results = filter_included_statuses(results, include_status)
            hidden = status_total - len(results)
            if hidden:
                log.info(f"[dim]--include-status: hid {hidden} row(s) without an included status code; "
                         f"showing {len(results)}.[/dim]")

        if exclude_ip:
            ip_total = len(results)
            results = filter_excluded_ip_results(results, exclude_ip)
            hidden = ip_total - len(results)
            if hidden:
                log.info(f"[dim]--exclude-ip: hid {hidden} row(s) with an IP in an excluded range; "
                         f"showing {len(results)}.[/dim]")

        if include_ip:
            ip_total = len(results)
            results = filter_included_ip_results(results, include_ip)
            hidden = ip_total - len(results)
            if hidden:
                log.info(f"[dim]--include-ip: hid {hidden} row(s) without an IP in an included range; "
                         f"showing {len(results)}.[/dim]")

        if exclude_cname:
            cname_total = len(results)
            results = filter_excluded_cname_results(results, exclude_cname)
            hidden = cname_total - len(results)
            if hidden:
                log.info(f"[dim]--exclude-cname: hid {hidden} row(s) with an excluded CNAME alias; "
                         f"showing {len(results)}.[/dim]")

        if exclude_title:
            title_total = len(results)
            results = filter_excluded_title_results(
                results, exclude_title, titles or {})
            hidden = title_total - len(results)
            if hidden:
                log.info(f"[dim]--exclude-title: hid {hidden} row(s) with an excluded title; "
                         f"showing {len(results)}.[/dim]")

        # Row cap: applied last, after dedupe/sort and the other
        # display filters, so the rendered table, quiet output, and
        # saved files all show the same first N rows.
        hidden_by_max = 0
        if max_results is not None:
            results, hidden_by_max = cap_results(results, max_results)
            if hidden_by_max:
                log.info(f"[dim]--max-results: hid {hidden_by_max} row(s); "
                         f"showing {len(results)}.[/dim]")

        # Status breakdown: counted once here (after the display
        # filters, like the source counts below) so the text summary
        # line and the JSON stats block agree with the rendered table.
        status_counts = count_statuses(results)

        # Takeover hints are derived from the CNAME alias each row
        # already carries -- no extra requests, just a pattern match
        # against known dangling-service suffixes. Computed once here
        # so the table, summary, and saved files all agree.
        hints = [takeover_hint(r[4]) for r in results]
        # Titles were fetched during validation (one extra GET per live
        # row); rows without one simply show blank, exactly like the
        # Takeover column's opt-in behaviour.
        titles = titles or {}
        show_titles = any(titles.get(r[0]) for r in results)
        # Final URLs were recorded during validation when a probe's
        # redirect chain landed elsewhere; same opt-in rule as titles.
        final_urls = final_urls or {}
        show_final_urls = any(final_urls.get(r[0]) for r in results)
        # Redirect hop counts were recorded alongside the final URLs;
        # rows with no probe response (DNS-only) carry None in JSON.
        redirect_counts = redirect_counts or {}
        # Body hashes were recorded alongside the redirect counts;
        # rows with no probe response (DNS-only) or probed with HEAD
        # carry None in JSON.
        body_hashes = body_hashes or {}
        # Cert expiry days were recorded per HTTPS host when
        # --check-cert was used; rows with no HTTPS probe carry None
        # in JSON.
        cert_expires_days = cert_expires_days or {}

        if quiet:
            for sub, status, source, ips, alias in results:
                console.print(sub)
        else:
            table = Table(
                box=None,
                header_style="bold blue",
                border_style="dim",
                expand=False,
                pad_edge=False,
                show_header=True
            )
            table.add_column("Subdomain", style="white", no_wrap=True, min_width=30)
            table.add_column("Status", justify="center", min_width=10)
            table.add_column("Source", style="dim white", min_width=15)
            table.add_column("IP Addresses", style="dim green")
            table.add_column("CNAME", style="dim cyan")
            # The Takeover column only appears when at least one row
            # carries a hint, so clean scans keep the old narrow table.
            if any(hints):
                table.add_column("Takeover", style="bold yellow")
            # Same opt-in rule for the Title column: only when at least
            # one live host actually yielded a title.
            if show_titles:
                table.add_column("Title", style="dim white")
            # Same opt-in rule for the Final URL column: only when at
            # least one probe actually landed somewhere else.
            if show_final_urls:
                table.add_column("Final URL", style="dim cyan")

            for (sub, status, source, ips, alias), hint in zip(results, hints):
                # Colorize status
                status_styled = status
                if status == "200":
                    status_styled = f"[bold green]{status}[/bold green]"
                elif status.startswith("3"):
                    status_styled = f"[bold yellow]{status}[/bold yellow]"
                elif status == "No HTTP":
                    status_styled = "[dim]DNS[/dim]"
                elif status == "N/A":
                    status_styled = "[dim]N/A[/dim]"
                else:
                    status_styled = f"[bold red]{status}[/bold red]"

                row = [sub, status_styled, source, ips, alias or ""]
                if any(hints):
                    row.append(f"possible: {hint}" if hint else "")
                if show_titles:
                    row.append(titles.get(sub, ""))
                if show_final_urls:
                    row.append(final_urls.get(sub, ""))
                table.add_row(*row)

            console.print("\n[bold white]RESULTS[/bold white]")
            console.print(table)

            source_counts = {}
            for _, _, source, _, _ in results:
                source_counts[source] = source_counts.get(source, 0) + 1
            summary_items = [f"{s}: {c}" for s, c in source_counts.items()]

            console.print(f"\n[dim]Finished in {duration:.2f}s. Found {len(results)} active subdomains.[/dim]")
            phase_line = format_phase_timings(phase_timings)
            if phase_line:
                console.print(f"[dim]Phases: {phase_line}[/dim]")
            console.print(f"[dim]Sources: {', '.join(summary_items)}[/dim]")
            if passive_source_counts:
                console.print(f"[dim]Passive sources: "
                              f"{', '.join(f'{s}: {c}' for s, c in passive_source_counts.items())}[/dim]")
            console.print(f"[dim]Statuses: {', '.join(f'{s}: {c}' for s, c in status_counts.items())}[/dim]")
            if validator.wildcard_filtered:
                console.print(f"[dim]Filtered {validator.wildcard_filtered} wildcard false positive(s).[/dim]")
            if validator.dns_cache_hits:
                console.print(f"[dim]Reused {validator.dns_cache_hits} cached DNS result(s) across phases.[/dim]")
            if getattr(validator, "http_probe_retries", 0):
                console.print(f"[dim]Retried {validator.http_probe_retries} transient HTTP probe failure(s).[/dim]")
            takeover_count = sum(1 for h in hints if h)
            if takeover_count:
                console.print(f"[dim]Flagged {takeover_count} possible subdomain takeover(s) -- "
                              f"CNAME pattern match only, verify the hosted resource is gone before acting.[/dim]")
            title_count = sum(1 for r in results if titles.get(r[0]))
            if title_count:
                console.print(f"[dim]Recorded {title_count} page title(s).[/dim]")
            final_count = sum(1 for r in results if final_urls.get(r[0]))
            if final_count:
                console.print(f"[dim]Recorded {final_count} final URL(s) after redirect(s).[/dim]")
            cert_expiring_count = sum(
                1 for r in results
                if cert_expires_days.get(r[0]) is not None
                and cert_expires_days[r[0]] <= 30
            )
            if cert_expiring_count:
                console.print(f"[dim]{cert_expiring_count} cert(s) expiring within 30 days.[/dim]")

        # 5. Output to file
        if output:
            try:
                if output.endswith('.json'):
                    data = {
                        "results": [
                            {"subdomain": r[0], "status": r[1], "source": r[2],
                             "ips": r[3], "cname": r[4] or None,
                             "takeover": hint,
                             "title": titles.get(r[0]) or None,
                             "final_url": final_urls.get(r[0]) or None,
                             "redirects": redirect_counts.get(r[0]),
                             "body_hash": body_hashes.get(r[0]),
                             "cert_expires_days": cert_expires_days.get(r[0])}
                            for r, hint in zip(results, hints)
                        ],
                        "stats": {
                            "duration_seconds": round(duration, 2),
                            # Resumed hosts were removed from
                            # found_subdomains before validation, so
                            # they are added back here: the count is
                            # candidates this scan collected, not just
                            # the ones it re-validated.
                            "candidates_collected": len(found_subdomains) + resumed_count,
                            "validated": validated_count,
                            "resumed": resumed_count,
                            "status_breakdown": status_counts,
                            "passive_source_counts": dict(passive_source_counts or {}),
                            "wildcard_filtered": getattr(validator, "wildcard_filtered", 0),
                            "dns_cache_hits": getattr(validator, "dns_cache_hits", 0),
                            "phase_timings": dict(phase_timings or {}),
                            "sort_by": sort_by,
                            "max_results": max_results,
                            "hidden_by_max_results": hidden_by_max,
                            "max_candidates": max_candidates,
                            "hidden_by_max_candidates": hidden_by_max_candidates,
                        },
                    }
                    with open(output, 'w') as f:
                        json.dump(data, f, indent=4)
                elif output.endswith('.csv'):
                    with open(output, 'w', newline='') as f:
                        writer = csv.writer(f)
                        writer.writerow(["Subdomain", "Status", "Source", "IP Addresses", "CNAME", "Takeover", "Title", "Final URL"])
                        writer.writerows([(*r, hint or "", titles.get(r[0], ""), final_urls.get(r[0], "")) for r, hint in zip(results, hints)])
                else:
                    with open(output, 'w') as f:
                        for r, hint in zip(results, hints):
                            line = f"{r[0]} ({r[1]}) - {r[3]}"
                            if r[4]:
                                line += f" -> {r[4]}"
                            if hint:
                                line += f" [possible takeover: {hint}]"
                            if titles.get(r[0]):
                                line += f" | {titles[r[0]]}"
                            if final_urls.get(r[0]):
                                line += f" => {final_urls[r[0]]}"
                            f.write(line + "\n")
                log.info(f"Results saved to [bold underline]{output}[/bold underline]")
            except Exception as e:
                log.error(f"Error saving output: {e}")
    elif interrupted:
        console.print("\n[bold yellow][!] Scan interrupted by user.[/bold yellow]")
        if found_subdomains:
            console.print(f"[dim]{len(found_subdomains)} candidate(s) collected, "
                          f"none validated yet.[/dim]")
    else:
        log.warning("No active subdomains found after validation.")


@click.command(cls=RichHelpCommand, context_settings=dict(help_option_names=['-h', '--help']))
@click.version_option(version='0.1.0', prog_name='SubX')
@click.argument('domain')
@click.option('--wordlist', '-w', type=click.Path(), help='Path to custom wordlist, "-" to read candidates from stdin, or an https:// URL to fetch it (10 MiB cap).')
@click.option('--threads', '-t', default=10, help='Number of threads to use.')
@click.option('--timeout', type=click.FloatRange(min=0.1), default=5.0, show_default=True,
              help='DNS resolution timeout in seconds (applies to DNS lookups in all phases).')
@click.option('--http-timeout', type=click.FloatRange(min=0.1), default=3.0, show_default=True,
              help='Timeout in seconds for each HTTP/HTTPS probe request during validation.')
@click.option('--probe-path', default='/', show_default=True,
              help='URL path appended to every HTTP/HTTPS probe (e.g. "/healthz") instead of the root "/"; '
                   'the same path is used for title fetches (--titles) so the title comes from the probed page. '
                   'Cannot be combined with --no-http.')
@click.option('--dns-retries', type=click.IntRange(min=0), default=1, show_default=True,
              help='Retry attempts per DNS query after a timeout before a candidate is dropped.')
@click.option('--http-retries', type=click.IntRange(min=0), default=1, show_default=True,
              help='Retry attempts per HTTP/HTTPS probe after a transient connection error or timeout.')
@click.option('--delay', type=click.FloatRange(min=0), default=0.0, show_default=True,
              help='Pause in seconds between probes per worker thread, for stealthy scans against rate-limited targets (mirrors DurbX --delay).')
@click.option('--source-timeout', type=click.FloatRange(min=0.1), default=15.0, show_default=True,
              help='Timeout in seconds for each passive-source HTTP request.')
@click.option('--resolver', default=None,
              help='IP address of a custom DNS resolver (e.g. 1.1.1.1) instead of the system resolver.')
@click.option('--doh', default=None,
              help='DNS-over-HTTPS endpoint URL (e.g. https://dns.cloudflare.com/dns-query) instead of UDP DNS; cannot be combined with --resolver.')
@click.option('--no-aaaa', is_flag=True,
              help='Skip AAAA lookups entirely (for targets known to be v4-only, saving one DNS query per candidate); a v6-only name is then a miss, not a hit.')
@click.option('--dns-tcp', is_flag=True,
              help='Send DNS queries over TCP instead of UDP (for networks where UDP port 53 is filtered or truncated); a no-op with --doh, which already uses TCP.')
@click.option('--dns-port', type=click.IntRange(min=1, max=65535), default=53, show_default=True,
              help='DNS port to query the resolver on (for resolvers listening off the standard port 53, e.g. a local stub on 5353); a no-op with --doh, which uses the port in its URL.')
@click.option('--resume', default=None, type=click.Path(),
              help='Resume from a previous -o JSON output: skip re-validating hosts already recorded there.')
@click.option('--output', '-o', help='Path to output file (json, csv, or txt).')
@click.option('--no-passive', is_flag=True, help='Skip passive enumeration.')
@click.option('--only-source', multiple=True,
              help='Run only the named passive source(s) (crtsh, hackertarget, alienvault, urlscan; repeatable).')
@click.option('--no-brute', is_flag=True, help='Skip brute-force enumeration.')
@click.option('--exclude-sub', multiple=True,
              help='Glob pattern to skip brute-force candidates (e.g. "*.blog.*"); repeatable.')
@click.option('--no-http', is_flag=True, help='Skip HTTP/HTTPS status check.')
@click.option('--only-live', is_flag=True,
              help='Show only subdomains with a working HTTP service (hide DNS-only rows).')
@click.option('--exclude-status', default=None,
              help='Comma-separated HTTP status codes to hide from results (e.g. "403,404"); applied after dedupe.')
@click.option('--include-status', default=None,
              help='Comma-separated HTTP status codes to keep in results (e.g. "200,301"); rows with any other status, including DNS-only rows, are hidden; applied after dedupe; cannot be combined with --exclude-status.')
@click.option('--exclude-ip', default=None,
              help='Comma-separated IPs/CIDR ranges to hide from results (e.g. "203.0.113.0/24"); applied after dedupe.')
@click.option('--include-ip', default=None,
              help='Comma-separated IPs/CIDR ranges to keep in results (e.g. "203.0.113.0/24"); rows with no IP in any range, including DNS-only rows, are hidden; applied after dedupe; cannot be combined with --exclude-ip.')
@click.option('--exclude-cname', multiple=True,
              help='Glob pattern to hide results whose CNAME alias matches it (e.g. "*.cloudfront.net"); repeatable, applied after dedupe.')
@click.option('--exclude-title', multiple=True,
              help='Glob pattern to hide results whose recorded HTML title matches it (e.g. "*parked*"); repeatable, applied after dedupe; requires --titles.')
@click.option('--sort-by', type=click.Choice(list(SORT_BY_CHOICES)), default="name", show_default=True,
              help='Sort output rows by subdomain name, HTTP status, or first resolved IP (e.g. "--sort-by status" triages live hosts first; "--sort-by ip" groups hosts sharing an address).')
@click.option('--max-results', type=click.IntRange(min=1), default=None,
              help='Cap the rendered rows after dedupe/sort (e.g. "--max-results 50"); extra rows are hidden and the hidden count is logged and recorded in the JSON stats block, so huge scans stay readable.')
@click.option('--max-candidates', type=click.IntRange(min=1), default=None,
              help='Cap the candidate list to the first N in sorted order before validation (e.g. "--max-candidates 100"); the cap is applied after passive + brute-force merge, before --save-candidates and validation, so the dump file and the validation phase both see the reduced set; ideal for a quick smoke scan of a huge target. The hidden count is logged and recorded in the JSON stats block.')
@click.option('--no-wildcard-check', is_flag=True,
              help='Skip wildcard detection entirely (for targets already known to be non-wildcard).')
@click.option('--wildcard-ips', default=None,
              help='Comma-separated wildcard IPs to filter on (e.g. "203.0.113.7,198.51.100.42") instead of running the two random-subdomain detection probes; cannot be combined with --no-wildcard-check.')
@click.option('--no-follow-redirects', is_flag=True,
              help='Report the first response status instead of following redirects (a 301 stays a 301).')
@click.option('--head-only', is_flag=True,
              help='Use HEAD instead of GET for HTTP probes (lighter, no body downloaded) when only the status code matters; cannot be combined with --titles.')
@click.option('--user-agent', default=None,
              help='Custom User-Agent header for HTTP probes and title fetches (e.g. a browser agent) instead of the python-requests default.')
@click.option('--titles', 'fetch_titles', is_flag=True,
              help='Record the HTML <title> of each live host in a new results column (one extra GET per live row).')
@click.option('--input', 'input_file', default=None, type=click.Path(),
              help='Read candidate subdomains from a file (one per line) or stdin when the value is "-"; passive and brute-force phases are skipped, source label is "Input".')
@click.option('--save-candidates', default=None, type=click.Path(),
              help='Write the raw candidate list (one subdomain per line, sorted) to FILE after collection and before validation, so coverage can be debugged without re-running the scan.')
@click.option('--https-only', is_flag=True,
              help='Probe HTTPS only during HTTP validation (never fall back to plain HTTP); a host answering only on HTTP is reported "No HTTP". Cannot be combined with --no-http.')
@click.option('--check-cert', is_flag=True,
              help='Record days remaining until TLS certificate expiry for each HTTPS host (--check-cert); certs expiring within 30 days are flagged in the scan summary. Cannot be combined with --no-http.')
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose logging.')
@click.option('--quiet', '-q', is_flag=True, help='Suppress all output except results.')
def main(domain, wordlist, threads, timeout, http_timeout, dns_retries, http_retries, source_timeout, resolver, output, no_passive, no_brute, exclude_sub, no_http, only_live, verbose, quiet, exclude_status=None, exclude_ip=None, include_ip=None, no_wildcard_check=False, fetch_titles=False, doh=None, delay=0.0, resume=None, only_source=(), no_follow_redirects=False, user_agent=None, head_only=False, wildcard_ips=None, exclude_cname=(), exclude_title=(), include_status=None, dns_tcp=False, dns_port=53, max_results=None, sort_by="name", no_aaaa=False, input_file=None, https_only=False, check_cert=False, save_candidates=None, max_candidates=None, probe_path="/"):
    """SubX - Advanced Subdomain Finder."""
    log = setup_logging(verbose, quiet)

    if only_live and no_http:
        console.print("[bold red]--only-live requires the HTTP check; remove --no-http.[/bold red]")
        sys.exit(2)

    if fetch_titles and no_http:
        console.print("[bold red]--titles requires the HTTP check; remove --no-http.[/bold red]")
        sys.exit(2)

    if head_only and fetch_titles:
        console.print("[bold red]--head-only cannot be combined with --titles: HEAD responses carry no body to read a title from.[/bold red]")
        sys.exit(2)

    if https_only and no_http:
        console.print("[bold red]--https-only requires the HTTP check; remove --no-http.[/bold red]")
        sys.exit(2)

    if check_cert and no_http:
        console.print("[bold red]--check-cert requires the HTTP check; remove --no-http.[/bold red]")
        sys.exit(2)

    if probe_path != "/" and no_http:
        console.print("[bold red]--probe-path requires the HTTP check; remove --no-http.[/bold red]")
        sys.exit(2)

    if input_file and wordlist:
        console.print("[bold red]--input cannot be combined with --wordlist: pick one candidate source.[/bold red]")
        sys.exit(2)

    if exclude_status:
        try:
            exclude_status = parse_exclude_statuses(exclude_status)
        except ValueError as e:
            console.print(f"[bold red]Invalid --exclude-status:[/bold red] {e}")
            sys.exit(2)

    if include_status:
        # The include list and the exclude list pull in opposite
        # directions; combining them is a mistake, not a filter.
        if exclude_status:
            console.print("[bold red]--include-status cannot be combined with --exclude-status: "
                          "pick one status filter.[/bold red]")
            sys.exit(2)
        try:
            include_status = parse_include_statuses(include_status)
        except ValueError as e:
            console.print(f"[bold red]Invalid --include-status:[/bold red] {e}")
            sys.exit(2)

    if exclude_ip:
        try:
            exclude_ip = parse_exclude_ip_networks(exclude_ip)
        except ValueError as e:
            console.print(f"[bold red]Invalid --exclude-ip:[/bold red] {e}")
            sys.exit(2)

    if include_ip:
        # The include list and the exclude list pull in opposite
        # directions; combining them is a mistake, not a filter.
        if exclude_ip:
            console.print("[bold red]--include-ip cannot be combined with --exclude-ip: "
                          "pick one IP filter.[/bold red]")
            sys.exit(2)
        try:
            include_ip = parse_include_ip_networks(include_ip)
        except ValueError as e:
            console.print(f"[bold red]Invalid --include-ip:[/bold red] {e}")
            sys.exit(2)

    if wildcard_ips:
        # Supplied wildcard IPs replace the detection probes: the
        # operator already knows the wildcard answers (e.g. from a
        # previous scan), so two random-subdomain queries are saved
        # and the filter applies from the first candidate. Junk
        # fails fast here, before any network work.
        if no_wildcard_check:
            console.print("[bold red]--wildcard-ips cannot be combined with --no-wildcard-check: "
                          "supplying wildcard IPs already implies the check runs.[/bold red]")
            sys.exit(2)
        try:
            wildcard_ips = parse_wildcard_ips(wildcard_ips)
        except ValueError as e:
            console.print(f"[bold red]Invalid --wildcard-ips:[/bold red] {e}")
            sys.exit(2)

    if exclude_cname:
        # Compiled up front like --exclude-status/--exclude-ip so a
        # bad glob fails fast with exit 2, before any network work.
        try:
            exclude_cname = parse_exclude_patterns(exclude_cname,
                                                   name="exclude-cname")
        except ValueError as e:
            console.print(f"[bold red]Invalid --exclude-cname:[/bold red] {e}")
            sys.exit(2)

    if exclude_title:
        # Titles only exist when --titles records them; filtering on
        # them without that flag would silently hide nothing (every
        # row is title-less), so the combination fails fast instead.
        if not fetch_titles:
            console.print("[bold red]--exclude-title requires --titles: "
                          "titles are only recorded when --titles is on.[/bold red]")
            sys.exit(2)
        try:
            exclude_title = parse_exclude_patterns(exclude_title,
                                                   name="exclude-title")
        except ValueError as e:
            console.print(f"[bold red]Invalid --exclude-title:[/bold red] {e}")
            sys.exit(2)

    # Normalize the target up front: internationalized names become
    # punycode (stdlib only, no extra dependency) so every downstream
    # DNS query, passive-source URL, and result row uses the ASCII form.
    original_domain = domain
    try:
        domain = to_ascii_domain(domain)
    except ValueError as e:
        console.print(f"[bold red]Invalid target domain:[/bold red] {e}")
        sys.exit(2)
    if domain != original_domain.lower():
        log.info(f"[bold blue]i[/bold blue] IDN target converted to punycode: [white]{domain}[/white]")

    # --resume loads up front so a bad file fails fast, before any
    # network work; the skip itself is applied after the candidate
    # set is collected (brute-force words first, then the validation
    # phase), and the prior rows are merged back into the results.
    resumed_rows = []
    resumed_titles = {}
    resumed_final_urls = {}
    resumed_redirect_counts = {}
    resumed_body_hashes = {}
    resumed_cert_expires_days = {}
    resumed_subs = set()
    if resume:
        try:
            (resumed_rows, resumed_titles, resumed_final_urls,
             resumed_redirect_counts,
             resumed_body_hashes,
             resumed_cert_expires_days) = load_resumed_results(resume)
        except (OSError, ValueError) as e:
            console.print(f"[bold red]Invalid --resume file:[/bold red] {e}")
            sys.exit(2)
        resumed_subs = {normalize_subdomain(r[0]) for r in resumed_rows}

    if not quiet:
        console.print(LOGO)
        console.print()
        console.print(f"[dim]Target:[/dim] [bold white]{domain}[/bold white] [dim]|[/dim] [dim]Threads:[/dim] [white]{threads}[/white] [dim]|[/dim] [dim]HTTP:[/dim] [white]{'enabled' if not no_http else 'disabled'}[/white]\n")

    # --input FILE: load candidates up front so a missing/unreadable
    # file fails fast with exit 2 before any network work. The domain
    # check (every candidate must be a subdomain of the target) is
    # applied here too, so a stray line in the input file surfaces
    # immediately rather than causing a confusing DNS miss at scan time.
    # Loading before the try block keeps the fail-fast path clean of
    # the KeyboardInterrupt / phase-timing machinery.
    input_candidates = None
    if input_file is not None:
        try:
            if input_file == "-":
                raw = load_input_lines(sys.stdin)
            else:
                raw = load_input_subdomains(input_file)
        except OSError as e:
            console.print(f"[bold red]Invalid --input:[/bold red] {e}")
            sys.exit(2)
        if not raw:
            console.print("[bold red]Invalid --input:[/bold red] no candidates found in input")
            sys.exit(2)
        # Validate that every candidate is a proper subdomain of the
        # target: it must end with ".<domain>" (not equal the bare
        # domain), so junk lines fail fast instead of silently resolving
        # to unrelated addresses or wasting probes on the apex.
        # The punycode-normalised form is collected as we go, so the
        # conversion is not repeated below.
        suffix = "." + domain
        input_candidates = []
        for sub in raw:
            try:
                norm_sub = to_ascii_domain(sub)
            except ValueError as e:
                console.print(f"[bold red]Invalid --input:[/bold red] {sub!r} is not a valid domain: {e}")
                sys.exit(2)
            if norm_sub == domain or not norm_sub.endswith(suffix):
                console.print(
                    f"[bold red]Invalid --input:[/bold red] "
                    f"{sub!r} is not a subdomain of {domain}")
                sys.exit(2)
            input_candidates.append(norm_sub)
    
    start_time = time.time()

    # Per-phase timings: how long passive enumeration, brute-force,
    # and validation each took, so a slow scan shows where the time
    # went. Phases that are skipped (--no-passive / --no-brute) are
    # never added, so they stay out of the summary. ``current_phase``
    # tracks the phase in flight so a KeyboardInterrupt can still
    # close it with the time spent before the interrupt.
    phase_timings = {}
    current_phase = None
    current_phase_start = None

    # --only-source names are validated up front so a typo fails fast
    # with exit 2 before any network work, exactly like the other
    # parse helpers above. The Enumerator normalizes them again
    # (idempotent), so the CLI passes the raw names through.
    if only_source:
        try:
            only_sources = [Enumerator.normalize_source_name(s)
                            for s in only_source]
        except ValueError as e:
            console.print(f"[bold red]Invalid --only-source:[/bold red] {e}")
            sys.exit(2)
    else:
        only_sources = None

    enumerator = Enumerator(domain, source_timeout=source_timeout,
                            only_sources=only_sources)
    # Inject logger into enumerator for verbose feedback
    enumerator.log = log
    
    try:
        validator = Validator(dns_timeout=timeout, http_timeout=http_timeout,
                              dns_retries=dns_retries, resolver_ip=resolver,
                              http_retries=http_retries, doh_url=doh,
                              delay=delay,
                              follow_redirects=not no_follow_redirects,
                              user_agent=user_agent,
                              head_only=head_only,
                              dns_tcp=dns_tcp,
                              dns_port=dns_port,
                              no_aaaa=no_aaaa,
                              wildcard_ips=wildcard_ips,
                              https_only=https_only,
                              check_cert=check_cert,
                              probe_path=probe_path)
    except ValueError as e:
        console.print(f"[bold red]Invalid option:[/bold red] {e}")
        sys.exit(2)
    if no_follow_redirects:
        log.info("[bold blue]i[/bold blue] Redirect following disabled (--no-follow-redirects): "
                 "probes report the first response status")
    if head_only:
        log.info("[bold blue]i[/bold blue] HTTP probes use HEAD instead of GET (--head-only): "
                 "no response body is downloaded")
    if dns_tcp:
        log.info("[bold blue]i[/bold blue] DNS queries go over TCP instead of UDP (--dns-tcp)")
    if no_aaaa:
        log.info("[bold blue]i[/bold blue] AAAA lookups skipped (--no-aaaa): "
                 "v6-only names are treated as misses")
    if dns_port != 53:
        log.info(f"[bold blue]i[/bold blue] DNS queries go to port {dns_port} instead of 53 (--dns-port)")
    if https_only:
        log.info("[bold blue]i[/bold blue] HTTPS-only probing (--https-only): "
                 "HTTP fallback disabled; hosts answering only on plain HTTP are reported 'No HTTP'")
    found_subdomains = {}  # subdomain -> source
    # hidden_by_max_candidates tracks how many candidates the
    # --max-candidates cap removed (initialized here so the
    # KeyboardInterrupt path can safely pass it to render_results even
    # when the interrupt happened before the cap code ran inside the try).
    hidden_by_max_candidates = 0
    # Validated rows, kept outside the try so a KeyboardInterrupt
    # still renders and saves what was found before the interrupt.
    results = []
    # Titles recorded for live hosts (--titles), keyed by subdomain.
    # Kept outside the try alongside `results` so an interrupt still
    # renders and saves the titles collected before it.
    titles = {}
    # Rows carried over from a --resume file. Kept outside the try so
    # the interrupt path can merge them too (an interrupt before the
    # resume-apply step leaves this empty, which is a safe no-op).
    resumed_applied = []
    # Final URLs after redirects, keyed by subdomain: seeded from a
    # --resume file for resumed rows, then updated from the validator
    # after this run's validation phase (fresh values win).
    final_urls = {}
    # Redirect hop counts, keyed by subdomain: same seeding and
    # fresh-wins merge as final_urls, so a resumed row keeps its
    # recorded hop count in the JSON output.
    redirect_counts = {}
    # Body hashes, keyed by subdomain: same seeding and fresh-wins
    # merge as redirect_counts, so a resumed row keeps its recorded
    # body hash in the JSON output.
    body_hashes = {}
    # Days remaining until TLS certificate expiry, keyed by subdomain:
    # same seeding and fresh-wins merge as body_hashes, so a resumed
    # row keeps its recorded cert days in the JSON output.
    cert_expires_days = {}

    try:
        # 0. Wildcard Detection
        if wildcard_ips:
            # Known wildcard IPs were supplied on the command line:
            # the filter is already in place on the validator (passed
            # at construction), so the two detection probes are
            # skipped entirely.
            log.info(f"[bold blue]i[/bold blue] Using supplied wildcard IPs: "
                     f"[dim]{', '.join(sorted(wildcard_ips))}[/dim] "
                     f"(detection probes skipped)")
        elif no_wildcard_check:
            # Targets already known to be non-wildcard skip both probe
            # queries; validator.wildcard_ips stays empty, so the
            # validation-phase filter lets everything through.
            wildcard_ips = set()
            log.info("[bold blue]i[/bold blue] Wildcard check skipped (--no-wildcard-check)")
        else:
            if not quiet:
                with console.status("[dim]Checking wildcard...[/dim]"):
                    wildcard_ips = validator.detect_wildcard(domain)
            else:
                wildcard_ips = validator.detect_wildcard(domain)

            if wildcard_ips:
                log.warning(f"[bold yellow]![/bold yellow] Wildcard detected: [dim]{', '.join(wildcard_ips)}[/dim]")
                validator.wildcard_ips = wildcard_ips
            else:
                log.info("[bold blue]i[/bold blue] No wildcard detected")

        # --input FILE: skip passive and brute-force phases entirely and
        # seed found_subdomains directly from the loaded candidates.
        # The candidates were already validated (domain suffix check,
        # punycode normalised) before the try block, so they are safe
        # to use here without further checks. Passive and brute-force
        # are both suppressed: the operator supplied the full candidate
        # set, so running the other phases would add noise the operator
        # has already chosen not to include.
        if input_candidates is not None:
            for sub in input_candidates:
                found_subdomains[sub] = "Input"
            log.info(
                f"[bold blue]i[/bold blue] Loaded [white]{len(input_candidates)}[/white] "
                f"candidate(s) from --input; passive and brute-force phases skipped")

        # 1. Passive Enumeration
        if not no_passive and not input_file:
            log.info(f"[bold blue]i[/bold blue] Querying passive sources...")
            if only_sources:
                names = ", ".join(Enumerator.SOURCES[k][0]
                                  for k in only_sources)
                log.info(f"[bold blue]i[/bold blue] Only-source filter: querying {names} only")
            current_phase, current_phase_start = "passive", time.monotonic()
            passive_subs = enumerator.passive_enumerate()
            phase_timings["passive"] = round(
                time.monotonic() - current_phase_start, 2)
            current_phase = None
            for sub in passive_subs:
                found_subdomains[sub] = "Passive"
            log.info(f"[bold green]✓[/bold green] Found [white]{len(passive_subs)}[/white] candidates via passive sources")
            failures = getattr(enumerator, "source_failures", {})
            if failures:
                names = ", ".join(sorted(failures))
                log.info(f"[dim]Passive source failures: {len(failures)} ({names}) -- retried once, still failing.[/dim]")

        # 2. Brute Force Enumeration
        if not no_brute and not input_file:
            # Timed as a whole phase: wordlist load, case-dedupe,
            # passive/resume/exclude skips, and the probe run.
            current_phase, current_phase_start = "brute-force", time.monotonic()
            path = wordlist if wordlist else get_default_wordlist()
            try:
                if wordlist == "-":
                    # Piped candidates (e.g. `assetfinder ... | subx
                    # example.com -w -`): read from stdin instead of a
                    # file. Normalization matches load_wordlist, so a
                    # piped list behaves like the same words in a file.
                    words = load_words_from_lines(sys.stdin)
                elif is_remote_wordlist(wordlist):
                    # Remote list (e.g. `-w
                    # https://example.com/wordlist.txt`): fetched over
                    # HTTP(S) with a 10 MiB cap. A failed fetch fails
                    # fast with exit 2 -- scanning with an empty or
                    # half-downloaded list would silently miss
                    # candidates, unlike a missing local file, which
                    # only ever meant "no custom list".
                    words = load_wordlist_from_url(wordlist)
                else:
                    words = load_wordlist(path)
            except ValueError as e:
                console.print(f"[bold red]Invalid --wordlist:[/bold red] {e}")
                sys.exit(2)
            except Exception as e:
                log.error(f"[bold red]✗[/bold red] Error reading wordlist: {e}")
                words = []

            # DNS is case-insensitive, so case-variant duplicates in the
            # wordlist (e.g. "Admin" and "admin") would waste queries.
            words, dupes = dedupe_case_variants(words)
            if dupes:
                log.info(f"[dim]Skipped {dupes} case-variant duplicate(s) in wordlist[/dim]")

            if resumed_subs:
                # Words already validated in the earlier scan need no
                # brute-force probe either: their rows come back from
                # the resume file in the validation phase.
                before = len(words)
                words = [w for w in words
                         if normalize_subdomain(f"{w}.{domain}") not in resumed_subs]
                skipped = before - len(words)
                if skipped:
                    log.info(f"[dim]Skipped {skipped} brute-force candidate(s) already recorded in --resume file[/dim]")

            if exclude_sub:
                try:
                    exclude_patterns = parse_exclude_patterns(exclude_sub)
                except ValueError as e:
                    log.error(f"[bold red]✗[/bold red] Invalid --exclude-sub pattern: {e}")
                    sys.exit(2)
                before = len(words)
                words = [w for w in words
                         if not excluded_subdomain(f"{w}.{domain}", exclude_patterns)]
                skipped = before - len(words)
                if skipped:
                    log.info(f"[dim]Skipped {skipped} brute-force candidate(s) matching --exclude-sub[/dim]")

            if found_subdomains:
                # Words already found passively need no brute-force
                # probe: the validation phase validates each candidate
                # exactly once anyway. Skipping them here saves a DNS
                # lookup plus an HTTP probe per word on large
                # wordlists. Their source is upgraded to "Both" (not
                # left as "Passive") so the results still record that
                # the wordlist contained them -- only the redundant
                # probe is skipped, not the information.
                words, passive_skipped = skip_passive_hits(
                    words, found_subdomains, domain)
                if passive_skipped:
                    passive_index = {
                        sub.strip().rstrip(".").lower(): sub
                        for sub in found_subdomains
                    }
                    for word in passive_skipped:
                        key = passive_index.get(f"{word.strip().lower()}.{domain}")
                        if key is not None:
                            found_subdomains[key] = "Both"
                    log.info(f"[dim]Skipped {len(passive_skipped)} brute-force candidate(s) already found via passive sources[/dim]")

            if words:
                log.info(f"[bold blue]i[/bold blue] Brute-forcing with [white]{len(words)}[/white] words...")
                
                def check_sub(word):
                    sub = f"{word}.{domain}"
                    return sub, validator.validate(sub, check_http=not no_http)

                if not quiet:
                    with Progress(
                        TextColumn("  [dim]•[/dim] [progress.description]{task.description}"),
                        BarColumn(bar_width=40, pulse_style="blue"),
                        MofNCompleteColumn(),
                        TimeElapsedColumn(),
                        console=console,
                    ) as progress:
                        task = progress.add_task("[dim]Running brute-force...[/dim]", total=len(words))
                        with ThreadPoolExecutor(max_workers=threads) as executor:
                            futures = {executor.submit(check_sub, word): word for word in words}
                            for future in as_completed(futures):
                                sub, result = future.result()
                                if result:
                                    if sub in found_subdomains:
                                        found_subdomains[sub] = "Both"
                                    else:
                                        found_subdomains[sub] = "Brute"
                                    ips, status, alias = result
                                    results.append((sub, str(status),
                                                    found_subdomains[sub],
                                                    ", ".join(ips),
                                                    alias or ""))
                                progress.update(task, advance=1)
                else:
                    with ThreadPoolExecutor(max_workers=threads) as executor:
                        futures = {executor.submit(check_sub, word): word for word in words}
                        for future in as_completed(futures):
                            sub, result = future.result()
                            if result:
                                if sub in found_subdomains:
                                    found_subdomains[sub] = "Both"
                                else:
                                    found_subdomains[sub] = "Brute"
                                ips, status, alias = result
                                results.append((sub, str(status),
                                                found_subdomains[sub],
                                                ", ".join(ips),
                                                alias or ""))
            if current_phase == "brute-force":
                phase_timings["brute-force"] = round(
                    time.monotonic() - current_phase_start, 2)
                current_phase = None

        log.info(f"[bold green]✓[/bold green] Total unique subdomains: [bold white]{len(found_subdomains)}[/bold white]")

        # Candidate cap: applied immediately after enumeration so the
        # --save-candidates dump and the validation phase both see the
        # reduced set. The cap keeps the first N names in sorted
        # (lexicographic) order and logs how many were hidden, so a
        # quick smoke scan of a huge target is easy to invoke without
        # touching the wordlist.
        hidden_by_max_candidates = 0
        if max_candidates is not None:
            found_subdomains, hidden_by_max_candidates = cap_candidates(
                found_subdomains, max_candidates)
            if hidden_by_max_candidates:
                log.info(
                    f"[dim]--max-candidates: kept first {max_candidates} of "
                    f"{max_candidates + hidden_by_max_candidates} candidate(s); "
                    f"hid {hidden_by_max_candidates}.[/dim]")

        if save_candidates:
            # Written before --resume and validation, so the file
            # holds the raw collected coverage (passive + brute-force
            # + --input) even if the scan is interrupted during
            # validation. A bad path fails loudly here instead of
            # silently skipping the dump after a full collection run.
            try:
                saved = write_candidates_file(save_candidates, found_subdomains)
            except OSError as e:
                console.print(f"[bold red]Error saving candidates:[/bold red] {e}")
                sys.exit(2)
            log.info(f"[bold green]✓[/bold green] Saved {saved} candidate(s) to [bold white]{save_candidates}[/bold white]")

        # --resume: hosts already validated in the earlier scan are not
        # re-probed. They leave the candidate set here and their prior
        # rows are merged back into the results after the validation
        # phase, so the output still lists every host. Prior titles
        # are seeded too, so the Title column keeps working for them.
        # Resume entries that are not candidates in this scan (a
        # different wordlist, a passive source that no longer lists
        # them) are ignored -- only this scan's candidates resume.
        if resumed_subs:
            candidates = {normalize_subdomain(s) for s in found_subdomains}
            resumed_applied = [r for r in resumed_rows
                               if normalize_subdomain(r[0]) in candidates]
            for sub in [s for s in found_subdomains
                        if normalize_subdomain(s) in resumed_subs]:
                del found_subdomains[sub]
            for row in resumed_applied:
                title = resumed_titles.get(normalize_subdomain(row[0]))
                if title:
                    titles[normalize_subdomain(row[0])] = title
                final_url = resumed_final_urls.get(normalize_subdomain(row[0]))
                if final_url:
                    final_urls[normalize_subdomain(row[0])] = final_url
                redirects = resumed_redirect_counts.get(
                    normalize_subdomain(row[0]))
                if redirects is not None:
                    redirect_counts[normalize_subdomain(row[0])] = redirects
                body_hash = resumed_body_hashes.get(
                    normalize_subdomain(row[0]))
                if body_hash:
                    body_hashes[normalize_subdomain(row[0])] = body_hash
                cert_days = resumed_cert_expires_days.get(
                    normalize_subdomain(row[0]))
                if cert_days is not None:
                    cert_expires_days[normalize_subdomain(row[0])] = cert_days
            if resumed_applied:
                log.info(f"[bold blue]i[/bold blue] Resumed {len(resumed_applied)} previously validated subdomain(s) from [white]{resume}[/white]; skipping re-validation")

        if not found_subdomains and not resumed_applied:
            log.warning("[bold yellow]![/bold yellow] No candidates found")
            return

        # 3. Validation
        current_phase, current_phase_start = "validation", time.monotonic()
        log.info(f"[bold blue]i[/bold blue] Validating candidates...")
        results = []
        
        def validate_task(sub_source):
            sub, source = sub_source
            val = validator.validate(sub, check_http=not no_http)
            if val:
                ips, status, alias = val
                # Titles are fetched only for live hosts: one extra
                # GET per live row, and a blank title on any failure
                # (fetch_title never raises for HTTP/DNS trouble).
                if fetch_titles and is_live_status(status):
                    titles[sub] = validator.fetch_title(sub)
                return (sub, str(status), source, ", ".join(ips), alias or "")
            return None

        if not quiet:
            with Progress(
                TextColumn("  [dim]•[/dim] [progress.description]{task.description}"),
                BarColumn(bar_width=40, pulse_style="green"),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                task = progress.add_task("[dim]Verifying...[/dim]", total=len(found_subdomains))
                with ThreadPoolExecutor(max_workers=threads) as executor:
                    futures = [executor.submit(validate_task, item) for item in found_subdomains.items()]
                    for future in as_completed(futures):
                        res = future.result()
                        if res:
                            results.append(res)
                        progress.update(task, advance=1)
        else:
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = [executor.submit(validate_task, item) for item in found_subdomains.items()]
                for future in as_completed(futures):
                    res = future.result()
                    if res:
                        results.append(res)

        phase_timings["validation"] = round(
            time.monotonic() - current_phase_start, 2)
        current_phase = None

        # 4. Results Display
        # Resumed rows join the fresh results here: render_results
        # dedupes/sorts the combined list, so the output lists every
        # host (old and new) exactly once. Fresh final URLs win over
        # resumed ones: this run's probe is the newer truth.
        results.extend(resumed_applied)
        final_urls.update(getattr(validator, "final_urls", {}) or {})
        redirect_counts.update(
            getattr(validator, "redirect_counts", {}) or {})
        body_hashes.update(
            getattr(validator, "body_hashes", {}) or {})
        cert_expires_days.update(
            getattr(validator, "cert_expires_days", {}) or {})
        render_results(console, log, results, found_subdomains, validator,
                       output, only_live, quiet, start_time,
                       exclude_status=exclude_status, exclude_ip=exclude_ip,
                       include_ip=include_ip,
                       titles=titles, resumed_count=len(resumed_applied),
                       final_urls=final_urls,
                       redirect_counts=redirect_counts,
                       body_hashes=body_hashes,
                       cert_expires_days=cert_expires_days,
                       exclude_cname=exclude_cname,
                       exclude_title=exclude_title,
                       include_status=include_status,
                       max_results=max_results,
                       phase_timings=phase_timings,
                       sort_by=sort_by,
                       passive_source_counts=getattr(
                           enumerator, "source_counts", {}),
                       max_candidates=max_candidates,
                       hidden_by_max_candidates=hidden_by_max_candidates)

    except KeyboardInterrupt:
        # A phase interrupted mid-flight still gets its time
        # recorded: the summary shows how long it ran before the
        # interrupt, not a missing entry.
        if current_phase is not None and current_phase not in phase_timings:
            phase_timings[current_phase] = round(
                time.monotonic() - current_phase_start, 2)
        # Same merge as the normal path: the output keeps the resumed
        # rows alongside whatever this run validated before the
        # interrupt.
        results.extend(resumed_applied)
        final_urls.update(getattr(validator, "final_urls", {}) or {})
        redirect_counts.update(
            getattr(validator, "redirect_counts", {}) or {})
        body_hashes.update(
            getattr(validator, "body_hashes", {}) or {})
        cert_expires_days.update(
            getattr(validator, "cert_expires_days", {}) or {})
        render_results(console, log, results, found_subdomains, validator,
                       output, only_live, quiet, start_time, interrupted=True,
                       exclude_status=exclude_status, exclude_ip=exclude_ip,
                       include_ip=include_ip,
                       titles=titles, resumed_count=len(resumed_applied),
                       final_urls=final_urls,
                       redirect_counts=redirect_counts,
                       body_hashes=body_hashes,
                       cert_expires_days=cert_expires_days,
                       exclude_cname=exclude_cname,
                       exclude_title=exclude_title,
                       include_status=include_status,
                       max_results=max_results,
                       phase_timings=phase_timings,
                       sort_by=sort_by,
                       passive_source_counts=getattr(
                           enumerator, "source_counts", {}),
                       max_candidates=max_candidates,
                       hidden_by_max_candidates=hidden_by_max_candidates)
        sys.exit(130)


if __name__ == '__main__':
    main()
