"""Click CLI, auth handling, and argument parsing for TrustCrawler."""

from __future__ import annotations

import sys

import click
from rich.console import Console

from trustcrawler.analyser.classifier import classify_all
from trustcrawler.analyser.paths import analyse_all_paths
from trustcrawler.collector.adcs import enumerate_cert_templates
from trustcrawler.collector.foreignprincipals import enumerate_foreign_principals
from trustcrawler.collector.spns import enumerate_spns
from trustcrawler.collector.trusts import enumerate_trusts
from trustcrawler.connection import AuthConfig, LDAPConnection
from trustcrawler.output.console import TrustCrawlerOutput


@click.command()
@click.option("-d", "--domain", required=True, help="Target domain (e.g. corp.local)")
@click.option("-u", "--username", default=None, help="Username for authentication")
@click.option("-p", "--password", default=None, help="Password for authentication")
@click.option("-H", "--hashes", default=None, help="NTLM hash (LM:NT or :NT format)")
@click.option("-k", "--kerberos", is_flag=True, help="Use Kerberos auth (KRB5CCNAME)")
@click.option("--dc", required=True, help="Domain controller IP address")
@click.option("--ldaps", is_flag=True, help="Use LDAPS (port 636)")
@click.option(
    "--toolset",
    type=click.Choice(["linux", "windows", "all"]),
    default="all",
    help="Command toolset to generate (default: all)",
)
@click.option("--trust", "focus_trust", default=None, help="Focus on a specific trust")
@click.option("--no-adcs", is_flag=True, help="Skip ADCS template enumeration")
@click.option("--no-spns", is_flag=True, help="Skip SPN enumeration")
@click.option("--no-foreign", is_flag=True, help="Skip foreign principal enumeration")
def main(
    domain: str,
    username: str | None,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    dc: str,
    ldaps: bool,
    toolset: str,
    focus_trust: str | None,
    no_adcs: bool,
    no_spns: bool,
    no_foreign: bool,
):
    """TrustCrawler - AD trust enumeration and abuse path analysis.

    Enumerates Active Directory trust relationships, analyses them for
    exploitable configurations, and generates attack commands.
    """
    console = Console()
    output = TrustCrawlerOutput(console)
    output.print_banner(domain)

    # Validate auth options
    if not kerberos and not username:
        output.print_error("Must provide -u/--username or -k/--kerberos")
        sys.exit(1)

    if not kerberos and not password and not hashes:
        output.print_error("Must provide -p/--password, -H/--hashes, or -k/--kerberos")
        sys.exit(1)

    # Parse hash
    nthash = None
    if hashes:
        if ":" in hashes:
            nthash = hashes.split(":")[-1]
        else:
            nthash = hashes

    auth = AuthConfig(
        domain=domain,
        username=username or "",
        dc_ip=dc,
        password=password,
        nthash=nthash,
        use_kerberos=kerberos,
        use_ldaps=ldaps,
    )

    # Connect and enumerate
    ldap_conn = LDAPConnection(auth)

    try:
        output.print_info(f"Connecting to {dc} ({domain})...")
        ldap_conn.connect()
        output.print_info("Connected successfully.")
    except Exception as e:
        output.print_error(f"Failed to connect: {e}")
        sys.exit(1)

    try:
        # Phase 1: Enumerate trusts
        output.print_info("Enumerating trust relationships...")
        trusts = enumerate_trusts(ldap_conn, domain)
        output.print_info(f"Found {len(trusts)} trust(s).")

        if not trusts:
            output.print_no_trusts(domain)
            return

        # Phase 1b: Get our domain SID for reference
        our_sid = ldap_conn.get_domain_sid()
        if our_sid:
            output.print_info(f"Source domain SID: {our_sid}")

        # Phase 2: Classify trusts
        output.print_info("Classifying trust types...")
        classify_all(trusts)

        # Phase 3: Advanced collectors
        output.print_section("Running Collectors")

        if not no_foreign:
            for trust in trusts:
                fps = enumerate_foreign_principals(ldap_conn, trust)
                trust.foreign_principals = fps
                output.print_collector_status(
                    f"Foreign principals ({trust.target_domain})", len(fps)
                )

        if not no_adcs:
            templates = enumerate_cert_templates(ldap_conn)
            output.print_collector_status("ADCS templates", len(templates))
            # Attach templates to all trusts (they're forest-wide)
            for trust in trusts:
                trust.cert_templates = templates

        if not no_spns:
            spn_targets = enumerate_spns(ldap_conn)
            output.print_collector_status("SPN targets", len(spn_targets))
            for trust in trusts:
                trust.spn_targets = spn_targets

        # Phase 4: Analyse attack paths
        output.print_info("Analysing attack paths...")
        analyse_all_paths(trusts)

        # Phase 5: Output results
        output.print_results(
            source_domain=domain,
            trusts=trusts,
            toolset=toolset,
            focus_trust=focus_trust,
        )

    except Exception as e:
        output.print_error(f"Enumeration failed: {e}")
        raise
    finally:
        ldap_conn.close()


if __name__ == "__main__":
    main()
