"""Click CLI, auth handling, and argument parsing for TrustCrawler."""

from __future__ import annotations

import sys

import click
from rich.console import Console

from trustcrawler.analyser.classifier import classify_all
from trustcrawler.analyser.paths import analyse_all_paths
from trustcrawler.collector.adcs import enumerate_cert_templates
from trustcrawler.collector.foreignprincipals import enumerate_foreign_principals
from trustcrawler.collector.shared_accounts import enumerate_shared_accounts
from trustcrawler.collector.spns import enumerate_spns
from trustcrawler.collector.trusts import enumerate_trusts
from trustcrawler.analyser.models import TrustCategory
from trustcrawler.connection import AuthConfig, LDAPConnection, connect_to_target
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
@click.option("--brief", is_flag=True, help="Compact output — skip full command blocks")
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
    brief: bool,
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

        # Filter trusts for collectors if --trust specified
        collector_trusts = trusts
        if focus_trust:
            collector_trusts = [
                t for t in trusts
                if t.target_domain.upper() == focus_trust.upper()
            ]
            if not collector_trusts:
                output.print_error(f"Trust to {focus_trust} not found.")
                output.print_info("Available trusts:")
                for t in trusts:
                    output.print_info(f"  - {t.target_domain}")
                return

        # Phase 3: Connect to target DCs and run collectors
        output.print_section("Running Collectors")

        target_conns: dict[str, LDAPConnection | None] = {}

        for trust in collector_trusts:
            if not trust.can_we_access_target:
                output.print_info(
                    f"Skipping {trust.target_domain} (inbound only — cannot query)"
                )
                # Mark collectors as "ran but N/A" so paths downgrade correctly
                trust.foreign_principals = []
                trust.spn_targets = []
                trust.cert_templates = []
                continue

            # For intra-forest trusts, the source DC has most data
            is_intra_forest = trust.category in (
                TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT
            )

            # Try to connect to the target DC for cross-domain queries
            target_conn = None
            if not is_intra_forest:
                output.print_info(
                    f"Resolving DC for {trust.target_domain}..."
                )
                target_conn = connect_to_target(auth, trust.target_domain)
                if target_conn:
                    output.print_info(
                        f"Connected to {trust.target_domain} "
                        f"({target_conn.auth.dc_ip})"
                    )
                else:
                    output.print_info(
                        f"Could not reach {trust.target_domain} DC — "
                        f"falling back to source domain queries"
                    )

            target_conns[trust.target_domain] = target_conn

            # Foreign principals
            if not no_foreign:
                fps = enumerate_foreign_principals(
                    ldap_conn, trust, target_conn=target_conn,
                )
                trust.foreign_principals = fps
                label = f"Foreign principals ({trust.target_domain})"
                if target_conn:
                    label += " [queried target]"
                output.print_collector_status(label, len(fps))

            # SPNs — per trust, query the target domain
            if not no_spns:
                spns = enumerate_spns(
                    ldap_conn,
                    target_domain=trust.target_domain,
                    target_conn=target_conn,
                )
                trust.spn_targets = spns
                label = f"SPN targets ({trust.target_domain})"
                if target_conn:
                    label += " [queried target]"
                output.print_collector_status(label, len(spns))

            # ADCS — for intra-forest, source DC has the Configuration partition
            # For cross-forest, need target connection (source templates ≠ target's)
            if not no_adcs:
                if not is_intra_forest and not target_conn:
                    # Cross-forest without target access — can't enumerate their templates
                    trust.cert_templates = []
                    output.print_info(
                        f"ADCS templates ({trust.target_domain}): "
                        f"skipped (no target DC connection)"
                    )
                else:
                    templates = enumerate_cert_templates(
                        ldap_conn, target_conn=target_conn,
                    )
                    trust.cert_templates = templates
                    label = f"ADCS templates ({trust.target_domain})"
                    if target_conn:
                        label += " [queried target]"
                    output.print_collector_status(label, len(templates))

            # Shared accounts (password reuse detection)
            if target_conn:
                shared = enumerate_shared_accounts(
                    ldap_conn, domain, trust.target_domain,
                    target_conn=target_conn,
                )
                trust.shared_accounts = shared
                output.print_collector_status(
                    f"Shared accounts ({trust.target_domain})",
                    len(shared),
                )
            else:
                trust.shared_accounts = []

        # Phase 4: Analyse attack paths
        output.print_info("Analysing attack paths...")
        analyse_all_paths(collector_trusts)

        # Clean up target connections
        for tc in target_conns.values():
            if tc:
                tc.close()

        # Phase 5: Output results
        output.print_results(
            source_domain=domain,
            trusts=trusts,
            toolset=toolset,
            focus_trust=focus_trust,
            brief=brief,
        )

    except Exception as e:
        output.print_error(f"Enumeration failed: {e}")
        raise
    finally:
        ldap_conn.close()


if __name__ == "__main__":
    main()
