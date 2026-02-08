"""Detect matching sAMAccountNames across trust boundaries for password reuse attacks."""

from __future__ import annotations

from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import SharedAccount

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


def enumerate_shared_accounts(
    source_conn: LDAPConnection,
    source_domain: str,
    target_domain: str,
    target_conn: LDAPConnection | None = None,
) -> list[SharedAccount]:
    """Find user accounts with matching sAMAccountNames across two domains.

    Queries both domains for enabled user accounts, then intersects by
    sAMAccountName. Matching names suggest the same person has accounts
    in both domains — a common password reuse lateral movement vector.

    Args:
        source_conn: LDAP connection to the source domain
        source_domain: Source domain name
        target_domain: Target domain name
        target_conn: LDAP connection to the target domain

    Returns:
        List of SharedAccount objects for matching usernames
    """
    if not target_conn:
        return []

    # Query source domain for enabled user accounts
    source_users = _get_user_map(
        source_conn, source_conn.auth.domain_dn,
    )
    if not source_users:
        return []

    # Query target domain for enabled user accounts
    target_dn = getattr(
        target_conn, "_target_domain_dn",
        target_conn.auth.domain_dn,
    )
    target_users = _get_user_map(target_conn, target_dn)
    if not target_users:
        return []

    # Intersect by lowercase sAMAccountName
    shared = []
    for name_lower, source_dn in source_users.items():
        if name_lower in target_users:
            shared.append(SharedAccount(
                samaccountname=name_lower,
                source_dn=source_dn,
                target_dn=target_users[name_lower],
                source_domain=source_domain,
                target_domain=target_domain,
            ))

    return shared


def _get_user_map(
    conn: LDAPConnection,
    base_dn: str,
) -> dict[str, str]:
    """Get a map of lowercase sAMAccountName -> distinguishedName for enabled users.

    Filters out:
    - Disabled accounts (ACCOUNTDISABLE flag 0x2)
    - Machine accounts (samAccountType 805306369)
    - krbtgt accounts
    """
    search_filter = (
        "(&"
        "(objectCategory=person)"
        "(objectClass=user)"
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
        "(!(samAccountType=805306369))"
        "(!(sAMAccountName=krbtgt))"
        ")"
    )

    try:
        entries = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=["sAMAccountName", "distinguishedName"],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return {}

    user_map = {}
    for entry in entries:
        try:
            sam = str(entry["sAMAccountName"])
            dn = str(entry["distinguishedName"])
            if sam:
                user_map[sam.lower()] = dn
        except Exception:
            continue

    return user_map
