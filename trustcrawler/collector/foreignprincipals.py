"""Enumerate ForeignSecurityPrincipals container for cross-trust group memberships."""

from __future__ import annotations

from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import ForeignPrincipal, Trust

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


def enumerate_foreign_principals(
    conn: LDAPConnection,
    trust: Trust,
) -> list[ForeignPrincipal]:
    """Enumerate foreign security principals related to a trust.

    Searches the ForeignSecurityPrincipals container in the source domain
    for SIDs belonging to the trusted domain, then resolves their group
    memberships.
    """
    base_dn = f"CN=ForeignSecurityPrincipals,{conn.auth.domain_dn}"

    # Build filter: find FSPs whose SID starts with the trusted domain's SID
    # FSP objects have CN = SID of the foreign principal
    if trust.target_sid:
        search_filter = f"(&(objectClass=foreignSecurityPrincipal)(cn={trust.target_sid}-*))"
    else:
        search_filter = "(objectClass=foreignSecurityPrincipal)"

    try:
        entries = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=["cn", "distinguishedName", "memberOf", "objectSid"],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return []

    principals = []
    for entry in entries:
        sid = _get_str(entry, "cn")
        dn = _get_str(entry, "distinguishedName")
        member_of = _get_list(entry, "memberOf")

        # Filter to only the target domain's SID prefix
        if trust.target_sid and not sid.startswith(trust.target_sid):
            continue

        principal = ForeignPrincipal(
            sid=sid,
            dn=dn,
            member_of=member_of,
            source_domain=trust.target_domain,
        )
        principals.append(principal)

    return principals


def enumerate_all_foreign_principals(
    conn: LDAPConnection,
) -> list[ForeignPrincipal]:
    """Enumerate all foreign security principals regardless of trust."""
    base_dn = f"CN=ForeignSecurityPrincipals,{conn.auth.domain_dn}"

    try:
        entries = conn.search(
            search_base=base_dn,
            search_filter="(objectClass=foreignSecurityPrincipal)",
            attributes=["cn", "distinguishedName", "memberOf"],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return []

    principals = []
    for entry in entries:
        sid = _get_str(entry, "cn")
        dn = _get_str(entry, "distinguishedName")
        member_of = _get_list(entry, "memberOf")

        # Skip well-known SIDs (S-1-5-11, etc.)
        if not sid.startswith("S-1-5-21-"):
            continue

        principal = ForeignPrincipal(
            sid=sid,
            dn=dn,
            member_of=member_of,
        )
        principals.append(principal)

    return principals


def _get_str(entry, attr: str) -> str:
    """Safely get a string attribute."""
    try:
        val = entry[attr]
        if hasattr(val, "value"):
            return str(val.value) if val.value else ""
        return str(val) if val else ""
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return ""


def _get_list(entry, attr: str) -> list[str]:
    """Safely get a list attribute."""
    try:
        val = entry[attr]
        if hasattr(val, "values"):
            return [str(v) for v in val.values] if val.values else []
        if isinstance(val, list):
            return [str(v) for v in val]
        return [str(val)] if val else []
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return []
