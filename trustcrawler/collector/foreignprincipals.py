"""Enumerate ForeignSecurityPrincipals in target domains for cross-trust group memberships."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import ForeignPrincipal, Trust

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


def enumerate_foreign_principals(
    source_conn: LDAPConnection,
    trust: Trust,
    target_conn: LDAPConnection | None = None,
) -> list[ForeignPrincipal]:
    """Enumerate foreign security principals to find cross-trust group memberships.

    For the attack path we need: "our users that have been added to groups
    in the target domain". This means querying the TARGET domain's
    ForeignSecurityPrincipals container for SIDs from OUR domain.

    If a target_conn is available, queries the target domain (correct direction).
    Falls back to querying the source domain (reverse direction) if target
    is unreachable.

    Args:
        source_conn: LDAP connection to our source domain
        trust: The trust relationship being analysed
        target_conn: Optional LDAP connection to the target domain DC

    Returns:
        List of ForeignPrincipal objects representing our users in their groups
    """
    # Get our domain SID to search for in the target's FSP container
    our_sid = source_conn.get_domain_sid()

    if target_conn and our_sid:
        # CORRECT: Query target domain for OUR SIDs in THEIR groups
        target_dn = getattr(
            target_conn, "_target_domain_dn",
            target_conn.auth.domain_dn,
        )
        results = _query_fsp_container(
            conn=target_conn,
            base_dn=f"CN=ForeignSecurityPrincipals,{target_dn}",
            sid_prefix=our_sid,
            source_domain=trust.source_domain,
        )
        if results is not None:
            return results

    # FALLBACK: Query source domain for THEIR SIDs in OUR groups
    # This is the reverse direction — still useful info but different
    if trust.target_sid:
        results = _query_fsp_container(
            conn=source_conn,
            base_dn=f"CN=ForeignSecurityPrincipals,{source_conn.auth.domain_dn}",
            sid_prefix=trust.target_sid,
            source_domain=trust.target_domain,
        )
        if results is not None:
            # Tag these as reverse-direction findings
            for r in results:
                r.source_domain = f"{trust.target_domain} (in our groups)"
            return results

    return []


def _query_fsp_container(
    conn: LDAPConnection,
    base_dn: str,
    sid_prefix: str,
    source_domain: str,
) -> list[ForeignPrincipal] | None:
    """Query a ForeignSecurityPrincipals container for SIDs with a given prefix.

    Returns None on connection/search failure (vs empty list = searched, found nothing).
    """
    search_filter = f"(&(objectClass=foreignSecurityPrincipal)(cn={sid_prefix}-*))"

    try:
        entries = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=["cn", "distinguishedName", "memberOf", "objectSid"],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return None

    principals = []
    for entry in entries:
        sid = _get_str(entry, "cn")
        dn = _get_str(entry, "distinguishedName")
        member_of = _get_list(entry, "memberOf")

        if not sid.startswith(sid_prefix):
            continue

        principal = ForeignPrincipal(
            sid=sid,
            dn=dn,
            member_of=member_of,
            source_domain=source_domain,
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


def resolve_fsp_names(
    source_conn: LDAPConnection,
    principals: list[ForeignPrincipal],
) -> None:
    """Resolve ForeignPrincipal SIDs to sAMAccountNames by querying the source domain.

    FSP objects in AD only contain the SID, not the account name. This function
    queries the source domain for each SID to get the actual username/group name.

    Modifies principals in-place, setting resolved_name on each.
    """
    if not principals:
        return

    base_dn = source_conn.auth.domain_dn

    for fp in principals:
        if fp.resolved_name:
            continue

        sid_hex = _sid_to_ldap_hex(fp.sid)
        if not sid_hex:
            continue

        try:
            entries = source_conn.search(
                search_base=base_dn,
                search_filter=f"(objectSid={sid_hex})",
                attributes=["sAMAccountName"],
                search_scope=ldap3.SUBTREE,
            )
            if entries:
                name = _get_str(entries[0], "sAMAccountName")
                if name:
                    fp.resolved_name = name
        except Exception:
            continue


def _sid_to_ldap_hex(sid_str: str) -> str | None:
    """Convert a SID string (S-1-5-21-...) to LDAP binary hex filter format.

    AD stores objectSid as binary. To search by SID, we need the hex-escaped
    binary representation: \\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00...
    """
    try:
        parts = sid_str.split("-")
        if len(parts) < 4 or parts[0] != "S":
            return None

        revision = int(parts[1])
        authority = int(parts[2])
        sub_authorities = [int(x) for x in parts[3:]]

        sid_bytes = struct.pack("BB", revision, len(sub_authorities))
        sid_bytes += authority.to_bytes(6, "big")
        for sa in sub_authorities:
            sid_bytes += struct.pack("<I", sa)

        return "".join(f"\\{b:02x}" for b in sid_bytes)
    except (ValueError, IndexError, struct.error):
        return None
