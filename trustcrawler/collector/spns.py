"""Cross-trust SPN enumeration for Kerberoasting candidates."""

from __future__ import annotations

from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import SPNTarget

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


def enumerate_spns(
    conn: LDAPConnection,
    domain: str | None = None,
) -> list[SPNTarget]:
    """Enumerate user accounts with SPNs set (Kerberoastable accounts).

    Finds user accounts (not computer accounts) with servicePrincipalName
    set, which are candidates for Kerberoasting.
    """
    base_dn = conn.auth.domain_dn
    target_domain = domain or conn.auth.domain

    # Find user accounts with SPNs (exclude computer accounts and krbtgt)
    search_filter = (
        "(&"
        "(objectCategory=person)"
        "(objectClass=user)"
        "(servicePrincipalName=*)"
        "(!(objectClass=computer))"
        "(!(samAccountName=krbtgt))"
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"  # Not disabled
        ")"
    )

    try:
        entries = conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=[
                "sAMAccountName",
                "servicePrincipalName",
                "memberOf",
                "adminCount",
            ],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return []

    targets = []
    for entry in entries:
        sam = _get_str(entry, "sAMAccountName")
        spns = _get_list(entry, "servicePrincipalName")

        for spn in spns:
            targets.append(SPNTarget(
                samaccountname=sam,
                spn=spn,
                domain=target_domain,
            ))

    return targets


def _get_str(entry, attr: str) -> str:
    try:
        val = entry[attr]
        if hasattr(val, "value"):
            return str(val.value) if val.value else ""
        return str(val) if val else ""
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return ""


def _get_list(entry, attr: str) -> list[str]:
    try:
        val = entry[attr]
        if hasattr(val, "values"):
            return [str(v) for v in val.values] if val.values else []
        if isinstance(val, list):
            return [str(v) for v in val]
        return [str(val)] if val else []
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return []
