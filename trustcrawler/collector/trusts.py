"""Core trust object enumeration from trustedDomain LDAP objects."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import Trust, TrustDirection, TrustType

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


def _parse_sid_bytes(raw: bytes) -> str:
    """Convert raw SID bytes to string representation."""
    if not raw:
        return ""
    try:
        revision = raw[0]
        sub_auth_count = raw[1]
        authority = int.from_bytes(raw[2:8], byteorder="big")
        subs = []
        for i in range(sub_auth_count):
            offset = 8 + i * 4
            subs.append(struct.unpack("<I", raw[offset:offset + 4])[0])
        return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)
    except (IndexError, struct.error):
        return ""


def _get_attr(entry, attr: str, default=None):
    """Safely get an attribute value from an ldap3 entry."""
    try:
        val = entry[attr]
        if hasattr(val, "value"):
            return val.value
        if hasattr(val, "values"):
            return val.values
        return val
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return default


def enumerate_trusts(conn: LDAPConnection, source_domain: str) -> list[Trust]:
    """Enumerate all trust relationships from trustedDomain objects.

    Args:
        conn: Active LDAP connection
        source_domain: The domain we are enumerating from

    Returns:
        List of Trust objects with raw attributes populated
    """
    # Use target domain DN if this is a cross-trust connection
    domain_dn = getattr(conn, "_target_domain_dn", conn.auth.domain_dn)
    search_base = f"CN=System,{domain_dn}"

    attributes = [
        "trustPartner",
        "flatName",
        "trustDirection",
        "trustType",
        "trustAttributes",
        "securityIdentifier",
        "msDS-SupportedEncryptionTypes",
        "msDS-TrustForestTrustInfo",
        "distinguishedName",
    ]

    entries = conn.search(
        search_base=search_base,
        search_filter="(objectClass=trustedDomain)",
        attributes=attributes,
    )

    trusts = []
    for entry in entries:
        trust_partner = _get_attr(entry, "trustPartner", "")
        flat_name = _get_attr(entry, "flatName", "")
        direction_raw = _get_attr(entry, "trustDirection", 0)
        type_raw = _get_attr(entry, "trustType", 2)
        attrs_raw = _get_attr(entry, "trustAttributes", 0)
        enc_types = _get_attr(entry, "msDS-SupportedEncryptionTypes", 0)
        forest_info = _get_attr(entry, "msDS-TrustForestTrustInfo", None)

        # Parse SID - can be raw bytes or string
        sid_raw = _get_attr(entry, "securityIdentifier", b"")
        if isinstance(sid_raw, bytes):
            target_sid = _parse_sid_bytes(sid_raw)
        else:
            target_sid = str(sid_raw) if sid_raw else ""

        # Coerce integers
        try:
            direction = TrustDirection(int(direction_raw))
        except (ValueError, TypeError):
            direction = TrustDirection.DISABLED

        try:
            trust_type = TrustType(int(type_raw))
        except (ValueError, TypeError):
            trust_type = TrustType.UPLEVEL

        trust_attributes = int(attrs_raw) if attrs_raw else 0
        encryption_types = int(enc_types) if enc_types else 0

        # Handle forest trust info bytes
        if isinstance(forest_info, list):
            forest_info = forest_info[0] if forest_info else None

        trust = Trust(
            source_domain=source_domain.upper(),
            target_domain=str(trust_partner).upper() if trust_partner else "",
            target_netbios=str(flat_name).upper() if flat_name else "",
            direction=direction,
            trust_type=trust_type,
            trust_attributes=trust_attributes,
            target_sid=target_sid,
            encryption_types=encryption_types,
            forest_trust_info=forest_info if isinstance(forest_info, bytes) else None,
        )
        trusts.append(trust)

    return trusts
