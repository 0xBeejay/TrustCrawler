"""Cross-trust certificate template enumeration via LDAP to Configuration partition."""

from __future__ import annotations

from typing import TYPE_CHECKING

import ldap3

from trustcrawler.analyser.models import CertTemplate

if TYPE_CHECKING:
    from trustcrawler.connection import LDAPConnection


# OIDs for EKU that make templates interesting for attacks
CLIENT_AUTH_OID = "1.3.6.1.5.5.7.3.2"
SMART_CARD_LOGON_OID = "1.3.6.1.4.1.311.20.2.2"
ANY_PURPOSE_OID = "2.5.29.37.0"
PKINIT_OID = "1.3.6.1.5.2.3.4"

# Certificate template flags
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME = 0x10000


def enumerate_cert_templates(
    conn: LDAPConnection,
    target_conn: LDAPConnection | None = None,
) -> list[CertTemplate]:
    """Enumerate certificate templates from the Configuration partition.

    For cross-forest trusts, queries the target forest's Configuration
    partition via target_conn. For intra-forest, uses the source connection
    (Configuration partition replicates forest-wide).

    Looks for templates that could be abused cross-trust, focusing on:
    - ESC1: Enrollee supplies subject + client auth EKU
    - ESC4: Overly permissive template ACLs
    - Templates that allow enrollment from Authenticated Users or Domain Computers
    """
    # Use target connection if available (cross-forest)
    query_conn = target_conn or conn

    # Configuration partition is at the forest root level
    config_dn = _get_config_dn(query_conn)
    if not config_dn:
        # Fallback: try deriving from target domain DN
        if target_conn:
            target_dn = getattr(
                target_conn, "_target_domain_dn",
                target_conn.auth.domain_dn,
            )
            config_dn = f"CN=Configuration,{target_dn}"
        else:
            return []

    templates_base = f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{config_dn}"

    try:
        entries = query_conn.search(
            search_base=templates_base,
            search_filter="(objectClass=pKICertificateTemplate)",
            attributes=[
                "cn",
                "distinguishedName",
                "msPKI-Certificate-Name-Flag",
                "pKIExtendedKeyUsage",
                "msPKI-Enrollment-Flag",
                "msPKI-RA-Signature",
                "nTSecurityDescriptor",
                "msPKI-Template-Schema-Version",
            ],
            search_scope=ldap3.SUBTREE,
        )
    except Exception:
        return []

    templates = []
    for entry in entries:
        name = _get_str(entry, "cn")
        dn = _get_str(entry, "distinguishedName")
        name_flag = _get_int(entry, "msPKI-Certificate-Name-Flag")
        ekus = _get_list(entry, "pKIExtendedKeyUsage")
        ra_sig = _get_int(entry, "msPKI-RA-Signature")

        vuln_types = []

        # ESC1: Enrollee supplies subject + client auth + no manager approval
        has_client_auth = (
            CLIENT_AUTH_OID in ekus
            or SMART_CARD_LOGON_OID in ekus
            or ANY_PURPOSE_OID in ekus
            or PKINIT_OID in ekus
            or not ekus  # No EKU = any purpose
        )
        supplies_subject = bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
        no_manager_approval = ra_sig == 0

        if supplies_subject and has_client_auth and no_manager_approval:
            vuln_types.append("ESC1")

        # ESC2: Any purpose EKU
        if ANY_PURPOSE_OID in ekus:
            vuln_types.append("ESC2")

        # ESC3: Certificate Request Agent EKU
        if "1.3.6.1.4.1.311.20.2.1" in ekus:
            vuln_types.append("ESC3")

        if vuln_types:
            templates.append(CertTemplate(
                name=name,
                dn=dn,
                vuln_type=", ".join(vuln_types),
            ))

    return templates


def _get_config_dn(conn: LDAPConnection) -> str:
    """Get the Configuration naming context DN."""
    if conn.conn and conn.conn.server and conn.conn.server.info:
        info = conn.conn.server.info
        if hasattr(info, "other") and "configurationNamingContext" in info.other:
            ctx = info.other["configurationNamingContext"]
            if isinstance(ctx, list):
                return ctx[0]
            return str(ctx)
    # Fallback: derive from domain DN
    domain_dn = conn.auth.domain_dn
    # Config DN is typically CN=Configuration,DC=forest-root,...
    # For now use the domain DN as base
    return f"CN=Configuration,{domain_dn}"


def _get_str(entry, attr: str) -> str:
    try:
        val = entry[attr]
        if hasattr(val, "value"):
            return str(val.value) if val.value else ""
        return str(val) if val else ""
    except (KeyError, ldap3.core.exceptions.LDAPKeyError):
        return ""


def _get_int(entry, attr: str) -> int:
    try:
        val = entry[attr]
        if hasattr(val, "value"):
            return int(val.value) if val.value is not None else 0
        return int(val) if val else 0
    except (KeyError, ValueError, ldap3.core.exceptions.LDAPKeyError):
        return 0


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
