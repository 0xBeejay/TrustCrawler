"""Attack path determination engine for trust relationships."""

from __future__ import annotations

from trustcrawler.analyser.models import (
    AttackPath,
    Severity,
    Trust,
    TrustCategory,
)


def determine_attack_paths(trust: Trust) -> list[AttackPath]:
    """Determine all viable attack paths for a given trust.

    Analyses trust category, SID filtering status, direction,
    and other attributes to build a list of potential attacks.
    """
    paths: list[AttackPath] = []

    if trust.category in (TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT):
        paths.extend(_intra_forest_paths(trust))
    elif trust.category == TrustCategory.FOREST:
        paths.extend(_forest_trust_paths(trust))
    elif trust.category == TrustCategory.EXTERNAL:
        paths.extend(_external_trust_paths(trust))
    elif trust.category == TrustCategory.PAM_TRUST:
        paths.extend(_pam_trust_paths(trust))
    elif trust.category == TrustCategory.MIT_REALM:
        paths.extend(_mit_trust_paths(trust))

    # Cross-trust paths that apply to multiple categories
    paths.extend(_common_cross_trust_paths(trust))

    trust.attack_paths = paths
    return paths


def _intra_forest_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths for parent-child / tree-root intra-forest trusts."""
    paths = []

    if not trust.sid_filtering_enabled:
        paths.append(AttackPath(
            name="ExtraSIDs Golden Ticket",
            severity=Severity.CRITICAL,
            description=(
                "Forge a golden ticket with ExtraSIDs containing the Enterprise Admin "
                f"SID (S-1-5-21-<{trust.target_domain}-SID>-519) to escalate from "
                f"{trust.source_domain} to {trust.target_domain} (forest root). "
                "This works because SID filtering is disabled within the forest."
            ),
            prerequisites=[
                f"KRBTGT hash of {trust.source_domain} (requires Domain Admin on this domain)",
                f"Domain SID of {trust.target_domain}",
            ],
            notes=[
                "This is the most reliable parent-child escalation technique.",
                f"Target the Enterprise Admins group SID: S-1-5-21-<{trust.target_domain}>-519",
                "If AES is required, use the AES256 key instead of the NTLM hash.",
            ],
            commands_key="extrasids_golden",
        ))

        paths.append(AttackPath(
            name="SID History Injection",
            severity=Severity.CRITICAL,
            description=(
                f"Inject SID history for a user in {trust.source_domain} to include "
                f"privileged SIDs from {trust.target_domain}. Similar to ExtraSIDs "
                "but uses the SID history mechanism."
            ),
            prerequisites=[
                f"Domain Admin access on {trust.source_domain}",
                f"Domain SID of {trust.target_domain}",
            ],
            notes=[
                "Alternative to ExtraSIDs when golden ticket is not feasible.",
                "Modifies the user object - more noisy than golden ticket.",
            ],
            commands_key="sid_history",
        ))
    else:
        paths.append(AttackPath(
            name="ExtraSIDs Blocked (QUARANTINED)",
            severity=Severity.INFO,
            description=(
                "SID filtering is explicitly enabled on this intra-forest trust "
                "(QUARANTINED_DOMAIN flag). ExtraSIDs golden ticket attacks are blocked. "
                "This is unusual for intra-forest trusts."
            ),
            notes=[
                "An administrator has intentionally enabled SID filtering.",
                "Consider other escalation paths (ADCS, delegation abuse).",
            ],
            commands_key="",
        ))

    # Schema/Configuration partition abuse
    paths.append(AttackPath(
        name="Configuration Partition Access",
        severity=Severity.HIGH,
        description=(
            "Within a forest, Domain Admins of any domain can write to the "
            "Configuration and Schema partitions. This can be abused for "
            "forest-wide persistence or escalation."
        ),
        prerequisites=[
            f"Domain Admin access on {trust.source_domain}",
        ],
        notes=[
            "The Configuration partition is replicated forest-wide.",
            "Can be used to add ADCS templates, modify sites/services, etc.",
        ],
        commands_key="config_partition",
    ))

    return paths


def _forest_trust_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths for cross-forest trusts."""
    paths = []

    # Foreign group membership is the primary vector
    if trust.can_we_access_target:
        # If collector already ran and found nothing, downgrade to INFO
        if hasattr(trust, "foreign_principals") and trust.foreign_principals is not None and len(trust.foreign_principals) == 0:
            paths.append(AttackPath(
                name="Foreign Group Membership",
                severity=Severity.INFO,
                description=(
                    f"No foreign security principals from {trust.source_domain} were "
                    f"found in groups in {trust.target_domain}. No cross-forest group "
                    "membership to exploit."
                ),
                notes=[
                    "Collector enumerated ForeignSecurityPrincipals and found none.",
                ],
                commands_key="",
            ))
        else:
            paths.append(AttackPath(
                name="Foreign Group Membership",
                severity=Severity.HIGH,
                description=(
                    f"Enumerate users/groups from {trust.source_domain} that have been "
                    f"added to groups in {trust.target_domain} via ForeignSecurityPrincipals. "
                    "This is the primary attack vector for cross-forest access."
                ),
                prerequisites=[
                    f"Valid credentials for {trust.source_domain}",
                ],
                notes=[
                    "Look for membership in Domain Admins, Administrators, or "
                    "other privileged groups in the target forest.",
                    "Even membership in non-privileged groups may grant access "
                    "to specific resources.",
                ],
                commands_key="foreign_membership",
            ))

    # Cross-trust Kerberoasting
    if trust.can_we_access_target:
        if hasattr(trust, "spn_targets") and trust.spn_targets is not None and len(trust.spn_targets) == 0:
            paths.append(AttackPath(
                name="Cross-Trust Kerberoasting",
                severity=Severity.INFO,
                description=(
                    f"No SPN targets found in {trust.target_domain}. "
                    "Cross-trust Kerberoasting is not viable without service accounts with SPNs."
                ),
                notes=[
                    "Collector enumerated SPNs and found none.",
                ],
                commands_key="",
            ))
        else:
            paths.append(AttackPath(
                name="Cross-Trust Kerberoasting",
                severity=Severity.MEDIUM,
                description=(
                    f"Request TGS tickets for SPNs registered in {trust.target_domain}. "
                    "The inter-realm TGT allows requesting service tickets across the trust, "
                    "which can then be cracked offline."
                ),
                prerequisites=[
                    f"Valid credentials for {trust.source_domain}",
                    f"SPN targets in {trust.target_domain}",
                ],
                notes=[
                    "Cross-trust Kerberoasting uses the inter-realm trust key.",
                    "RC4 encryption on the trust makes cracking easier.",
                ],
                commands_key="cross_kerberoast",
            ))

    # Selective auth check
    if trust.selective_auth_enabled:
        paths.append(AttackPath(
            name="Selective Authentication Bypass",
            severity=Severity.MEDIUM,
            description=(
                "Selective authentication is enabled. Access requires "
                "Allowed-To-Authenticate on each target. Enumerate computer "
                "objects with this ACE set for foreign principals."
            ),
            prerequisites=[
                f"Valid credentials for {trust.source_domain}",
                "LDAP access to enumerate ACEs in the target domain",
            ],
            notes=[
                "Check for computer objects with Allowed-To-Authenticate "
                "extended right granted to foreign principals.",
            ],
            commands_key="selective_auth_enum",
        ))

    # Cross-forest ADCS
    if trust.can_we_access_target:
        if hasattr(trust, "cert_templates") and trust.cert_templates is not None and len(trust.cert_templates) == 0:
            paths.append(AttackPath(
                name="Cross-Forest ADCS Abuse",
                severity=Severity.INFO,
                description=(
                    f"No vulnerable certificate templates found. "
                    "Cross-forest ADCS abuse is not viable."
                ),
                notes=[
                    "Collector enumerated ADCS templates and found none vulnerable.",
                ],
                commands_key="",
            ))
        else:
            paths.append(AttackPath(
                name="Cross-Forest ADCS Abuse",
                severity=Severity.HIGH,
                description=(
                    f"Enumerate certificate templates in {trust.target_domain} that "
                    "allow enrollment from foreign principals. Vulnerable templates "
                    "(ESC1, ESC4, etc.) can be exploited cross-forest."
                ),
                prerequisites=[
                    f"Valid credentials for {trust.source_domain}",
                    f"ADCS deployed in {trust.target_domain}",
                ],
                notes=[
                    "Certificate templates are stored in the Configuration partition.",
                    "Cross-forest enrollment depends on template security settings.",
                ],
                commands_key="cross_adcs",
            ))

    # TGT delegation
    if trust.tgt_delegation_allowed and trust.can_we_access_target:
        paths.append(AttackPath(
            name="TGT Delegation / Unconstrained Delegation",
            severity=Severity.MEDIUM,
            description=(
                "TGT delegation is allowed across this trust. If an unconstrained "
                f"delegation server exists in {trust.target_domain}, cross-trust "
                "TGTs could be captured via the printer bug or similar coercion."
            ),
            prerequisites=[
                f"Unconstrained delegation server in {trust.target_domain}",
                "Ability to coerce authentication from a privileged account",
            ],
            notes=[
                "The NO_TGT_DELEGATION flag is NOT set on this trust.",
                "Look for servers with TRUSTED_FOR_DELEGATION in the target domain.",
            ],
            commands_key="tgt_delegation",
        ))

    return paths


def _external_trust_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths for external trusts."""
    paths = []

    if trust.can_we_access_target:
        if hasattr(trust, "foreign_principals") and trust.foreign_principals is not None and len(trust.foreign_principals) == 0:
            paths.append(AttackPath(
                name="Foreign Group Membership",
                severity=Severity.INFO,
                description=(
                    f"No foreign security principals from {trust.source_domain} were "
                    f"found in groups in {trust.target_domain}."
                ),
                notes=[
                    "Collector enumerated ForeignSecurityPrincipals and found none.",
                ],
                commands_key="",
            ))
        else:
            paths.append(AttackPath(
                name="Foreign Group Membership",
                severity=Severity.HIGH,
                description=(
                    f"Enumerate foreign security principals from {trust.source_domain} "
                    f"that have been added to groups in {trust.target_domain}. "
                    "Primary attack vector for external trusts."
                ),
                prerequisites=[
                    f"Valid credentials for {trust.source_domain}",
                ],
                commands_key="foreign_membership",
            ))

    if not trust.sid_filtering_enabled:
        paths.append(AttackPath(
            name="SID History Injection (External)",
            severity=Severity.CRITICAL,
            description=(
                "SID filtering appears to be DISABLED on this external trust. "
                "This is very unusual and allows SID history injection to "
                f"impersonate users in {trust.target_domain}."
            ),
            prerequisites=[
                f"Domain Admin access on {trust.source_domain}",
                f"Domain SID of {trust.target_domain}",
            ],
            notes=[
                "SID filtering disabled on an external trust is a critical misconfiguration.",
                "An admin must have run: netdom trust /enablesidhistory:yes",
            ],
            commands_key="sid_history",
        ))

    paths.append(AttackPath(
        name="Non-Transitive Trust Limitation",
        severity=Severity.INFO,
        description=(
            "External trusts are non-transitive. Access is limited to the "
            "two domains involved - you cannot chain through to additional "
            "domains that the target trusts."
        ),
        commands_key="",
    ))

    return paths


def _pam_trust_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths for PAM/PIM bastion forest trusts."""
    paths = []

    paths.append(AttackPath(
        name="Shadow Principal Enumeration",
        severity=Severity.HIGH,
        description=(
            "PAM trust detected. Enumerate shadow principals in "
            "CN=Shadow Principal Configuration,CN=Services,CN=Configuration. "
            "Shadow principals map users from the bastion forest to "
            "privileged groups in the production forest."
        ),
        prerequisites=[
            "Access to the bastion forest's Configuration partition",
        ],
        notes=[
            "Shadow principals provide time-limited privileged access.",
            "Compromising a shadow principal gives temporary DA-equivalent access.",
            "Look for msDS-ShadowPrincipalSid attributes.",
        ],
        commands_key="shadow_principals",
    ))

    return paths


def _mit_trust_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths for MIT Kerberos realm trusts."""
    paths = []

    paths.append(AttackPath(
        name="MIT Kerberos Realm Trust",
        severity=Severity.INFO,
        description=(
            f"Trust with MIT Kerberos realm {trust.target_domain}. "
            "Limited Windows-specific attacks apply. Focus on "
            "credential-based access and principal mapping."
        ),
        notes=[
            "MIT realm trusts use shared secrets rather than AD trust keys.",
            "Check for principal name mappings in AD.",
        ],
        commands_key="",
    ))

    return paths


def _common_cross_trust_paths(trust: Trust) -> list[AttackPath]:
    """Attack paths common to multiple trust types."""
    paths = []

    # Cross-trust password reuse (shared accounts)
    if hasattr(trust, "shared_accounts") and trust.shared_accounts is not None:
        if len(trust.shared_accounts) > 0:
            count = len(trust.shared_accounts)
            sample = ", ".join(
                a.samaccountname for a in trust.shared_accounts[:5]
            )
            if count > 5:
                sample += f", ... (+{count - 5} more)"
            paths.append(AttackPath(
                name="Cross-Trust Password Reuse",
                severity=Severity.MEDIUM,
                description=(
                    f"{count} user account(s) share the same sAMAccountName across "
                    f"{trust.source_domain} and {trust.target_domain}. If credentials "
                    "are reused, compromising the account in one domain grants access "
                    "to the other."
                ),
                prerequisites=[
                    "Credentials for a matching account in either domain",
                ],
                notes=[
                    f"Matching accounts: {sample}",
                    "Test with the same password/hash against the other domain.",
                    "Service accounts and help desk users are common reuse targets.",
                ],
                commands_key="password_reuse",
            ))
        else:
            paths.append(AttackPath(
                name="Cross-Trust Password Reuse",
                severity=Severity.INFO,
                description=(
                    "No matching sAMAccountNames found across the trust boundary. "
                    "Password reuse lateral movement is unlikely."
                ),
                commands_key="",
            ))

    # BloodHound collection for any accessible trust
    if trust.can_we_access_target:
        paths.append(AttackPath(
            name="Cross-Trust BloodHound Collection",
            severity=Severity.INFO,
            description=(
                f"Collect BloodHound data from {trust.target_domain} for deeper "
                "analysis. Reveals ACL attack paths, local admin rights, session "
                "data, and group memberships that LDAP-only enumeration misses."
            ),
            prerequisites=[
                f"Valid credentials for {trust.source_domain}",
            ],
            notes=[
                "Cross-trust collection uses NTLM auth forwarded via the trust.",
                "Useful for finding indirect paths (ACL chains, derivative admin).",
            ],
            commands_key="bloodhound_collect",
        ))

    # RC4 encryption note
    if trust.uses_rc4:
        paths.append(AttackPath(
            name="RC4 Trust Encryption",
            severity=Severity.LOW,
            description=(
                "This trust uses RC4 encryption. Inter-realm TGTs encrypted "
                "with RC4 are easier to crack if the trust key is obtained."
            ),
            notes=[
                "Modern environments should use AES256 for trust encryption.",
                "RC4 is the default for backwards compatibility.",
            ],
            commands_key="",
        ))

    return paths


def analyse_all_paths(trusts: list[Trust]) -> list[Trust]:
    """Run attack path analysis on all trusts."""
    for trust in trusts:
        determine_attack_paths(trust)
    return trusts
