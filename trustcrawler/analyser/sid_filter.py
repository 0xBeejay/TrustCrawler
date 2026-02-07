"""SID filtering and selective authentication analysis."""

from __future__ import annotations

from trustcrawler.analyser.models import (
    Trust,
    TrustAttributeFlag,
    TrustCategory,
)


def analyse_sid_filtering(trust: Trust) -> dict:
    """Analyse SID filtering status and implications for a trust.

    Returns a dict with analysis details for display and path determination.
    """
    result = {
        "enabled": trust.sid_filtering_enabled,
        "default_for_type": True,
        "implications": [],
        "extra_notes": [],
    }

    quarantined = trust.has_flag(TrustAttributeFlag.QUARANTINED_DOMAIN)

    if trust.category in (TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT):
        # Intra-forest trusts
        result["default_for_type"] = not quarantined  # default is OFF
        if quarantined:
            result["implications"].append(
                "QUARANTINED_DOMAIN flag is set on an intra-forest trust - "
                "this is unusual and blocks ExtraSIDs attacks"
            )
            result["extra_notes"].append(
                "An admin has explicitly enabled SID filtering within the forest. "
                "Golden ticket ExtraSIDs escalation will NOT work."
            )
        else:
            result["implications"].append(
                "SID filtering is OFF (default for intra-forest trusts) - "
                "ExtraSIDs attacks are viable"
            )
    elif trust.category == TrustCategory.FOREST:
        result["default_for_type"] = True  # default is ON
        if not quarantined:
            result["extra_notes"].append(
                "SID filtering is enabled by default for forest trusts. "
                "ExtraSIDs across forest boundary are blocked unless an admin "
                "has run: netdom trust /domain:X /enablesidhistory:yes"
            )
        else:
            result["implications"].append(
                "QUARANTINED_DOMAIN flag explicitly set - SID filtering enforced"
            )
    elif trust.category == TrustCategory.EXTERNAL:
        result["default_for_type"] = True  # default is ON
        result["extra_notes"].append(
            "SID filtering is enabled by default for external trusts"
        )

    return result


def analyse_selective_auth(trust: Trust) -> dict:
    """Analyse selective authentication status and implications."""
    result = {
        "enabled": trust.selective_auth_enabled,
        "implications": [],
    }

    if trust.selective_auth_enabled:
        result["implications"].append(
            "Selective authentication is ENABLED (CROSS_ORGANIZATION flag). "
            "Access requires Allowed-To-Authenticate permission on each "
            "target computer object. This severely limits lateral movement."
        )
        result["implications"].append(
            "Even with valid cross-trust credentials, you cannot access "
            "resources unless the target computer's ACL explicitly grants "
            "Allowed-To-Authenticate to your foreign principal."
        )
    else:
        result["implications"].append(
            "Forest/domain-wide authentication - any authenticated user "
            "from the trusted domain can attempt to access resources "
            "(subject to normal ACLs)."
        )

    return result


def analyse_tgt_delegation(trust: Trust) -> dict:
    """Analyse TGT delegation status."""
    result = {
        "allowed": trust.tgt_delegation_allowed,
        "implications": [],
    }

    if trust.tgt_delegation_allowed:
        result["implications"].append(
            "TGT delegation is allowed across this trust. "
            "Unconstrained delegation servers could capture cross-trust TGTs."
        )
    else:
        result["implications"].append(
            "NO_TGT_DELEGATION flag is set - TGT forwarding is blocked. "
            "Unconstrained delegation abuse across this trust is mitigated."
        )

    return result
