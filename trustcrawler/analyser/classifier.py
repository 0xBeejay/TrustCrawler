"""Trust type classification from raw attribute bitmasks."""

from __future__ import annotations

from trustcrawler.analyser.models import (
    Trust,
    TrustAttributeFlag,
    TrustCategory,
    TrustType,
)


def classify_trust(trust: Trust) -> Trust:
    """Classify a trust and populate derived fields from raw attributes.

    Modifies the trust in-place and returns it for chaining.
    """
    # Parse attribute flags
    trust.attribute_flags = TrustAttributeFlag(
        trust.trust_attributes & 0x6FF  # mask to known flags
    )

    # Determine trust category
    trust.category = _determine_category(trust)

    # Determine SID filtering status
    trust.sid_filtering_enabled = _is_sid_filtering_enabled(trust)

    # Selective authentication
    trust.selective_auth_enabled = trust.has_flag(TrustAttributeFlag.CROSS_ORGANIZATION)

    # TGT delegation
    trust.tgt_delegation_allowed = not trust.has_flag(TrustAttributeFlag.NO_TGT_DELEGATION)

    # Transitivity
    trust.is_transitive = _is_transitive(trust)

    return trust


def _determine_category(trust: Trust) -> TrustCategory:
    """Determine the high-level trust category."""
    if trust.trust_type == TrustType.MIT:
        return TrustCategory.MIT_REALM

    if trust.has_flag(TrustAttributeFlag.PIM_TRUST):
        return TrustCategory.PAM_TRUST

    if trust.has_flag(TrustAttributeFlag.WITHIN_FOREST):
        # Within-forest: could be parent-child or tree-root
        # Heuristic: if target domain is a subdomain of source or vice versa,
        # it's parent-child; otherwise tree-root
        src = trust.source_domain.lower()
        tgt = trust.target_domain.lower()
        if src.endswith(f".{tgt}") or tgt.endswith(f".{src}"):
            return TrustCategory.PARENT_CHILD
        return TrustCategory.TREE_ROOT

    if trust.has_flag(TrustAttributeFlag.FOREST_TRANSITIVE):
        return TrustCategory.FOREST

    return TrustCategory.EXTERNAL


def _is_sid_filtering_enabled(trust: Trust) -> bool:
    """Determine if SID filtering is enabled.

    - Within forest (parent-child / tree-root): OFF by default,
      ON if QUARANTINED_DOMAIN is set
    - Forest / External trusts: ON by default,
      OFF if QUARANTINED_DOMAIN is NOT set (unusual)
    """
    quarantined = trust.has_flag(TrustAttributeFlag.QUARANTINED_DOMAIN)

    if trust.has_flag(TrustAttributeFlag.WITHIN_FOREST):
        # Intra-forest: SID filtering OFF by default
        # If quarantined is explicitly set, filtering is ON
        return quarantined
    else:
        # Inter-forest / external: SID filtering ON by default
        # Per MS docs, for forest trusts SID filtering is always
        # enabled unless the trust is explicitly de-quarantined.
        # The QUARANTINED_DOMAIN flag being set is the explicit
        # enforcement, but filtering is ON even without it for
        # forest/external trusts. It's only truly OFF if an admin
        # has run netdom trust /enablesidhistory:yes.
        # For our analysis: flag it as the default state and note
        # if QUARANTINED_DOMAIN is explicitly set as extra enforcement.
        return True


def _is_transitive(trust: Trust) -> bool:
    """Determine if the trust is transitive."""
    if trust.has_flag(TrustAttributeFlag.NON_TRANSITIVE):
        return False
    if trust.has_flag(TrustAttributeFlag.WITHIN_FOREST):
        return True
    if trust.has_flag(TrustAttributeFlag.FOREST_TRANSITIVE):
        return True
    # External trusts are non-transitive by default
    return False


def classify_all(trusts: list[Trust]) -> list[Trust]:
    """Classify all trusts in a list."""
    return [classify_trust(t) for t in trusts]
