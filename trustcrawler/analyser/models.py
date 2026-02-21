"""Trust dataclass models and enums for TrustCrawler."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class TrustDirection(enum.IntEnum):
    """AD trust direction values from trustDirection attribute."""
    DISABLED = 0
    INBOUND = 1       # Trusted domain trusts us (they can access our resources)
    OUTBOUND = 2      # We trust them (we can access their resources)
    BIDIRECTIONAL = 3  # Both directions

    @property
    def label(self) -> str:
        return {
            0: "Disabled",
            1: "Inbound",
            2: "Outbound",
            3: "Bidirectional",
        }[self.value]

    @property
    def arrow(self) -> str:
        """Arrow representation for diagrams."""
        return {
            0: "×××",
            1: "◄──",
            2: "──►",
            3: "◄─►",
        }[self.value]


class TrustType(enum.IntEnum):
    """AD trust type values from trustType attribute."""
    DOWNLEVEL = 1     # Windows NT (non-AD)
    UPLEVEL = 2       # Active Directory
    MIT = 3           # MIT Kerberos realm

    @property
    def label(self) -> str:
        return {
            1: "Downlevel (NT)",
            2: "Uplevel (AD)",
            3: "MIT Kerberos",
        }[self.value]


class TrustAttributeFlag(enum.IntFlag):
    """Trust attribute bitmask flags from trustAttributes."""
    NON_TRANSITIVE = 0x1
    UPLEVEL_ONLY = 0x2
    QUARANTINED_DOMAIN = 0x4       # SID filtering ENABLED
    FOREST_TRANSITIVE = 0x8        # Forest trust
    CROSS_ORGANIZATION = 0x10      # Selective authentication ENABLED
    WITHIN_FOREST = 0x20           # Parent-child / tree-root
    TREAT_AS_EXTERNAL = 0x40       # Forest trust treated as external
    USES_RC4_ENCRYPTION = 0x80     # RC4 for Kerberos tickets
    NO_TGT_DELEGATION = 0x200      # TGT delegation disabled
    PIM_TRUST = 0x400              # PAM/PIM bastion forest trust


class Severity(enum.Enum):
    """Attack path severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "red",
            "HIGH": "yellow",
            "MEDIUM": "blue",
            "LOW": "dim",
            "INFO": "dim",
        }[self.value]


class TrustCategory(enum.Enum):
    """High-level trust classification."""
    PARENT_CHILD = "Parent-Child (Within Forest)"
    TREE_ROOT = "Tree-Root (Within Forest)"
    FOREST = "Forest Trust"
    EXTERNAL = "External Trust"
    MIT_REALM = "MIT Kerberos Realm"
    PAM_TRUST = "PAM/PIM Trust"
    UNKNOWN = "Unknown"


@dataclass
class AttackPath:
    """A single identified attack path for a trust relationship."""
    name: str
    severity: Severity
    description: str
    prerequisites: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    commands_key: str = ""  # Key to look up command templates


@dataclass
class ForeignPrincipal:
    """A foreign security principal found in the domain."""
    sid: str
    dn: str
    member_of: list[str] = field(default_factory=list)
    source_domain: str = ""
    found_in_domain: str = ""  # Which domain's FSP container this was found in
    resolved_name: str = ""    # sAMAccountName resolved from SID via source domain


@dataclass
class CertTemplate:
    """A certificate template that allows cross-trust enrollment."""
    name: str
    dn: str
    enrollers: list[str] = field(default_factory=list)
    vuln_type: str = ""  # e.g. "ESC1", "ESC4"


@dataclass
class SPNTarget:
    """An SPN target for cross-trust Kerberoasting."""
    samaccountname: str
    spn: str
    domain: str


@dataclass
class SharedAccount:
    """A user account with matching sAMAccountName across two domains."""
    samaccountname: str
    source_dn: str
    target_dn: str
    source_domain: str
    target_domain: str


@dataclass
class Trust:
    """Represents a single AD trust relationship with all parsed attributes."""
    # Raw LDAP attributes
    source_domain: str
    target_domain: str          # trustPartner (DNS name)
    target_netbios: str         # flatName
    direction: TrustDirection
    trust_type: TrustType
    trust_attributes: int       # Raw bitmask
    target_sid: str             # securityIdentifier
    encryption_types: int = 0   # msDS-SupportedEncryptionTypes
    forest_trust_info: bytes | None = None  # msDS-TrustForestTrustInfo

    # Parsed/classified fields
    category: TrustCategory = TrustCategory.UNKNOWN
    attribute_flags: TrustAttributeFlag = TrustAttributeFlag(0)

    # SID filtering analysis
    sid_filtering_enabled: bool = True
    selective_auth_enabled: bool = False
    tgt_delegation_allowed: bool = True
    is_transitive: bool = True

    # Analysis results
    attack_paths: list[AttackPath] = field(default_factory=list)

    # Advanced collector results
    foreign_principals: list[ForeignPrincipal] = field(default_factory=list)
    cert_templates: list[CertTemplate] = field(default_factory=list)
    spn_targets: list[SPNTarget] = field(default_factory=list)
    shared_accounts: list[SharedAccount] = field(default_factory=list)

    # Recursive crawl tracking
    child_domains_crawled: list[str] = field(default_factory=list)

    def has_flag(self, flag: TrustAttributeFlag) -> bool:
        return bool(self.trust_attributes & flag.value)

    @property
    def supports_aes(self) -> bool:
        # AES128 = 0x8, AES256 = 0x10
        return bool(self.encryption_types & 0x18)

    @property
    def uses_rc4(self) -> bool:
        return self.has_flag(TrustAttributeFlag.USES_RC4_ENCRYPTION)

    @property
    def encryption_label(self) -> str:
        parts = []
        if self.encryption_types & 0x10:
            parts.append("AES256")
        if self.encryption_types & 0x8:
            parts.append("AES128")
        if self.uses_rc4 or self.encryption_types & 0x4:
            parts.append("RC4")
        return ", ".join(parts) if parts else "RC4 (default)"

    @property
    def can_we_access_target(self) -> bool:
        """Whether our domain can access the target (outbound or bidi)."""
        return self.direction in (TrustDirection.OUTBOUND, TrustDirection.BIDIRECTIONAL)

    @property
    def can_target_access_us(self) -> bool:
        """Whether the target can access our resources (inbound or bidi)."""
        return self.direction in (TrustDirection.INBOUND, TrustDirection.BIDIRECTIONAL)
