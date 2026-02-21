# TrustCrawler

AD trust enumeration and abuse path analysis tool. Enumerates trust relationships via LDAP, classifies them from attribute bitmasks, identifies viable attack paths, and generates copy-paste commands for common offensive tooling.

Built for pentesters and red teamers working in multi-domain/multi-forest Active Directory environments. Designed to run from Kali through proxychains/SOCKS tunnels.

## Features

- **Trust Enumeration** — Queries `trustedDomain` objects and parses all relevant attributes (`trustDirection`, `trustType`, `trustAttributes`, SID, encryption types)
- **Trust Classification** — Identifies Parent-Child, Tree-Root, Forest, External, PAM/PIM, and MIT Kerberos trusts from the attribute bitmask
- **SID Filtering Analysis** — Determines if SID filtering is enabled/disabled and what that means for each trust type
- **Cross-Trust Querying** — Connects to target domain DCs across trust boundaries via NTLM forwarding to enumerate their data directly
- **Recursive Child Domain Crawling** — Enumerates the target forest's child/sibling domains and runs collectors against them, catching transitive group memberships (e.g. user@forest-A in a group in child.forest-B)
- **Attack Path Engine** — Maps viable attacks per trust with context-aware severity (downgrades to INFO when collectors confirm a path isn't viable)
- **Battle-Tested Commands** — Real-world tested command generation that handles AES-only KDCs, proxychains routing, cross-domain LDAP quirks, and Rubeus hash format issues
- **Advanced Collectors**:
  - ForeignSecurityPrincipals (queries target domain for source SIDs)
  - Kerberoastable SPNs (queries target domain directly)
  - Vulnerable ADCS certificate templates (ESC1-3, cross-forest aware)
  - Shared account detection (password reuse across trust boundaries)
- **Rich Output** — Coloured tables, ASCII trust map, severity-rated attack paths, and copy-paste command panels
- **Brief Mode** — `--brief` shows compact command table while keeping all findings (SPNs, shared accounts, templates) visible

## Supported Toolsets

| Linux | Windows |
|-------|---------|
| Impacket (secretsdump, getTGT, getST, ticketer, psexec, GetUserSPNs) | Rubeus |
| bloodhound-python | SharpHound |
| Certipy | Mimikatz |
| NetExec | Certify |
| pywerview | PowerView |

## Installation

```bash
git clone https://github.com/0xBeejay/TrustCrawler.git
cd TrustCrawler
pip install .
```

### Requirements

- Python 3.9+
- `ldap3`, `impacket`, `rich`, `click`

## Usage

```bash
# Password authentication
trustcrawler -d corp.local -u admin -p 'Password1' --dc 10.10.1.1

# NTLM hash authentication
trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1

# Kerberos authentication (uses KRB5CCNAME)
trustcrawler -d corp.local -k --dc 10.10.1.1

# Through proxychains
proxychains -q trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1

# Focus on a specific trust
trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1 --trust target.local

# Brief mode (findings visible, command blocks hidden)
trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1 --brief

# Linux commands only
trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1 --toolset linux

# Skip specific collectors
trustcrawler -d corp.local -u admin -H :ntlmhash --dc 10.10.1.1 --no-adcs --no-spns
```

## Options

```
-d, --domain        Target domain (e.g. corp.local)           [required]
-u, --username      Username for authentication
-p, --password      Password for authentication
-H, --hashes        NTLM hash (LM:NT or :NT format)
-k, --kerberos      Use Kerberos auth (KRB5CCNAME)
--dc                Domain controller IP address               [required]
--ldaps             Use LDAPS (port 636)
--toolset           Command toolset: linux, windows, or all    [default: all]
--trust             Focus on a specific trust relationship
--brief             Compact output — skip full command blocks
--no-adcs           Skip ADCS template enumeration
--no-spns           Skip SPN enumeration
--no-foreign        Skip foreign principal enumeration
--no-crawl          Skip recursive child domain crawling
```

## Output

TrustCrawler produces:

1. **Trust Map** — ASCII diagram showing all trust relationships with direction arrows
2. **Summary Table** — Overview of all trusts with SID filtering status, auth type, and attack path counts
3. **Trust Detail Panels** — Per-trust breakdown of attributes, encryption, and collector findings (SPN names, shared accounts, template names shown inline)
4. **Attack Paths** — Severity-rated (CRITICAL/HIGH/MEDIUM/LOW/INFO) attack vectors with context-aware descriptions
5. **Command Blocks** — Step-by-step commands grouped by tool, with prereqs, notes, and real-world workarounds

## How Cross-Trust Querying Works

For cross-forest trusts, TrustCrawler establishes a separate LDAP connection to the target domain's DC using NTLM authentication forwarded via the trust. This allows querying the target domain directly for:

- ForeignSecurityPrincipals (finds source domain SIDs in target groups)
- Service accounts with SPNs (for Kerberoasting)
- ADCS certificate templates (Configuration partition is per-forest)
- Matching sAMAccountNames (password reuse detection)

Target DC resolution uses TCP DNS (port 53 TCP) via the source DC so it works through proxychains/SOCKS tunnels. Falls back gracefully when target DCs are unreachable.

### Recursive Child Domain Crawling

For cross-forest trusts, TrustCrawler also enumerates the target domain's own trusts to discover child/sibling domains within that forest. For each intra-forest domain found (e.g. `OPS.COMPLY.COM` as a child of `COMPLY.COM`), it:

1. Resolves the child domain's DC via the target DC's DNS
2. Connects using source credentials (NTLM forwarded through the trust chain)
3. Runs FSP, SPN, and shared account collectors against the child domain

This catches transitive group memberships that would otherwise be missed — for example, `JIM@COMPLYEDGE.COM` being a member of a group in `OPS.COMPLY.COM` when only the `COMPLYEDGE.COM → COMPLY.COM` forest trust is direct. Use `--no-crawl` to skip this.

## Trust Categories

| Category | Flags | SID Filtering Default |
|----------|-------|-----------------------|
| Parent-Child | `WITHIN_FOREST` (0x20) | OFF |
| Tree-Root | `WITHIN_FOREST` (0x20) | OFF |
| Forest | `FOREST_TRANSITIVE` (0x8) | ON |
| External | No forest/within flags | ON |
| PAM/PIM | `PIM_TRUST` (0x400) | ON |
| MIT Kerberos | trustType = 3 | N/A |

## Attack Paths Detected

| Attack | Applies To | Severity |
|--------|-----------|----------|
| ExtraSIDs Golden Ticket | Parent-Child, Tree-Root (SID filtering OFF) | CRITICAL |
| SID History Injection | Parent-Child, Tree-Root, External (SID filtering OFF) | CRITICAL |
| Configuration Partition Abuse | Intra-Forest | HIGH |
| Foreign Group Membership | Forest, External | HIGH |
| Cross-Forest ADCS (ESC1/2/3) | Forest | HIGH |
| Shadow Principal Abuse | PAM/PIM | HIGH |
| Cross-Trust Kerberoasting | Forest | MEDIUM |
| TGT Delegation Abuse | Forest (NO_TGT_DELEGATION not set) | MEDIUM |
| Selective Auth Bypass | Forest (CROSS_ORGANIZATION set) | MEDIUM |
| Cross-Trust Password Reuse | Forest, External | MEDIUM |
| Cross-Trust BloodHound Collection | Any accessible trust | INFO |

## Command Generation Notes

Commands are tested against real multi-forest AD labs and account for common gotchas:

- **Kerberoasting**: Multi-step flow (AES key → TGT → getST per SPN) because RC4 is often disabled on modern DCs and impacket's single-step cross-domain mode breaks on anonymous SMB and DC routing
- **Rubeus /spn**: Warns that hash output contains `$USER$DOMAIN` placeholders and provides the actual account names to substitute
- **BloodHound**: Cross-trust collection requires `-u 'USER@source.domain'` for NTLM forwarding; `-ns` and `--dns-tcp` for proxychains compatibility
- **krb5.conf**: Kerberos commands note when `/etc/krb5.conf` KDC entries are required and which domains need them

## Disclaimer

This tool is intended for authorized security testing and educational purposes only. Only use against environments you have explicit permission to test.
