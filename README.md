# TrustCrawler

AD trust enumeration and abuse path analysis tool. Enumerates trust relationships via LDAP, classifies them from attribute bitmasks, identifies viable attack paths, and generates copy-paste commands for common offensive tooling.

Built for pentesters and red teamers working in multi-domain/multi-forest Active Directory environments.

## Features

- **Trust Enumeration** — Queries `trustedDomain` objects and parses all relevant attributes (`trustDirection`, `trustType`, `trustAttributes`, SID, encryption types)
- **Trust Classification** — Identifies Parent-Child, Tree-Root, Forest, External, PAM/PIM, and MIT Kerberos trusts from the attribute bitmask
- **SID Filtering Analysis** — Determines if SID filtering is enabled/disabled and what that means for each trust type
- **Attack Path Engine** — Maps viable attacks per trust (ExtraSIDs, SID History, Foreign Group Membership, Cross-Trust Kerberoasting, Cross-Forest ADCS, TGT Delegation, Shadow Principals)
- **Command Generation** — Produces step-by-step commands with prerequisites and notes for both Linux and Windows toolsets
- **Advanced Collectors** — Enumerates ForeignSecurityPrincipals, vulnerable certificate templates (ESC1-3), and Kerberoastable SPNs
- **Rich Output** — Coloured tables, ASCII trust map, severity-rated attack paths, and copy-paste command panels

## Supported Toolsets

| Linux | Windows |
|-------|---------|
| Impacket (secretsdump, ticketer, getST, psexec) | Rubeus |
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
trustcrawler -d corp.local -u admin -H aad3b435:ntlmhash --dc 10.10.1.1

# Kerberos authentication (uses KRB5CCNAME)
trustcrawler -d corp.local -k --dc 10.10.1.1

# Linux commands only
trustcrawler -d corp.local -u admin -p pass --dc 10.10.1.1 --toolset linux

# Windows commands only
trustcrawler -d corp.local -u admin -p pass --dc 10.10.1.1 --toolset windows

# Focus on a specific trust
trustcrawler -d corp.local -u admin -p pass --dc 10.10.1.1 --trust child.corp.local

# Skip specific collectors
trustcrawler -d corp.local -u admin -p pass --dc 10.10.1.1 --no-adcs --no-spns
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
--no-adcs           Skip ADCS template enumeration
--no-spns           Skip SPN enumeration
--no-foreign        Skip foreign principal enumeration
```

## Output

TrustCrawler produces:

1. **Trust Map** — ASCII diagram showing all trust relationships with direction arrows
2. **Summary Table** — Overview of all trusts with SID filtering status, auth type, and attack path counts
3. **Trust Detail Panels** — Per-trust breakdown of attributes, encryption, and security settings
4. **Attack Paths** — Severity-rated (CRITICAL/HIGH/MEDIUM/LOW) attack vectors with descriptions and prerequisites
5. **Command Blocks** — Step-by-step commands grouped by tool, with prereqs and notes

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

## Disclaimer

This tool is intended for authorized security testing and educational purposes only. Only use against environments you have explicit permission to test.
