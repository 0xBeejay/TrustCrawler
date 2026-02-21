"""LDAP connection management for TrustCrawler."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

import ldap3
from ldap3 import NTLM, SASL, SIMPLE, Connection, Server, Tls


@dataclass
class AuthConfig:
    """Authentication configuration."""
    domain: str
    username: str
    dc_ip: str
    password: str | None = None
    nthash: str | None = None
    use_kerberos: bool = False
    use_ldaps: bool = False

    @property
    def bind_user(self) -> str:
        """Format user for LDAP bind: DOMAIN\\user."""
        if "\\" in self.username or "@" in self.username:
            return self.username
        short_domain = self.domain.split(".")[0].upper()
        return f"{short_domain}\\{self.username}"

    @property
    def domain_dn(self) -> str:
        """Convert domain to base DN: corp.local -> DC=corp,DC=local."""
        return ",".join(f"DC={p}" for p in self.domain.split("."))


class LDAPConnection:
    """Manages LDAP connections to domain controllers."""

    def __init__(self, auth: AuthConfig):
        self.auth = auth
        self.conn: Connection | None = None

    def connect(self) -> Connection:
        """Establish LDAP connection with configured auth method."""
        port = 636 if self.auth.use_ldaps else 389
        use_ssl = self.auth.use_ldaps

        tls_config = None
        if use_ssl:
            tls_config = Tls(validate=ssl.CERT_NONE)

        server = Server(
            self.auth.dc_ip,
            port=port,
            use_ssl=use_ssl,
            tls=tls_config,
            get_info=ldap3.ALL,
        )

        if self.auth.use_kerberos:
            self.conn = Connection(
                server,
                authentication=SASL,
                sasl_mechanism="GSSAPI",
                auto_bind=True,
            )
        elif self.auth.nthash:
            ntlm_pass = f"aad3b435b51404eeaad3b435b51404ee:{self.auth.nthash}"
            self.conn = Connection(
                server,
                user=self.auth.bind_user,
                password=ntlm_pass,
                authentication=NTLM,
                auto_bind=True,
            )
        else:
            self.conn = Connection(
                server,
                user=self.auth.bind_user,
                password=self.auth.password,
                authentication=NTLM,
                auto_bind=True,
            )

        return self.conn

    def search(
        self,
        search_base: str,
        search_filter: str,
        attributes: list[str] | str = ldap3.ALL_ATTRIBUTES,
        search_scope: str = ldap3.SUBTREE,
    ) -> list:
        """Perform an LDAP search and return entries."""
        if not self.conn:
            raise RuntimeError("Not connected. Call connect() first.")

        self.conn.search(
            search_base=search_base,
            search_filter=search_filter,
            search_scope=search_scope,
            attributes=attributes,
        )
        return self.conn.entries

    def get_domain_sid(self) -> str:
        """Retrieve the domain SID from the domain object."""
        entries = self.search(
            search_base=self.auth.domain_dn,
            search_filter="(objectClass=domain)",
            attributes=["objectSid"],
            search_scope=ldap3.BASE,
        )
        if entries:
            return str(entries[0]["objectSid"])
        return ""

    def close(self):
        """Close the LDAP connection."""
        if self.conn:
            self.conn.unbind()
            self.conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()


def resolve_dc_ip(domain: str, source_dc_ip: str | None = None) -> str | None:
    """Try to resolve a domain controller IP for a given domain.

    Strategy:
    1. Try DNS SRV lookup via the source DC (AD DNS server)
    2. Try /etc/hosts and system DNS resolution
    3. Filter out bad IPs (multicast, link-local, loopback)
    """
    # Strategy 1: Query the source DC as DNS server for the target domain
    # AD DCs serve DNS and know about trusted domain DCs
    if source_dc_ip:
        ip = _dns_query_via_dc(domain, source_dc_ip)
        if ip and _is_valid_dc_ip(ip):
            return ip

    # Strategy 2: System DNS / /etc/hosts
    candidates = [domain, f"dc.{domain}"]
    for name in candidates:
        try:
            results = socket.getaddrinfo(name, 389, socket.AF_INET)
            if results:
                ip = results[0][4][0]
                if _is_valid_dc_ip(ip):
                    return ip
        except (socket.gaierror, OSError):
            continue

    return None


def _dns_query_via_dc(domain: str, dc_ip: str) -> str | None:
    """Resolve a domain name by querying the source DC as a DNS server.

    Uses TCP DNS (port 53) so it works through proxychains.
    AD DCs are DNS servers and can resolve trusted domain names.
    """
    try:
        import struct

        # Build a minimal DNS A query
        txn_id = b"\x13\x37"
        flags = b"\x01\x00"      # standard query, recursion desired
        questions = b"\x00\x01"
        answers = b"\x00\x00"
        authority = b"\x00\x00"
        additional = b"\x00\x00"
        header = txn_id + flags + questions + answers + authority + additional

        # Encode domain name
        qname = b""
        for label in domain.split("."):
            qname += bytes([len(label)]) + label.encode()
        qname += b"\x00"

        qtype = b"\x00\x01"   # A record
        qclass = b"\x00\x01"  # IN

        query = header + qname + qtype + qclass

        # DNS over TCP: prefix with 2-byte length
        tcp_query = struct.pack("!H", len(query)) + query

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((dc_ip, 53))
        sock.sendall(tcp_query)

        # Read 2-byte length prefix
        length_data = _recv_exact(sock, 2)
        if not length_data:
            sock.close()
            return None
        resp_len = struct.unpack("!H", length_data)[0]

        # Read the DNS response
        response = _recv_exact(sock, resp_len)
        sock.close()

        if not response or len(response) < 12:
            return None

        answer_count = struct.unpack("!H", response[6:8])[0]
        if answer_count == 0:
            return None

        # Skip header and question section
        offset = 12
        while offset < len(response) and response[offset] != 0:
            offset += response[offset] + 1
        offset += 5  # null byte + qtype(2) + qclass(2)

        # Parse answers for A records
        for _ in range(answer_count):
            if offset + 12 > len(response):
                break
            if response[offset] & 0xC0 == 0xC0:
                offset += 2
            else:
                while offset < len(response) and response[offset] != 0:
                    offset += response[offset] + 1
                offset += 1

            rtype = struct.unpack("!H", response[offset:offset + 2])[0]
            rdlength = struct.unpack("!H", response[offset + 8:offset + 10])[0]
            offset += 10

            if rtype == 1 and rdlength == 4:  # A record
                ip = socket.inet_ntoa(response[offset:offset + 4])
                return ip

            offset += rdlength

    except Exception:
        pass

    return None


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    """Receive exactly n bytes from a socket."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _is_valid_dc_ip(ip: str) -> bool:
    """Check that an IP is a plausible DC address (not multicast/loopback/link-local)."""
    try:
        parts = [int(p) for p in ip.split(".")]
        if len(parts) != 4:
            return False
        first = parts[0]
        # Reject multicast (224-239), loopback (127), link-local (169.254), broadcast
        if first in (0, 127) or 224 <= first <= 255:
            return False
        if first == 169 and parts[1] == 254:
            return False
        return True
    except (ValueError, IndexError):
        return False


def connect_to_target(
    source_auth: AuthConfig,
    target_domain: str,
    target_dc_ip: str | None = None,
    dns_server_ip: str | None = None,
) -> LDAPConnection | None:
    """Create an LDAP connection to a target domain DC.

    Uses the source domain credentials — authentication works cross-trust
    because the target DC forwards NTLM auth to the source DC via the trust.

    Args:
        source_auth: Auth config from the source domain
        target_domain: The target domain FQDN
        target_dc_ip: Optional DC IP (if None, tries DNS resolution)
        dns_server_ip: Optional DNS server IP to use for resolution
                       (e.g. an intermediate DC that knows the target's DNS)

    Returns:
        Connected LDAPConnection or None if unreachable
    """
    dns_ip = dns_server_ip or source_auth.dc_ip
    dc_ip = target_dc_ip or resolve_dc_ip(target_domain, source_dc_ip=dns_ip)
    if not dc_ip:
        return None

    target_auth = AuthConfig(
        domain=source_auth.domain,
        username=source_auth.username,
        dc_ip=dc_ip,
        password=source_auth.password,
        nthash=source_auth.nthash,
        use_kerberos=source_auth.use_kerberos,
        use_ldaps=source_auth.use_ldaps,
    )

    target_conn = LDAPConnection(target_auth)
    # Override the domain_dn to point to the target domain
    target_conn._target_domain = target_domain
    target_conn._target_domain_dn = ",".join(
        f"DC={p}" for p in target_domain.split(".")
    )

    try:
        target_conn.connect()
        return target_conn
    except Exception:
        return None
