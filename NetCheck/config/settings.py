"""
Configuration, data models, MITRE ATT&CK port catalog, and ScopeGuard for OmniCheck NetCheck.
Strictly enforces local/RFC 1918 private network boundaries (127.0.0.0/8, 10/8, 172.16/12, 192.168/16).
"""

import ipaddress
import os
from typing import Dict, List, Optional, Tuple
from pydantic import BaseModel, Field


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ALLOWED_PRIVATE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

DEFAULT_PORTS: List[int] = [
    21,
    22,
    23,
    80,
    443,
    445,
    1433,
    3389,
    8080,
    8090,
    8091,
    8092,
    8093,
]

DEFAULT_CANARY_PORT: int = 14330
ALT_CANARY_PORT: int = 2323

# Port risk metadata: (service_name, default_severity, mitre_id, mitre_name, risk_note)
PORT_PROFILES: Dict[int, Dict[str, str]] = {
    21: {
        "service": "FTP",
        "severity": "HIGH",
        "mitre_id": "T1040",
        "mitre_name": "Network Sniffing",
        "note": "FTP şifresiz kimlik bilgisi iletir; yerine SFTP/FTPS kullanılmalıdır.",
    },
    22: {
        "service": "SSH",
        "severity": "MEDIUM",
        "mitre_id": "T1021.004",
        "mitre_name": "Remote Services: SSH",
        "note": "SSH erişimi yalnızca yetkili yönetim IP'leriyle sınırlandırılmalıdır.",
    },
    23: {
        "service": "Telnet",
        "severity": "CRITICAL",
        "mitre_id": "T1021",
        "mitre_name": "Remote Services (Cleartext Telnet)",
        "note": "Telnet tamamen şifresiz uzaktan erişim sağlar; derhal kapatılmalıdır.",
    },
    80: {
        "service": "HTTP",
        "severity": "LOW",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "Şifresiz HTTP servisi tespit edildi; HTTPS (TLS 1.2+) yönlendirmesi önerilir.",
    },
    443: {
        "service": "HTTPS",
        "severity": "INFO",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "Şifreli HTTPS servisi açık; TLS sürümü ve sertifika geçerliliği denetlenmelidir.",
    },
    445: {
        "service": "SMB",
        "severity": "CRITICAL",
        "mitre_id": "T1021.002",
        "mitre_name": "Remote Services: SMB/Windows Admin Shares",
        "note": "SMB (445) yanal hareket ve fidye yazılımı yayılımında birincil hedeftir; dış erişime kapatılmalıdır.",
    },
    1433: {
        "service": "MS SQL Server",
        "severity": "HIGH",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "SQL Server portu (1433) ağa açık; yalnızca uygulama sunucularına kısıtlanmalıdır.",
    },
    3389: {
        "service": "RDP",
        "severity": "HIGH",
        "mitre_id": "T1021.001",
        "mitre_name": "Remote Services: Remote Desktop Protocol",
        "note": "RDP (3389) kaba kuvvet saldırılarının başlıca hedefidir; NLA aktif edilip VPN/IP kısıtlaması uygulanmalıdır.",
    },
    8080: {
        "service": "Jenkins / HTTP-Alt",
        "severity": "MEDIUM",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "Yönetim/CI-CD arayüzü (8080) tespit edildi; kimlik doğrulama ve IP kısıtlaması doğrulanmalıdır.",
    },
    8090: {
        "service": "WAF Lab Backend (Korumasız)",
        "severity": "HIGH",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "WAF arkasındaki ham backend portu (8090) doğrudan erişilebilir; yalnızca WAF ağına açılmalıdır.",
    },
    8091: {
        "service": "WAF-1 (Nginx / ModSecurity PL1)",
        "severity": "INFO",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "note": "OmniCheck WAF-1 ters vekil portu aktif.",
    },
    8092: {
        "service": "WAF-2 (Apache / ModSecurity PL3)",
        "severity": "INFO",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "note": "OmniCheck WAF-2 ters vekil portu aktif.",
    },
    8093: {
        "service": "WAF-3 (Caddy / OWASP Coraza PL2)",
        "severity": "INFO",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "note": "OmniCheck WAF-3 ters vekil portu aktif.",
    },
    8443: {
        "service": "HTTPS-Alt",
        "severity": "INFO",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "note": "Alternatif HTTPS portu tespit edildi; TLS yapılandırması denetlenmelidir.",
    },
}

TLS_CANDIDATE_PORTS = {443, 8443, 9443, 4443}


class ScopeViolationError(ValueError):
    """Raised when a user supplies a public/out-of-scope IP or oversized subnet."""


class ScopeGuard:
    """
    Enforces strict defensive scope boundaries:
    Only allows 127.0.0.0/8 (loopback) and RFC 1918 private networks
    (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Rejects all public IPs.
    """

    MAX_CIDR_HOSTS = 256  # Prevents accidental /8 or /16 scans

    @classmethod
    def is_ip_allowed(cls, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False
        if not isinstance(addr, ipaddress.IPv4Address):
            return False
        return any(addr in net for net in ALLOWED_PRIVATE_NETWORKS)

    @classmethod
    def is_network_allowed(cls, net_str: str) -> bool:
        try:
            net = ipaddress.ip_network(net_str.strip(), strict=False)
        except ValueError:
            return False
        if not isinstance(net, ipaddress.IPv4Network):
            return False
        return any(net.subnet_of(allowed) for allowed in ALLOWED_PRIVATE_NETWORKS)

    @classmethod
    def validate_and_expand(cls, raw_target: str) -> Tuple[List[str], List[str]]:
        """
        Validates comma/space-separated IP/CIDR targets against RFC 1918 + loopback.
        Returns (expanded_ipv4_list, normalized_target_specs).
        Raises ScopeViolationError for any public IP, hostname outside localhost, or invalid syntax.
        """
        if not raw_target or not raw_target.strip():
            raise ScopeViolationError("Hedef IP veya alt ağ (CIDR) boş olamaz.")

        tokens = [t.strip() for t in raw_target.replace(";", ",").split(",") if t.strip()]
        expanded: List[str] = []
        specs: List[str] = []

        for tok in tokens:
            norm = "127.0.0.1" if tok.lower() == "localhost" else tok
            if "/" in norm:
                try:
                    net = ipaddress.ip_network(norm, strict=False)
                except ValueError as exc:
                    raise ScopeViolationError(f"Geçersiz CIDR formatı: '{tok}'") from exc
                if not isinstance(net, ipaddress.IPv4Network) or not cls.is_network_allowed(str(net)):
                    raise ScopeViolationError(
                        f"KAPSAM İHLALİ (ScopeGuard): '{tok}' özel ağ (RFC 1918 / 127.0.0.0/8) dışında! "
                        "Dış/genel IP adreslerinin taranması güvenlik politikası gereği engellendi."
                    )
                if net.num_addresses > cls.MAX_CIDR_HOSTS:
                    raise ScopeViolationError(
                        f"Alt ağ çok geniş: '{tok}' ({net.num_addresses} adres). "
                        f"Lütfen en fazla /24 (maks. {cls.MAX_CIDR_HOSTS} adres) aralığı girin."
                    )
                specs.append(str(net))
                hosts = [str(h) for h in net.hosts()] if net.num_addresses > 2 else [str(h) for h in net]
                for h in hosts:
                    if h not in expanded:
                        expanded.append(h)
            else:
                try:
                    addr = ipaddress.ip_address(norm)
                except ValueError as exc:
                    raise ScopeViolationError(
                        f"KAPSAM İHLALİ (ScopeGuard): '{tok}' geçerli bir yerel IPv4 adresi değil. "
                        "Dış alan adları ve genel IP'ler tarama kapsamı dışındadır."
                    ) from exc
                if not cls.is_ip_allowed(str(addr)):
                    raise ScopeViolationError(
                        f"KAPSAM İHLALİ (ScopeGuard): '{tok}' genel (public) veya kapsam dışı IP adresi! "
                        "Yalnızca 127.0.0.0/8 ve RFC 1918 (10.x, 172.16-31.x, 192.168.x) adresleri taranabilir."
                    )
                s_addr = str(addr)
                specs.append(s_addr)
                if s_addr not in expanded:
                    expanded.append(s_addr)

        if not expanded:
            raise ScopeViolationError("Geçerli taranabilir yerel IP adresi bulunamadı.")
        return expanded, specs


def parse_ports(raw_ports: str) -> List[int]:
    """Parses comma-separated port numbers and ranges (e.g. '22,80,8090-8093')."""
    if not raw_ports or not raw_ports.strip():
        return list(DEFAULT_PORTS)
    result: List[int] = []
    for part in raw_ports.replace(";", ",").split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            if pieces[0].strip().isdigit() and pieces[1].strip().isdigit():
                start, end = int(pieces[0].strip()), int(pieces[1].strip())
                if 1 <= start <= end <= 65535 and (end - start) <= 200:
                    for p in range(start, end + 1):
                        if p not in result:
                            result.append(p)
        elif token.isdigit():
            p = int(token)
            if 1 <= p <= 65535 and p not in result:
                result.append(p)
    return result or list(DEFAULT_PORTS)


def build_firewall_block_cmd(port: int, service: str = "Service") -> str:
    """Generates a copyable Windows Defender Firewall PowerShell rule to close an exposed port."""
    safe_svc = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in service).strip("_") or "Port"
    return (
        f'New-NetFirewallRule -DisplayName "OmniCheck-Block-TCP-{port}-{safe_svc}" '
        f"-Direction Inbound -Protocol TCP -LocalPort {port} -Action Block"
    )


class NetFinding(BaseModel):
    control_id: str
    category: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, PASS, INFO
    finding_type: str = ""  # OPEN_PORT, TLS_WEAK, TLS_CERT, DRIFT_NEW_PORT, DRIFT_ROGUE_HOST, ARP_SPOOFING, CANARY_ALERT, NET_PASS
    mitre_id: str = ""
    mitre_name: str = ""
    host: str = ""
    port: Optional[int] = None
    summary: str
    evidence: str = ""
    remediation: str = ""
    remediation_code: str = ""

    @property
    def is_important(self) -> bool:
        """Kritik ve Yüksek riskli bulgular arayüzde ve raporda ÖNEMLİ olarak etiketlenir."""
        return self.severity in ("CRITICAL", "HIGH")

    @property
    def mitre_label(self) -> str:
        if self.mitre_id and self.mitre_name:
            return f"MITRE {self.mitre_id} ({self.mitre_name})"
        return f"MITRE {self.mitre_id}" if self.mitre_id else ""


class NetCheckConfig(BaseModel):
    default_target: str = Field(default="127.0.0.1")
    default_ports: List[int] = Field(default_factory=lambda: list(DEFAULT_PORTS))
    canary_port: int = Field(default=DEFAULT_CANARY_PORT)
    output_dir: str = Field(default_factory=lambda: os.path.join(BASE_DIR, "output"))
    data_dir: str = Field(default_factory=lambda: os.path.join(BASE_DIR, "data"))

    def ensure_output_dir(self) -> str:
        os.makedirs(self.output_dir, exist_ok=True)
        return self.output_dir

    def ensure_data_dir(self) -> str:
        os.makedirs(self.data_dir, exist_ok=True)
        return self.data_dir

    @property
    def baseline_db_path(self) -> str:
        return os.path.join(self.ensure_data_dir(), "baseline.db")


def calculate_network_score(findings: List[NetFinding]) -> int:
    """Computes a deterministic 0-100 network security score weighted by finding severities."""
    penalties = {
        "CRITICAL": 12,
        "HIGH": 8,
        "MEDIUM": 4,
        "LOW": 1,
        "PASS": 0,
        "INFO": 0,
    }
    total_penalty = sum(penalties.get(f.severity, 0) for f in findings)
    return max(0, min(100, 100 - total_penalty))


config = NetCheckConfig()
