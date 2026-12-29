"""
TLS Protocol, Cipher Suite, and X.509 Certificate Auditor for OmniCheck NetCheck.
Uses Python stdlib 'ssl' and 'socket' to detect weak TLS (<1.2), weak ciphers, and expired/expiring certs.
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from config.settings import NetFinding, TLS_CANDIDATE_PORTS


WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON", "ADH", "AECDH")


def _parse_cert_expiry(not_after_str: str) -> Optional[int]:
    """Parses OpenSSL cert notAfter string (e.g. 'Dec 31 23:59:59 2026 GMT') into days remaining."""
    if not not_after_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            exp_dt = datetime.strptime(not_after_str, fmt).replace(tzinfo=timezone.utc)
            delta = exp_dt - datetime.now(timezone.utc)
            return delta.days
        except ValueError:
            continue
    return None


def _inspect_tls_endpoint(ip: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """
    Connects via TLS to ip:port and returns protocol version, cipher, cert verification status,
    subject CN, issuer CN, and days until expiry. Returns None if port does not speak TLS.
    """
    verified = False
    verify_error = ""
    cert_dict: Dict[str, Any] = {}
    proto_ver = ""
    cipher_name = ""
    cipher_bits = 0

    # Pass 1: Verify against OS trust store to obtain full parsed certificate
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                verified = True
                proto_ver = tls_sock.version() or "Bilinmiyor"
                c_info = tls_sock.cipher()
                if c_info:
                    cipher_name, cipher_bits = c_info[0], int(c_info[2] or 0)
                cert_dict = tls_sock.getpeercert() or {}
    except ssl.SSLCertVerificationError as verr:
        verify_error = str(verr)
        # Pass 2: Fallback with CERT_NONE to still inspect protocol & cipher
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
                with ctx2.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                    proto_ver = tls_sock.version() or "Bilinmiyor"
                    c_info = tls_sock.cipher()
                    if c_info:
                        cipher_name, cipher_bits = c_info[0], int(c_info[2] or 0)
        except Exception:
            return None
    except Exception:
        return None

    subject_cn = "-"
    for rdn in cert_dict.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                subject_cn = v

    issuer_cn = "-"
    for rdn in cert_dict.get("issuer", ()):
        for k, v in rdn:
            if k == "commonName":
                issuer_cn = v

    not_after = str(cert_dict.get("notAfter") or "")
    days_left = _parse_cert_expiry(not_after)

    return {
        "ip": ip,
        "port": port,
        "protocol": proto_ver,
        "cipher": cipher_name,
        "bits": cipher_bits,
        "verified": verified,
        "verify_error": verify_error,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "not_after": not_after or "-",
        "days_left": days_left,
    }


class TLSAuditor:
    CATEGORY = "TLS & Sertifika Denetimi"

    def audit_open_ports(
        self,
        open_by_ip: Dict[str, List[Dict[str, Any]]],
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> List[NetFinding]:
        findings: List[NetFinding] = []
        inspected = 0

        for ip, open_list in open_by_ip.items():
            for item in open_list:
                port = item["port"]
                if port not in TLS_CANDIDATE_PORTS:
                    continue

                if log_cb:
                    log_cb(f"[TLS] {ip}:{port} TLS el sıkışması ve sertifika denetimi yapılıyor...")
                info = _inspect_tls_endpoint(ip, port)
                if not info:
                    continue
                inspected += 1

                proto = info["protocol"]
                cipher = info["cipher"]
                bits = info["bits"]
                days_left = info["days_left"]
                verified = info["verified"]
                verify_err = info["verify_error"]

                evidence = (
                    f"Uç Nokta   : {ip}:{port}\n"
                    f"TLS Sürümü : {proto}\n"
                    f"Cipher     : {cipher} ({bits}-bit)\n"
                    f"Sertifika  : CN={info['subject_cn']} | Veren={info['issuer_cn']}\n"
                    f"Bitiş      : {info['not_after']}"
                    + (f" ({days_left} gün kaldı)" if days_left is not None else "")
                    + (f"\nDoğrulama  : Başarısız ({verify_err})" if not verified else "\nDoğrulama  : Güvenilir CA")
                )

                issues = []
                # 1. Protocol check
                if proto in WEAK_PROTOCOLS:
                    issues.append("protocol")
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-PROTO-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"Eski / Zayıf TLS Sürümü: {ip}:{port} ({proto})",
                            severity="CRITICAL",
                            finding_type="TLS_WEAK",
                            mitre_id="T1040",
                            mitre_name="Network Sniffing / Downgrade",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} uç noktası kullanımdan kalkmış {proto} protokolünü destekliyor.",
                            evidence=evidence,
                            remediation="Windows SChannel veya web sunucusunda TLS 1.0/1.1'i kapatıp yalnızca TLS 1.2 ve TLS 1.3'ü etkinleştirin.",
                            remediation_code=(
                                'New-Item "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server" -Force | Out-Null\n'
                                'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server" -Name Enabled -Value 0'
                            ),
                        )
                    )

                # 2. Weak cipher check
                if any(tok in cipher.upper() for tok in WEAK_CIPHER_TOKENS) or (0 < bits < 128):
                    issues.append("cipher")
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-CIPHER-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"Zayıf Şifreleme Paketi: {ip}:{port} ({cipher})",
                            severity="HIGH",
                            finding_type="TLS_WEAK",
                            mitre_id="T1040",
                            mitre_name="Network Sniffing / Weak Crypto",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} zayıf cipher paketi ({cipher}, {bits}-bit) ile el sıkıştı.",
                            evidence=evidence,
                            remediation="AES-GCM / ChaCha20-Poly1305 (ECDHE) tabanlı modern şifreleme paketlerine geçin.",
                        )
                    )

                # 3. Cert validity / expiry check
                if days_left is not None and days_left < 0:
                    issues.append("expired")
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-CERT-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"Süresi Dolmuş SSL/TLS Sertifikası: {ip}:{port}",
                            severity="CRITICAL",
                            finding_type="TLS_CERT",
                            mitre_id="T1557",
                            mitre_name="Adversary-in-the-Middle",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} üzerindeki sertifikanın süresi {abs(days_left)} gün önce dolmuş!",
                            evidence=evidence,
                            remediation="Sertifikayı güvenilir bir CA (veya kurum içi PKI) üzerinden derhal yenileyin.",
                        )
                    )
                elif days_left is not None and days_left < 30:
                    issues.append("expiring")
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-CERT-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"Süresi Yaklaşan SSL/TLS Sertifikası: {ip}:{port} ({days_left} gün)",
                            severity="HIGH",
                            finding_type="TLS_CERT",
                            mitre_id="T1557",
                            mitre_name="Adversary-in-the-Middle",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} sertifikasının bitmesine {days_left} gün kaldı.",
                            evidence=evidence,
                            remediation="Kesinti yaşamamak için sertifika yenilemesini planlayın.",
                        )
                    )
                elif not verified:
                    issues.append("untrusted")
                    is_expired_msg = "expired" in verify_err.lower()
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-TRUST-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"{'Süresi Dolmuş' if is_expired_msg else 'Güvenilmeyen / Self-Signed'} Sertifika: {ip}:{port}",
                            severity="CRITICAL" if is_expired_msg else "MEDIUM",
                            finding_type="TLS_CERT",
                            mitre_id="T1557",
                            mitre_name="Adversary-in-the-Middle",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} sertifikası güven zincirinden geçemedi: {verify_err}",
                            evidence=evidence,
                            remediation="Üretim ortamında kendi imzalı (self-signed) yerine güvenilir CA sertifikası kullanın.",
                        )
                    )

                if not issues:
                    findings.append(
                        NetFinding(
                            control_id=f"TLS-OK-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY,
                            title=f"Güçlü TLS Yapılandırması: {ip}:{port} ({proto})",
                            severity="PASS",
                            finding_type="NET_PASS",
                            mitre_id="T1040",
                            mitre_name="Network Sniffing",
                            host=ip,
                            port=port,
                            summary=f"{ip}:{port} modern {proto} ({cipher}) ve geçerli sertifika kullanıyor.",
                            evidence=evidence,
                            remediation="Ek aksiyon gerekmiyor.",
                        )
                    )

        if inspected == 0:
            findings.append(
                NetFinding(
                    control_id="TLS-INFO-01",
                    category=self.CATEGORY,
                    title="TLS / Sertifika Denetimi (Açık TLS Portu Yok)",
                    severity="INFO",
                    finding_type="NET_INFO",
                    summary="Taranan hedeflerde TLS/HTTPS konuşan açık bir port (443, 8443 vb.) tespit edilmedi.",
                    evidence=f"Kontrol edilen TLS aday portları: {', '.join(str(p) for p in sorted(TLS_CANDIDATE_PORTS))}",
                    remediation="HTTPS servisleri devreye alındığında TLS denetimi otomatik olarak çalışacaktır.",
                )
            )
        return findings
