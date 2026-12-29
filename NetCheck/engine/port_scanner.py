"""
Parallel TCP Port & Service Banner Analyzer for OmniCheck NetCheck.
Maps exposed services to MITRE ATT&CK techniques and generates copyable Windows Firewall rules.
"""

import concurrent.futures
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.settings import (
    NetFinding,
    PORT_PROFILES,
    build_firewall_block_cmd,
)


HTTP_LIKE_PORTS = {80, 8000, 8080, 8081, 8090, 8091, 8092, 8093, 3000, 5000}
CLIENT_FIRST_BINARY_PORTS = {443, 445, 1433, 3389, 8443, 9443}


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " | ").strip()
    text = "".join(ch if 32 <= ord(ch) <= 126 else "." for ch in text)
    return text[:180]


def _probe_port(ip: str, port: int, timeout: float = 0.5) -> Optional[Dict[str, Any]]:
    """Attempts a TCP connect and grabs a safe passive/HEAD banner if open."""
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err_code = sock.connect_ex((ip, port))
        if err_code != 0:
            return None
        latency_ms = round((time.perf_counter() - start) * 1000.0, 1)

        banner = ""
        if port in CLIENT_FIRST_BINARY_PORTS:
            banner = "TCP el sıkışması başarılı (İkili / TLS protokol)"
        else:
            try:
                sock.settimeout(0.5)
                if port in HTTP_LIKE_PORTS:
                    req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: OmniCheck-NetCheck/1.0\r\n\r\n".encode("ascii")
                    sock.sendall(req)
                    data = sock.recv(512)
                    if data:
                        lines = data.decode("utf-8", errors="replace").splitlines()
                        picked = [ln.strip() for ln in lines if ln.startswith(("HTTP/", "Server:", "X-OmniCheck-"))][:3]
                        banner = " | ".join(picked) if picked else _clean_banner(data)
                else:
                    data = sock.recv(256)
                    if data:
                        banner = _clean_banner(data)
            except Exception:
                pass

        profile = PORT_PROFILES.get(port, {})
        return {
            "ip": ip,
            "port": port,
            "service": profile.get("service", f"TCP/{port}"),
            "banner": banner or "Banner yok (Sessiz servis)",
            "latency_ms": latency_ms,
        }
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


class PortScanner:
    CATEGORY = "Port & Servis Analizi"

    def __init__(self, timeout: float = 0.5, max_workers: int = 48):
        self.timeout = timeout
        self.max_workers = max_workers

    def scan_hosts(
        self,
        hosts: List[Dict[str, Any]],
        ports: List[int],
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Tuple[Dict[str, List[Dict[str, Any]]], List[NetFinding]]:
        """
        Scans specified ports across all discovered hosts in parallel.
        Mutates each host['open_ports'] and returns (open_ports_by_ip, findings).
        """
        findings: List[NetFinding] = []
        open_by_ip: Dict[str, List[Dict[str, Any]]] = {h["ip"]: [] for h in hosts}
        tasks = [(h["ip"], p) for h in hosts for p in ports]

        if log_cb:
            log_cb(f"[Port] {len(hosts)} cihazda {len(ports)} kritik port paralel taranıyor ({len(tasks)} kontrol)...")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {pool.submit(_probe_port, ip, p, self.timeout): (ip, p) for ip, p in tasks}
            for fut in concurrent.futures.as_completed(future_map):
                try:
                    res = fut.result()
                    if res:
                        open_by_ip[res["ip"]].append(res)
                except Exception:
                    pass

        for h in hosts:
            ip = h["ip"]
            open_list = sorted(open_by_ip.get(ip, []), key=lambda x: x["port"])
            open_by_ip[ip] = open_list
            h["open_ports"] = open_list

            risky_count = 0
            for item in open_list:
                port = item["port"]
                profile = PORT_PROFILES.get(
                    port,
                    {
                        "service": f"TCP/{port}",
                        "severity": "MEDIUM",
                        "mitre_id": "T1046",
                        "mitre_name": "Network Service Discovery",
                        "note": f"Beklenmeyen veya katalog dışı TCP/{port} portu açık.",
                    },
                )
                sev = profile["severity"]
                svc = profile["service"]
                mitre_id = profile["mitre_id"]
                mitre_name = profile["mitre_name"]

                if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                    risky_count += 1

                fw_cmd = build_firewall_block_cmd(port, svc) if sev in ("CRITICAL", "HIGH", "MEDIUM") else ""
                if log_cb and sev in ("CRITICAL", "HIGH"):
                    log_cb(f"  [!] AÇIK KRİTİK PORT: {ip}:{port} ({svc}) -> {sev}")

                findings.append(
                    NetFinding(
                        control_id=f"PORT-{ip.replace('.', '_')}-{port}",
                        category=self.CATEGORY,
                        title=f"Açık Port: {ip}:{port} ({svc})",
                        severity=sev,
                        finding_type="OPEN_PORT",
                        mitre_id=mitre_id,
                        mitre_name=mitre_name,
                        host=ip,
                        port=port,
                        summary=f"{ip}:{port} ({svc}) erişilebilir durumda. {profile['note']}",
                        evidence=(
                            f"Hedef IP : {ip}\n"
                            f"Port     : TCP/{port} ({svc})\n"
                            f"Gecikme  : {item['latency_ms']} ms\n"
                            f"Banner   : {item['banner']}"
                        ),
                        remediation=(
                            f"TCP/{port} ({svc}) servisi bu makinede zorunlu değilse kapatın veya Windows Defender Firewall "
                            "ile yalnızca yetkili IP adreslerine izin verin."
                            if sev in ("CRITICAL", "HIGH", "MEDIUM")
                            else "Servis beklenen ağ profiliyle uyumlu; erişim kurallarını periyodik gözden geçirin."
                        ),
                        remediation_code=fw_cmd,
                    )
                )

            if not open_list:
                findings.append(
                    NetFinding(
                        control_id=f"PORT-{ip.replace('.', '_')}-CLEAN",
                        category=self.CATEGORY,
                        title=f"{ip} — Taranan Kritik Portlar Kapalı",
                        severity="PASS",
                        finding_type="NET_PASS",
                        mitre_id="T1046",
                        mitre_name="Network Service Discovery",
                        host=ip,
                        summary=f"{ip} üzerinde taranan {len(ports)} porttan hiçbiri açık değil; dış ağ saldırı yüzeyi dar.",
                        evidence=f"Hedef: {ip}\nTaranan Portlar: {', '.join(str(p) for p in ports)}",
                        remediation="Ek aksiyon gerekmiyor.",
                    )
                )
            elif risky_count == 0:
                findings.append(
                    NetFinding(
                        control_id=f"PORT-{ip.replace('.', '_')}-SAFE",
                        category=self.CATEGORY,
                        title=f"{ip} — Yüksek Riskli Port Tespit Edilmedi",
                        severity="PASS",
                        finding_type="NET_PASS",
                        mitre_id="T1046",
                        mitre_name="Network Service Discovery",
                        host=ip,
                        summary=f"{ip} üzerinde {len(open_list)} açık port bulundu; hiçbiri Kritik/Yüksek risk sınıfında değil.",
                        evidence=f"Açık Portlar: {', '.join(str(x['port']) for x in open_list)}",
                        remediation="Ek aksiyon gerekmiyor.",
                    )
                )

        return open_by_ip, findings
