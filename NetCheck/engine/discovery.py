"""
Local Subnet & ARP Host Discovery Engine for OmniCheck NetCheck.
Uses ScopeGuard-validated private networks only, Windows 'arp -a', and fast parallel reachability checks.
Also detects live ARP duplicate-MAC anomalies (ARP Spoofing / MITM suspicion).
"""

import concurrent.futures
import getpass
import ipaddress
import os
import platform
import re
import socket
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.settings import NetFinding, ScopeGuard


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\S+)"
)


def detect_local_ipv4() -> str:
    """Detects the primary local private IPv4 address without sending external traffic."""
    for probe_ip in ("10.255.255.255", "192.168.255.255", "172.16.255.255"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((probe_ip, 1))
                ip = s.getsockname()[0]
                if ScopeGuard.is_ip_allowed(ip) and not ip.startswith("127."):
                    return ip
        except Exception:
            continue
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ScopeGuard.is_ip_allowed(ip):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def detect_local_subnet() -> str:
    """Returns the local /24 CIDR for the detected private IPv4 (or 127.0.0.1 if loopback)."""
    local_ip = detect_local_ipv4()
    if local_ip.startswith("127."):
        return "127.0.0.1"
    net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return str(net)


def get_host_metadata() -> Dict[str, Any]:
    local_ip = detect_local_ipv4()
    return {
        "host": socket.gethostname(),
        "os": f"{platform.system()}-{platform.release()}-{platform.version()}",
        "user": getpass.getuser(),
        "local_ip": local_ip,
        "local_subnet": detect_local_subnet(),
    }


def _normalize_mac(mac: str) -> str:
    return mac.strip().replace("-", ":").upper()


INTERFACE_RE = re.compile(r"^\s*(?:Interface|Arabirim)\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)


def read_arp_table() -> List[Dict[str, str]]:
    """Reads OS ARP cache via 'arp -a' and returns private unicast IPv4 entries grouped by interface."""
    entries: List[Dict[str, str]] = []
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        output = proc.stdout or ""
    except Exception:
        return entries

    current_iface = "default"
    seen_triples = set()
    for line in output.splitlines():
        im = INTERFACE_RE.match(line)
        if im:
            current_iface = im.group(1)
            continue
        m = ARP_LINE_RE.match(line)
        if not m:
            continue
        ip_str, raw_mac, arp_type = m.group(1), m.group(2), m.group(3)
        mac = _normalize_mac(raw_mac)
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if mac.startswith("01:00:5E") or mac.startswith("33:33:"):
            continue
        if not ScopeGuard.is_ip_allowed(ip_str):
            continue
        if ip_str.endswith(".255") or ip_str.endswith(".0"):
            continue
        triple = (current_iface, ip_str, mac)
        if triple in seen_triples:
            continue
        seen_triples.add(triple)
        entries.append(
            {
                "interface": current_iface,
                "ip": ip_str,
                "mac": mac,
                "arp_type": arp_type.lower(),
            }
        )
    return entries


def _ping_host(ip: str, timeout_ms: int = 250) -> bool:
    """Fast single-packet Windows/POSIX ping to populate ARP table and check liveness."""
    if ip.startswith("127."):
        return True
    is_win = os.name == "nt"
    cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=1.5,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _reverse_dns(ip: str) -> str:
    if ip == "127.0.0.1":
        return socket.gethostname()
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return "-"


class NetworkDiscovery:
    CATEGORY = "Alt Ağ Keşfi & ARP"

    def discover(
        self,
        candidate_ips: List[str],
        do_subnet_sweep: bool = False,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Tuple[List[Dict[str, Any]], List[NetFinding]]:
        """
        Discovers active hosts within ScopeGuard-approved IPs.
        Returns (discovered_hosts, discovery_findings).
        Each host dict: {ip, mac, hostname, arp_type, alive, open_ports: []}
        """
        findings: List[NetFinding] = []
        allowed_set = set(candidate_ips)
        alive_ips = set()

        # Always consider explicit single-host targets (<= 8 IPs) alive/scannable
        if len(candidate_ips) <= 8:
            for ip in candidate_ips:
                alive_ips.add(ip)

        if do_subnet_sweep or len(candidate_ips) > 8:
            if log_cb:
                log_cb(f"[Keşif] {len(candidate_ips)} yerel IP için paralel erişilebilirlik taraması başlıyor...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
                future_map = {pool.submit(_ping_host, ip, 250): ip for ip in candidate_ips}
                for fut in concurrent.futures.as_completed(future_map):
                    ip = future_map[fut]
                    try:
                        if fut.result():
                            alive_ips.add(ip)
                    except Exception:
                        pass

        # Read fresh ARP table after sweep
        arp_entries = read_arp_table()
        arp_by_ip: Dict[str, Dict[str, str]] = {}
        iface_mac_to_ips: Dict[Tuple[str, str], List[str]] = {}

        for entry in arp_entries:
            ip = entry["ip"]
            mac = entry["mac"]
            iface = entry.get("interface", "default")
            arp_by_ip[ip] = entry
            if entry.get("arp_type", "").startswith(("dyn", "din")):
                key = (iface, mac)
                iface_mac_to_ips.setdefault(key, [])
                if ip not in iface_mac_to_ips[key]:
                    iface_mac_to_ips[key].append(ip)
            if ip in allowed_set:
                alive_ips.add(ip)

        # Live ARP Spoofing / Duplicate MAC check per interface across dynamic ARP entries
        for (iface, mac), ips in iface_mac_to_ips.items():
            if len(ips) > 1:
                findings.append(
                    NetFinding(
                        control_id=f"ARP-DUP-{mac.replace(':', '')[-6:]}",
                        category=self.CATEGORY,
                        title=f"Canlı ARP Tablosunda Çoklu IP — Aynı MAC ({mac})",
                        severity="CRITICAL",
                        finding_type="ARP_SPOOFING",
                        mitre_id="T1557.002",
                        mitre_name="Adversary-in-the-Middle: ARP Cache Poisoning",
                        host=", ".join(ips),
                        summary=(
                            f"Aynı fiziksel MAC adresi ({mac}) aynı ağ arayüzünde ({iface}) birden fazla aktif IP "
                            f"adresine ({', '.join(ips)}) eşlenmiş görünüyor. Bu durum ARP Spoofing / MITM belirtisi olabilir."
                        ),
                        evidence=f"Arayüz     : {iface}\nMAC Adresi : {mac}\nEşlenen IP'ler: {', '.join(ips)}\nKaynak     : Windows arp -a (dinamik tablo)",
                        remediation=(
                            "İlgili cihazları ve ağ anahtarını (switch) inceleyin, statik ARP girdisi uygulayın "
                            "ve switch üzerinde Dynamic ARP Inspection (DAI) özelliğini etkinleştirin."
                        ),
                        remediation_code="arp -a\n# Şüpheli ARP önbelleğini temizlemek için (Yönetici PowerShell):\nnetsh interface ip delete arpcache",
                    )
                )

        # Build sorted host list with parallel reverse-DNS resolution
        local_ip = detect_local_ipv4()
        final_ips = sorted(alive_ips, key=lambda s: tuple(int(p) for p in s.split(".")))
        if not final_ips and candidate_ips:
            final_ips = [candidate_ips[0]]

        hostnames: Dict[str, str] = {}
        if len(final_ips) <= 32:
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as dns_pool:
                dns_futs = {dns_pool.submit(_reverse_dns, ip): ip for ip in final_ips}
                for fut in concurrent.futures.as_completed(dns_futs):
                    ip_key = dns_futs[fut]
                    try:
                        hostnames[ip_key] = fut.result()
                    except Exception:
                        hostnames[ip_key] = "-"

        hosts: List[Dict[str, Any]] = []
        for ip in final_ips:
            arp_info = arp_by_ip.get(ip, {})
            mac = arp_info.get("mac", "LOCAL-HOST" if ip in ("127.0.0.1", local_ip) else "BİLİNMİYOR")
            hosts.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostnames.get(ip, "-"),
                    "arp_type": arp_info.get("arp_type", "local" if ip in ("127.0.0.1", local_ip) else "direct"),
                    "alive": True,
                    "open_ports": [],
                }
            )

        if log_cb:
            log_cb(f"[Keşif] Toplam {len(hosts)} aktif yerel cihaz envantere alındı (ARP girdisi: {len(arp_entries)}).")

        findings.append(
            NetFinding(
                control_id="NET-DISC-01",
                category=self.CATEGORY,
                title=f"Yerel Alt Ağ Cihaz Envanteri ({len(hosts)} Aktif Cihaz)",
                severity="INFO",
                finding_type="NET_INFO",
                mitre_id="T1018",
                mitre_name="Remote System Discovery",
                host=", ".join(h["ip"] for h in hosts[:5]) + ("..." if len(hosts) > 5 else ""),
                summary=(
                    f"ScopeGuard onaylı özel ağ kapsamında {len(hosts)} aktif cihaz tespit edildi "
                    f"(OS ARP tablosunda toplam {len(arp_entries)} özel ağ komşusu görüntülendi)."
                ),
                evidence="\n".join(
                    f"{h['ip']:<16} | MAC: {h['mac']:<18} | Host: {h['hostname']}" for h in hosts[:25]
                ),
                remediation="Envanteri doğrulayıp 'Baseline Olarak Onayla' ile onaylı ağ referansını kaydedin.",
            )
        )
        return hosts, findings
