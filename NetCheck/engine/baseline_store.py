"""
SQLite Baseline, Configuration Drift, ARP Spoofing Detection, and Canary Audit Store.
Persists approved network baselines in NetCheck/data/baseline.db.
"""

import os
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from config.settings import NetFinding, PORT_PROFILES, build_firewall_block_cmd


PLACEHOLDER_MACS = {"", "BİLİNMİYOR", "LOCAL-HOST", "UNKNOWN", "-"}


class BaselineStore:
    CATEGORY_DRIFT = "Yapılandırma Sapması (Drift) & ARP"

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS baseline_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS baseline_hosts (
                    ip TEXT PRIMARY KEY,
                    mac TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS baseline_ports (
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    service TEXT NOT NULL,
                    banner TEXT NOT NULL,
                    PRIMARY KEY (ip, port)
                );
                CREATE TABLE IF NOT EXISTS canary_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    canary_port INTEGER NOT NULL,
                    source_ip TEXT NOT NULL,
                    source_port INTEGER NOT NULL,
                    payload_text TEXT NOT NULL,
                    payload_hex TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target_spec TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    host_count INTEGER NOT NULL,
                    open_port_count INTEGER NOT NULL,
                    drift_count INTEGER NOT NULL
                );
                """
            )

    def has_baseline(self) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM baseline_meta WHERE key = 'approved_at'").fetchone()
            return row is not None

    def get_baseline_summary(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM baseline_meta").fetchall()
            meta = {r["key"]: r["value"] for r in rows}
            host_cnt = conn.execute("SELECT COUNT(*) AS c FROM baseline_hosts").fetchone()["c"]
            port_cnt = conn.execute("SELECT COUNT(*) AS c FROM baseline_ports").fetchone()["c"]
            return {
                "exists": "approved_at" in meta,
                "approved_at": meta.get("approved_at", "-"),
                "target_spec": meta.get("target_spec", "-"),
                "host_count": int(host_cnt),
                "port_count": int(port_cnt),
            }

    def save_baseline(self, hosts: List[Dict[str, Any]], target_spec: str) -> Dict[str, Any]:
        """Saves current discovered hosts, MACs, and open ports as the approved baseline."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        port_count = 0
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM baseline_hosts")
            conn.execute("DELETE FROM baseline_ports")
            for h in hosts:
                ip = str(h.get("ip", ""))
                mac = str(h.get("mac", "BİLİNMİYOR"))
                hostname = str(h.get("hostname", "-"))
                conn.execute(
                    "INSERT OR REPLACE INTO baseline_hosts (ip, mac, hostname, updated_at) VALUES (?, ?, ?, ?)",
                    (ip, mac, hostname, now),
                )
                for p in h.get("open_ports", []):
                    port_count += 1
                    conn.execute(
                        "INSERT OR REPLACE INTO baseline_ports (ip, port, service, banner) VALUES (?, ?, ?, ?)",
                        (
                            ip,
                            int(p["port"]),
                            str(p.get("service", f"TCP/{p['port']}")),
                            str(p.get("banner", ""))[:200],
                        ),
                    )
            for k, v in (
                ("approved_at", now),
                ("target_spec", target_spec),
                ("host_count", str(len(hosts))),
                ("port_count", str(port_count)),
            ):
                conn.execute("INSERT OR REPLACE INTO baseline_meta (key, value) VALUES (?, ?)", (k, v))

        return {
            "exists": True,
            "approved_at": now,
            "target_spec": target_spec,
            "host_count": len(hosts),
            "port_count": port_count,
        }

    def compare_drift(self, hosts: List[Dict[str, Any]]) -> Tuple[List[NetFinding], Dict[str, int]]:
        """
        Compares current scan against approved SQLite baseline:
          - New open port not in baseline     -> CRITICAL (DRIFT_NEW_PORT, T1046)
          - New unknown device / MAC          -> HIGH     (DRIFT_ROGUE_HOST, T1200)
          - Same IP mapped to different MAC   -> CRITICAL (ARP_SPOOFING, T1557.002)
        """
        stats = {"new_ports": 0, "rogue_hosts": 0, "arp_spoofs": 0, "closed_ports": 0}
        findings: List[NetFinding] = []

        if not self.has_baseline():
            findings.append(
                NetFinding(
                    control_id="DRIFT-INIT",
                    category=self.CATEGORY_DRIFT,
                    title="Onaylı Ağ Referansı (Baseline) Henüz Kaydedilmedi",
                    severity="INFO",
                    finding_type="NET_INFO",
                    summary=(
                        "Yerel SQLite veritabanında (baseline.db) onaylanmış bir referans tarama yok. "
                        "Mevcut taramayı 'Baseline Olarak Onayla' (veya CLI '--save-baseline') ile kaydederek "
                        "sonraki taramalarda yeni port, Rogue Host ve ARP Spoofing sapmalarını otomatik yakalayabilirsiniz."
                    ),
                    evidence=f"Veritabanı: {self.db_path}",
                    remediation="Onaylı tarama durumunu baseline olarak kaydedin.",
                )
            )
            return findings, stats

        with self._lock, self._connect() as conn:
            base_host_rows = conn.execute("SELECT ip, mac, hostname FROM baseline_hosts").fetchall()
            base_port_rows = conn.execute("SELECT ip, port, service FROM baseline_ports").fetchall()
            meta_row = conn.execute("SELECT value FROM baseline_meta WHERE key = 'approved_at'").fetchone()
            approved_at = meta_row["value"] if meta_row else "-"

        base_hosts = {r["ip"]: {"mac": r["mac"], "hostname": r["hostname"]} for r in base_host_rows}
        base_macs = {r["mac"] for r in base_host_rows if r["mac"] not in PLACEHOLDER_MACS}
        base_ports = {(r["ip"], int(r["port"])): r["service"] for r in base_port_rows}

        current_ports = set()

        for h in hosts:
            ip = h["ip"]
            cur_mac = str(h.get("mac", "BİLİNMİYOR"))
            hostname = str(h.get("hostname", "-"))

            if ip in base_hosts:
                old_mac = base_hosts[ip]["mac"]
                # 1. ARP Spoofing / MITM suspicion (same IP, different real MAC)
                if (
                    old_mac not in PLACEHOLDER_MACS
                    and cur_mac not in PLACEHOLDER_MACS
                    and old_mac.upper() != cur_mac.upper()
                ):
                    stats["arp_spoofs"] += 1
                    findings.append(
                        NetFinding(
                            control_id=f"ARP-SPOOF-{ip.replace('.', '_')}",
                            category=self.CATEGORY_DRIFT,
                            title=f"ARP SPOOFING / MITM ŞÜPHESİ: {ip} MAC Adresi Değişti!",
                            severity="CRITICAL",
                            finding_type="ARP_SPOOFING",
                            mitre_id="T1557.002",
                            mitre_name="Adversary-in-the-Middle: ARP Cache Poisoning",
                            host=ip,
                            summary=(
                                f"Onaylı baseline ({approved_at}) kaydında {ip} adresine ait MAC '{old_mac}' iken "
                                f"şu an '{cur_mac}' olarak görünmektedir! Bu durum ağda ARP Spoofing / MITM "
                                "saldırısı veya izinsiz cihaz değişimi belirtisidir."
                            ),
                            evidence=(
                                f"Hedef IP       : {ip}\n"
                                f"Baseline MAC   : {old_mac}\n"
                                f"Güncel MAC     : {cur_mac}\n"
                                f"Baseline Tarih : {approved_at}"
                            ),
                            remediation=(
                                "Fiziksel cihazı doğrulayın; izinsiz ise switch portunu kapatın, ARP önbelleğini "
                                "temizleyin ve ağ anahtarında Dynamic ARP Inspection (DAI) etkinleştirin."
                            ),
                            remediation_code=(
                                f"# Şüpheli ARP kaydını incele ve önbelleği temizle (Yönetici PowerShell):\n"
                                f"arp -a {ip}\n"
                                f"netsh interface ip delete arpcache"
                            ),
                        )
                    )
            else:
                # 2. Rogue Host (new device / unseen MAC)
                is_new_mac = cur_mac in PLACEHOLDER_MACS or cur_mac not in base_macs
                if is_new_mac:
                    stats["rogue_hosts"] += 1
                    findings.append(
                        NetFinding(
                            control_id=f"DRIFT-HOST-{ip.replace('.', '_')}",
                            category=self.CATEGORY_DRIFT,
                            title=f"İZİNSİZ / YENİ CİHAZ (Rogue Host): {ip} ({cur_mac})",
                            severity="HIGH",
                            finding_type="DRIFT_ROGUE_HOST",
                            mitre_id="T1200",
                            mitre_name="Hardware Additions / Unauthorized Device",
                            host=ip,
                            summary=(
                                f"Onaylı ağ referansında ({approved_at}) bulunmayan yeni bir cihaz "
                                f"(IP: {ip}, MAC: {cur_mac}, Host: {hostname}) yerel ağda tespit edildi."
                            ),
                            evidence=(
                                f"Yeni Cihaz IP  : {ip}\n"
                                f"MAC Adresi     : {cur_mac}\n"
                                f"Hostname       : {hostname}\n"
                                f"Baseline Tarih : {approved_at}"
                            ),
                            remediation=(
                                "Cihaz kurum içi yetkili bir varlık değilse ağ erişimini (802.1X / MAC filtreleme / "
                                "Firewall) engelleyin; yetkili yeni cihaz ise Baseline'ı güncelleyin."
                            ),
                            remediation_code=(
                                f'New-NetFirewallRule -DisplayName "OmniCheck-Block-RogueHost-{ip}" '
                                f"-Direction Inbound -RemoteAddress {ip} -Action Block"
                            ),
                        )
                    )

            # 3. Newly opened ports compared to baseline
            for p_item in h.get("open_ports", []):
                port = int(p_item["port"])
                current_ports.add((ip, port))
                if (ip, port) not in base_ports:
                    stats["new_ports"] += 1
                    profile = PORT_PROFILES.get(port, {})
                    svc = p_item.get("service") or profile.get("service", f"TCP/{port}")
                    mitre_id = profile.get("mitre_id", "T1046")
                    mitre_name = profile.get("mitre_name", "Network Service Discovery")
                    findings.append(
                        NetFinding(
                            control_id=f"DRIFT-PORT-{ip.replace('.', '_')}-{port}",
                            category=self.CATEGORY_DRIFT,
                            title=f"YAPILANDIRMA SAPMASI (Yeni Açılan Port): {ip}:{port} ({svc})",
                            severity="CRITICAL",
                            finding_type="DRIFT_NEW_PORT",
                            mitre_id=mitre_id,
                            mitre_name=mitre_name,
                            host=ip,
                            port=port,
                            summary=(
                                f"Onaylı baseline ({approved_at}) kaydında kapalı olan {ip}:{port} ({svc}) portu "
                                "yeni açılmış! Yetkisiz servis başlatılmış veya güvenlik duvarı kuralı gevşetilmiş olabilir."
                            ),
                            evidence=(
                                f"Hedef          : {ip}:{port} ({svc})\n"
                                f"Banner         : {p_item.get('banner', '-')}\n"
                                f"Baseline Tarih : {approved_at}"
                            ),
                            remediation=(
                                f"Değişiklik onaylı değilse TCP/{port} portunu Windows Firewall ile kapatın "
                                "ve ilgili süreci (netstat -ano) denetleyin."
                            ),
                            remediation_code=build_firewall_block_cmd(port, svc),
                        )
                    )

        # Informational note for ports that closed since baseline (only for scanned hosts)
        scanned_ips = {h["ip"] for h in hosts}
        closed_list = [
            f"{ip}:{port} ({svc})"
            for (ip, port), svc in base_ports.items()
            if ip in scanned_ips and (ip, port) not in current_ports
        ]
        stats["closed_ports"] = len(closed_list)
        if closed_list:
            findings.append(
                NetFinding(
                    control_id="DRIFT-CLOSED",
                    category=self.CATEGORY_DRIFT,
                    title=f"Baseline'dan Bu Yana Kapanan Portlar ({len(closed_list)} adet)",
                    severity="INFO",
                    finding_type="NET_INFO",
                    summary="Önceki onaylı taramada açık olan bazı portlar şu an kapalı durumda (saldırı yüzeyi daraldı).",
                    evidence="\n".join(closed_list),
                    remediation="Kapanan servisler planlıysa Baseline'ı güncelleyebilirsiniz.",
                )
            )

        if stats["new_ports"] == 0 and stats["rogue_hosts"] == 0 and stats["arp_spoofs"] == 0:
            findings.append(
                NetFinding(
                    control_id="DRIFT-OK",
                    category=self.CATEGORY_DRIFT,
                    title="Yapılandırma Sapması (Drift) & ARP Kontrolü Temiz",
                    severity="PASS",
                    finding_type="NET_PASS",
                    mitre_id="T1557.002",
                    mitre_name="ARP Cache Poisoning / Drift Monitoring",
                    summary=(
                        f"Onaylı referans ({approved_at}) ile karşılaştırmada yeni açılan kritik port, "
                        "izinsiz cihaz (Rogue Host) veya ARP Spoofing anomalisi tespit edilmedi."
                    ),
                    evidence=f"Baseline Tarihi: {approved_at}\nTaranan Cihaz: {len(hosts)}",
                    remediation="Ek aksiyon gerekmiyor.",
                )
            )

        return findings, stats

    def record_canary_event(self, ev: Dict[str, Any]) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO canary_events (timestamp, canary_port, source_ip, source_port, payload_text, payload_hex)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(ev.get("timestamp", "")),
                    int(ev.get("canary_port", 0)),
                    str(ev.get("source_ip", "")),
                    int(ev.get("source_port", 0)),
                    str(ev.get("payload_text", "")),
                    str(ev.get("payload_hex", "")),
                ),
            )
            return int(cur.lastrowid or 0)

    def get_recent_canary_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, canary_port, source_ip, source_port, payload_text, payload_hex
                FROM canary_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_canary_events(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM canary_events")

    def record_scan_history(
        self,
        target_spec: str,
        score: int,
        host_count: int,
        open_port_count: int,
        drift_count: int,
    ) -> None:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_history (timestamp, target_spec, score, host_count, open_port_count, drift_count)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now, target_spec, int(score), int(host_count), int(open_port_count), int(drift_count)),
            )
