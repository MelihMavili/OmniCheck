"""
SQL Server Surface Area Reduction & Hardening Security Collector.
"""

from typing import List, Callable, Optional
from collector.db_executor import DBExecutor
from config.settings import SecurityFinding


class SQLHardeningCollector:
    CATEGORY = "SQL Sıkılaştırma"

    def __init__(self, db: DBExecutor):
        self.db = db

    def collect_all(self, log_cb: Optional[Callable[[str], None]] = None) -> List[SecurityFinding]:
        checks = [
            self._check_xp_cmdshell,
            self._check_risky_sp_configure,
            self._check_port_and_hide_instance,
            self._check_linked_servers,
            self._check_public_role_permissions,
            self._check_sql_version_eol,
        ]
        findings: List[SecurityFinding] = []
        for fn in checks:
            try:
                f = fn()
                findings.append(f)
                if log_cb:
                    log_cb(f"[{f.severity}] {f.control_id} - {f.title}")
            except Exception as exc:
                findings.append(
                    SecurityFinding(
                        control_id="SEC-HRD-ERR",
                        category=self.CATEGORY,
                        title=f"Kontrol Çalıştırılamadı ({fn.__name__})",
                        severity="INFO",
                        summary=f"Sorgu hatası: {exc}",
                    )
                )
        return findings

    def _check_xp_cmdshell(self) -> SecurityFinding:
        rows = self.db.execute_query(
            "SELECT CAST(value_in_use AS INT) AS val FROM sys.configurations WHERE name = 'xp_cmdshell';"
        )
        enabled = bool(rows and rows[0]["val"] == 1)
        if not enabled:
            return SecurityFinding(
                control_id="SEC-HRD-01",
                category=self.CATEGORY,
                title="xp_cmdshell Kapalı",
                severity="PASS",
                cis_ref="CIS SQL 2.15",
                summary="İşletim sistemi komut çalıştırma özelliği (xp_cmdshell) güvenli şekilde devre dışı.",
                evidence="xp_cmdshell value_in_use = 0",
            )
        return SecurityFinding(
            control_id="SEC-HRD-01",
            category=self.CATEGORY,
            title="xp_cmdshell Aktif Durumda!",
            severity="CRITICAL",
            cis_ref="CIS SQL 2.15",
            summary="xp_cmdshell aktif. SQL üzerinden doğrudan Windows komut satırı çalıştırılabilir; SQL Injection veya yetki ele geçirmede sunucunun tamamen ele geçirilmesine sebep olur.",
            evidence="xp_cmdshell value_in_use = 1",
            remediation="xp_cmdshell özelliğini acilen kapatın. İşletim sistemi görevleri için SQL Agent veya PowerShell tabanlı kontrollü görevler kullanın.",
            remediation_code="EXEC sp_configure 'show advanced options', 1; RECONFIGURE;\nEXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;",
        )

    def _check_risky_sp_configure(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT name, CAST(value_in_use AS INT) AS val
            FROM sys.configurations
            WHERE name IN (
                'Ad Hoc Distributed Queries',
                'Ole Automation Procedures',
                'clr enabled',
                'clr strict security',
                'Database Mail XPs',
                'remote access',
                'scan for startup procs',
                'cross db ownership chaining'
            );
            """
        )
        cfg = {str(r["name"]): int(r["val"]) for r in rows}
        risky_on: List[str] = []
        for k in [
            "Ad Hoc Distributed Queries",
            "Ole Automation Procedures",
            "clr enabled",
            "Database Mail XPs",
            "remote access",
            "scan for startup procs",
            "cross db ownership chaining",
        ]:
            if cfg.get(k, 0) == 1:
                risky_on.append(f"{k} = 1 (Açık)")
        if "clr strict security" in cfg and cfg["clr strict security"] == 0:
            risky_on.append("clr strict security = 0 (Kapalı - Riskli)")

        evidence = "\n".join(f"- {k}: {v}" for k, v in sorted(cfg.items()))
        if not risky_on:
            return SecurityFinding(
                control_id="SEC-HRD-02",
                category=self.CATEGORY,
                title="Yüzey Alanı (sp_configure) Ayarları Sıkılaştırılmış",
                severity="PASS",
                cis_ref="CIS SQL 2.1 - 2.8",
                summary="Riskli sunucu yapılandırma özellikleri (Ad Hoc Queries, OLE Automation, CLR vb.) güvenli değerlerde.",
                evidence=evidence,
            )

        high_risk = any(
            x.startswith(("Ole Automation", "Ad Hoc Distributed", "clr strict", "cross db"))
            for x in risky_on
        )
        remediation_cmds = ["EXEC sp_configure 'show advanced options', 1; RECONFIGURE;"]
        for item in risky_on:
            opt_name = item.split(" = ")[0]
            target_val = 1 if opt_name == "clr strict security" else 0
            remediation_cmds.append(f"EXEC sp_configure '{opt_name}', {target_val}; RECONFIGURE;")

        return SecurityFinding(
            control_id="SEC-HRD-02",
            category=self.CATEGORY,
            title=f"Riskli Sunucu Özellikleri Açık ({len(risky_on)} ayar)",
            severity="HIGH" if high_risk else "MEDIUM",
            cis_ref="CIS SQL 2.1 - 2.8",
            summary="Gereksiz veya yüksek riskli SQL Server özellikleri etkin: " + ", ".join(risky_on),
            evidence=evidence,
            remediation="Aktif olarak kullanılmayan tüm ileri düzey özellikleri kapatarak saldırı yüzeyini daraltın.",
            remediation_code="\n".join(remediation_cmds),
        )

    def _check_port_and_hide_instance(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT DISTINCT local_tcp_port
            FROM sys.dm_exec_connections
            WHERE local_tcp_port IS NOT NULL;
            """
        )
        ports = [int(r["local_tcp_port"]) for r in rows if r["local_tcp_port"]]
        uses_default = 1433 in ports
        port_text = ", ".join(str(p) for p in ports) if ports else "Shared Memory / Named Pipes"

        if uses_default:
            return SecurityFinding(
                control_id="SEC-HRD-03",
                category=self.CATEGORY,
                title="Varsayılan SQL Server Portu (1433) Kullanılıyor",
                severity="MEDIUM",
                cis_ref="CIS SQL 2.12",
                summary="SQL Server varsayılan 1433 TCP portundan dinliyor. Otomatik ağ taramaları ilk olarak 1433 portunu hedefler.",
                evidence=f"Aktif TCP Portları: {port_text}",
                remediation="Üretim ortamlarında standart dışı sabit bir TCP portu tanımlayın, Hide Instance seçeneğini açın ve yalnızca yetkili IP'lerden erişime izin verin.",
                remediation_code="-- SQL Server Configuration Manager -> SQL Server Network Configuration -> TCP/IP -> IPAll -> TCP Port değerini değiştirin ve servisi yeniden başlatın.",
            )
        return SecurityFinding(
            control_id="SEC-HRD-03",
            category=self.CATEGORY,
            title="Varsayılan 1433 Portu Kullanılmıyor",
            severity="PASS",
            cis_ref="CIS SQL 2.12",
            summary=f"Aktif bağlantılarda varsayılan 1433 portu tespit edilmedi (Tespit edilen: {port_text}).",
            evidence=f"Aktif TCP Portları: {port_text}",
        )

    def _check_linked_servers(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT s.name AS linked_server, s.provider, s.data_source,
                   ll.uses_self_credential, ll.remote_name
            FROM sys.servers s
            LEFT JOIN sys.linked_logins ll ON s.server_id = ll.server_id
            WHERE s.is_linked = 1;
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-HRD-04",
                category=self.CATEGORY,
                title="Linked Server Tanımı Yok",
                severity="PASS",
                cis_ref="CIS SQL 2.x",
                summary="Sunucuda dış sistemlere yönlendirilmiş Linked Server bulunmuyor.",
                evidence="Linked Server sayısı: 0",
            )
        risky = [
            r for r in rows
            if str(r.get("remote_name") or "").lower() in ("sa", "admin", "administrator")
        ]
        evidence = "\n".join(
            f"- {r['linked_server']} ({r['provider']}) -> {r['data_source']} | RemoteLogin={r.get('remote_name') or 'Self'}"
            for r in rows
        )
        if risky:
            return SecurityFinding(
                control_id="SEC-HRD-04",
                category=self.CATEGORY,
                title=f"Yüksek Yetkili Linked Server Eşlemesi ({len(risky)} adet)",
                severity="CRITICAL",
                cis_ref="CIS SQL 3.x",
                summary="Bir veya daha fazla Linked Server uzak sunucuya 'sa' / yönetici hesabı ile bağlanacak şekilde yapılandırılmış (Yanal hareket / Lateral Movement riski).",
                evidence=evidence,
                remediation="Linked Server bağlantılarında 'sa' yerine sadece ilgili tablo/prosedürlere yetkili kısıtlı bir hesap kullanın.",
                remediation_code="-- İlgili Linked Server login eşlemesini kısıtlı bir hesapla güncelleyin:\nEXEC sp_addlinkedsrvlogin @rmtsrvname = N'LinkedServerAdi', @useself = N'False', @rmtuser = N'kisitli_servis_hesabi', @rmtpassword = N'GucluSifre!';",
            )
        return SecurityFinding(
            control_id="SEC-HRD-04",
            category=self.CATEGORY,
            title=f"Linked Server Mevcut ({len(rows)} adet) — İnceleme Önerilir",
            severity="LOW",
            cis_ref="CIS SQL 3.x",
            summary=f"{len(rows)} adet Linked Server tanımlı. RPC Out ve kullanıcı eşlemelerinin en az yetki ilkesine uygunluğu düzenli kontrol edilmelidir.",
            evidence=evidence,
            remediation="Kullanılmayan Linked Server tanımlarını kaldırın, aktif olanlarda RPC Out yalnızca gerekliyse açık bırakın.",
        )

    def _check_public_role_permissions(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT permission_name, class_desc, state_desc
            FROM sys.server_permissions
            WHERE grantee_principal_id = SUSER_ID('public')
              AND state IN ('G', 'W')
              AND NOT (state = 'G' AND permission_name = 'VIEW ANY DATABASE' AND class_desc = 'SERVER')
              AND NOT (state = 'G' AND permission_name = 'CONNECT' AND class_desc = 'ENDPOINT');
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-HRD-05",
                category=self.CATEGORY,
                title="'public' Sunucu Rolü Ekstra İzin İçermiyor",
                severity="PASS",
                cis_ref="CIS SQL 3.8",
                summary="'public' sunucu rolüne varsayılan dışı ekstra yetki atanmamış.",
                evidence="Ekstra public rol izni: 0",
            )
        evidence = "\n".join(
            f"- {r['state_desc']} {r['permission_name']} ON {r['class_desc']}"
            for r in rows[:25]
        )
        return SecurityFinding(
            control_id="SEC-HRD-05",
            category=self.CATEGORY,
            title=f"'public' Sunucu Rolüne Fazla Yetki Verilmiş ({len(rows)} izin)",
            severity="HIGH",
            cis_ref="CIS SQL 3.8",
            summary="Sunucuya bağlanan her login otomatik olarak 'public' rolünün üyesidir. Bu role verilen ekstra izinler tüm kullanıcılara açılır.",
            evidence=evidence,
            remediation="'public' rolüne verilmiş gereksiz sunucu düzeyindeki izinleri geri alın.",
            remediation_code="\n".join(
                f"REVOKE {r['permission_name']} FROM [public];" for r in rows[:5]
            ),
        )

    def _check_sql_version_eol(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT
                CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(128)) AS ver,
                CAST(SERVERPROPERTY('ProductLevel') AS NVARCHAR(128)) AS lvl,
                CAST(SERVERPROPERTY('Edition') AS NVARCHAR(256)) AS edition;
            """
        )
        ver = str(rows[0]["ver"]) if rows else ""
        lvl = str(rows[0]["lvl"]) if rows else ""
        edition = str(rows[0]["edition"]) if rows else ""
        major = int(ver.split(".")[0]) if ver and ver.split(".")[0].isdigit() else 0

        # Major versions: 11=2012 (EOL), 12=2014 (EOL), 13=2016 (Extended EOL 2026), 14=2017, 15=2019, 16=2022
        if major and major <= 12:
            return SecurityFinding(
                control_id="SEC-HRD-06",
                category=self.CATEGORY,
                title=f"Destek Dışı (EOL) SQL Server Sürümü ({ver})",
                severity="CRITICAL",
                cis_ref="CIS SQL 1.1",
                summary=f"SQL Server sürümü ({ver} {lvl}) Microsoft güvenlik güncellemesi desteğini yitirmiş (End of Life). Bilinen zafiyetler için yama yayınlanmamaktadır.",
                evidence=f"ProductVersion: {ver} | ProductLevel: {lvl} | Edition: {edition}",
                remediation="Desteklenen güncel bir SQL Server sürümüne (SQL Server 2019 / 2022+) geçiş planlayın.",
            )
        if major == 13:
            return SecurityFinding(
                control_id="SEC-HRD-06",
                category=self.CATEGORY,
                title=f"Eski SQL Server Sürümü (2016 — {ver})",
                severity="MEDIUM",
                cis_ref="CIS SQL 1.1",
                summary=f"SQL Server 2016 ({ver} {lvl}) genişletilmiş destek sonuna yaklaşmış/ulaşmıştır.",
                evidence=f"ProductVersion: {ver} | ProductLevel: {lvl} | Edition: {edition}",
                remediation="En güncel Service Pack / güvenlik yamalarını uygulayın ve yeni sürüme yükseltme planlayın.",
            )
        return SecurityFinding(
            control_id="SEC-HRD-06",
            category=self.CATEGORY,
            title=f"SQL Server Sürümü Desteklenen Aralıkta ({ver} {lvl})",
            severity="PASS",
            cis_ref="CIS SQL 1.1",
            summary=f"Desteklenen SQL Server sürümü tespit edildi ({ver} {lvl} - {edition}). Güncel CU (Cumulative Update) takibi önerilir.",
            evidence=f"ProductVersion: {ver} | ProductLevel: {lvl} | Edition: {edition}",
        )
