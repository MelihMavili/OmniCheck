"""
SQL Server Encryption & Auditing Security Collector.
"""

from typing import List, Callable, Optional
from collector.db_executor import DBExecutor
from config.settings import SecurityFinding


class SQLAuditCollector:
    CATEGORY = "SQL Şifreleme & Denetim"

    def __init__(self, db: DBExecutor):
        self.db = db

    def collect_all(self, log_cb: Optional[Callable[[str], None]] = None) -> List[SecurityFinding]:
        checks = [
            self._check_connection_encryption,
            self._check_tde_encryption,
            self._check_backup_encryption,
            self._check_login_auditing_and_audits,
            self._check_default_trace_and_errorlogs,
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
                        control_id="SEC-AUD-ERR",
                        category=self.CATEGORY,
                        title=f"Kontrol Çalıştırılamadı ({fn.__name__})",
                        severity="INFO",
                        summary=f"Sorgu hatası: {exc}",
                    )
                )
        return findings

    def _check_connection_encryption(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT encrypt_option, COUNT(*) AS cnt
            FROM sys.dm_exec_connections
            GROUP BY encrypt_option;
            """
        )
        counts = {str(r["encrypt_option"]).upper(): int(r["cnt"]) for r in rows}
        unencrypted = counts.get("FALSE", 0)
        encrypted = counts.get("TRUE", 0)

        if unencrypted == 0 and encrypted > 0:
            return SecurityFinding(
                control_id="SEC-AUD-01",
                category=self.CATEGORY,
                title="Tüm Aktif Bağlantılar TLS ile Şifreli",
                severity="PASS",
                cis_ref="CIS SQL 7.x",
                summary=f"Aktif {encrypted} bağlantının tamamı şifreli kanal üzerinden iletişim kuruyor.",
                evidence=f"Şifreli: {encrypted} | Şifresiz: {unencrypted}",
            )
        return SecurityFinding(
            control_id="SEC-AUD-01",
            category=self.CATEGORY,
            title=f"Şifresiz SQL Bağlantıları Mevcut ({unencrypted} bağlantı)",
            severity="HIGH",
            cis_ref="CIS SQL 7.x",
            summary=f"Aktif bağlantılardan {unencrypted} tanesi şifresiz (plaintext) çalışıyor. Ağ dinleme (sniffing / MITM) riski bulunur.",
            evidence=f"Şifreli Bağlantı: {encrypted} | Şifresiz Bağlantı: {unencrypted}",
            remediation="SQL Server Configuration Manager üzerinden geçerli bir TLS sertifikası tanımlayıp 'Force Encryption = Yes' ayarını açın.",
            remediation_code="-- SQL Server Configuration Manager -> Protocols for MSSQLSERVER -> Properties -> Flags -> Force Encryption = Yes",
        )

    def _check_tde_encryption(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT d.name,
                   ISNULL(e.encryption_state, 0) AS encryption_state
            FROM sys.databases d
            LEFT JOIN sys.dm_database_encryption_keys e ON d.database_id = e.database_id
            WHERE d.database_id > 4 AND d.state = 0;
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-AUD-02",
                category=self.CATEGORY,
                title="Kullanıcı Veritabanı Bulunamadı (TDE)",
                severity="INFO",
                cis_ref="CIS SQL 7.1",
                summary="Sistem veritabanları dışında aktif kullanıcı veritabanı yok.",
            )
        encrypted_dbs = [r["name"] for r in rows if int(r["encryption_state"]) == 3]
        unencrypted_dbs = [r["name"] for r in rows if int(r["encryption_state"]) != 3]

        if not unencrypted_dbs:
            return SecurityFinding(
                control_id="SEC-AUD-02",
                category=self.CATEGORY,
                title="Tüm Kullanıcı Veritabanlarında TDE Aktif",
                severity="PASS",
                cis_ref="CIS SQL 7.1",
                summary=f"Taranan {len(encrypted_dbs)} kullanıcı veritabanının tamamı TDE (Transparent Data Encryption) ile şifreli.",
                evidence="Şifreli DB'ler: " + ", ".join(encrypted_dbs),
            )
        return SecurityFinding(
            control_id="SEC-AUD-02",
            category=self.CATEGORY,
            title=f"TDE Şifrelemesi Kapalı Veritabanları ({len(unencrypted_dbs)} / {len(rows)})",
            severity="MEDIUM",
            cis_ref="CIS SQL 7.1",
            summary=f"{len(unencrypted_dbs)} kullanıcı veritabanında TDE (disk düzeyinde şifreleme) etkin değil. Veri/yedek dosyalarının fiziksel çalınması durumunda veriler okunabilir.",
            evidence=(
                f"Şifreli ({len(encrypted_dbs)}): {', '.join(encrypted_dbs) or 'Yok'}\n"
                f"Şifresiz ({len(unencrypted_dbs)}): {', '.join(unencrypted_dbs[:25])}"
            ),
            remediation="Hassas veri (KVKK/GDPR/Finans) barındıran veritabanlarında TDE etkinleştirin ve sertifika yedeğini güvenli ayrı bir ortamda saklayın.",
            remediation_code="-- Master DB'de sertifika oluşturduktan sonra:\nUSE [HedefDB];\nCREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_256 ENCRYPTION BY SERVER CERTIFICATE [TDE_Cert];\nALTER DATABASE [HedefDB] SET ENCRYPTION ON;",
        )

    def _check_backup_encryption(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT TOP 15 database_name, backup_finish_date, encryptor_type
            FROM msdb.dbo.backupset
            WHERE type = 'D' AND database_name NOT IN ('master', 'model', 'msdb')
            ORDER BY backup_finish_date DESC;
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-AUD-03",
                category=self.CATEGORY,
                title="Yakın Dönem Full Yedek Kaydı Bulunamadı",
                severity="MEDIUM",
                cis_ref="CIS SQL 7.x",
                summary="msdb.dbo.backupset içinde kullanıcı veritabanlarına ait Full (D) yedek kaydı bulunamadı.",
                remediation="Düzenli ve şifreli yedekleme stratejisi oluşturun.",
            )
        unencrypted = [r for r in rows if not r.get("encryptor_type")]
        evidence = "\n".join(
            f"- {r['database_name']} | {r['backup_finish_date']} | Şifreleme: {r.get('encryptor_type') or 'YOK'}"
            for r in rows
        )
        if not unencrypted:
            return SecurityFinding(
                control_id="SEC-AUD-03",
                category=self.CATEGORY,
                title="Son Alınan Yedekler Şifreli",
                severity="PASS",
                cis_ref="CIS SQL 7.x",
                summary="Son alınan tüm Full veritabanı yedekleri şifrelenmiş durumda.",
                evidence=evidence,
            )
        return SecurityFinding(
            control_id="SEC-AUD-03",
            category=self.CATEGORY,
            title=f"Şifresiz Veritabanı Yedekleri Tespit Edildi ({len(unencrypted)}/{len(rows)})",
            severity="MEDIUM",
            cis_ref="CIS SQL 7.x",
            summary=f"Son {len(rows)} Full yedekten {len(unencrypted)} tanesi şifresiz alınmış. Yedek dosyalarına erişen kişi tüm veriyi geri yükleyebilir.",
            evidence=evidence,
            remediation="Yedekleme job'larına WITH ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = ...) parametresini ekleyin.",
            remediation_code="BACKUP DATABASE [HedefDB] TO DISK = N'D:\\Backups\\HedefDB.bak'\nWITH COMPRESSION, ENCRYPTION(ALGORITHM = AES_256, SERVER CERTIFICATE = [BackupCert]);",
        )

    def _check_login_auditing_and_audits(self) -> SecurityFinding:
        audit_level_rows = self.db.execute_query(
            """
            DECLARE @AuditLevel INT;
            EXEC xp_instance_regread
                N'HKEY_LOCAL_MACHINE',
                N'Software\\Microsoft\\MSSQLServer\\MSSQLServer',
                N'AuditLevel',
                @AuditLevel OUTPUT;
            SELECT ISNULL(@AuditLevel, -1) AS audit_level;
            """
        )
        level_map = {0: "None (Kapalı)", 1: "Successful only", 2: "Failed only", 3: "Both (Failed & Successful)"}
        lvl = int(audit_level_rows[0]["audit_level"]) if audit_level_rows else -1

        audits = self.db.execute_query(
            "SELECT name, is_state_enabled FROM sys.server_audits;"
        )
        enabled_audits = [a["name"] for a in audits if a["is_state_enabled"]]

        evidence = (
            f"Login Audit Seviyesi: {level_map.get(lvl, f'Bilinmiyor ({lvl})')}\n"
            f"Aktif SQL Server Audits ({len(enabled_audits)}): {', '.join(enabled_audits) or 'Yok'}"
        )

        if lvl in (0, 1):
            return SecurityFinding(
                control_id="SEC-AUD-04",
                category=self.CATEGORY,
                title="Başarısız Giriş (Failed Login) Denetimi Kapalı!",
                severity="HIGH",
                cis_ref="CIS SQL 5.3 / 5.4",
                summary=f"Login Auditing seviyesi '{level_map.get(lvl, lvl)}' olarak ayarlı. Kaba kuvvet (brute-force) ve yetkisiz erişim denemeleri loglanmıyor.",
                evidence=evidence,
                remediation="SQL Server Properties -> Security -> Login auditing ayarını 'Both failed and successful logins' (veya en azından 'Failed logins only') yapın ve bir SQL Server Audit tanımlayın.",
                remediation_code="EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\\Microsoft\\MSSQLServer\\MSSQLServer', N'AuditLevel', REG_DWORD, 3;\n-- SQL Server servisini yeniden başlatın.",
            )
        if not enabled_audits:
            return SecurityFinding(
                control_id="SEC-AUD-04",
                category=self.CATEGORY,
                title="Aktif SQL Server Audit Tanımı Yok",
                severity="MEDIUM",
                cis_ref="CIS SQL 5.4",
                summary="Failed login loglaması açık ancak yapılandırılmış bir SQL Server Audit nesnesi aktif değil.",
                evidence=evidence,
                remediation="Kritik yetki değişiklikleri ve başarısız oturumlar için SQL Server Audit ve Server Audit Specification oluşturun.",
            )
        return SecurityFinding(
            control_id="SEC-AUD-04",
            category=self.CATEGORY,
            title="Login Auditing ve SQL Server Audit Aktif",
            severity="PASS",
            cis_ref="CIS SQL 5.3 / 5.4",
            summary="Başarısız giriş denetimi ve en az bir aktif SQL Server Audit yapılandırması mevcut.",
            evidence=evidence,
        )

    def _check_default_trace_and_errorlogs(self) -> SecurityFinding:
        trace_rows = self.db.execute_query(
            "SELECT CAST(value_in_use AS INT) AS val FROM sys.configurations WHERE name = 'default trace enabled';"
        )
        trace_on = bool(trace_rows and trace_rows[0]["val"] == 1)

        log_rows = self.db.execute_query(
            """
            DECLARE @NumErrorLogs INT;
            EXEC xp_instance_regread
                N'HKEY_LOCAL_MACHINE',
                N'Software\\Microsoft\\MSSQLServer\\MSSQLServer',
                N'NumErrorLogs',
                @NumErrorLogs OUTPUT;
            SELECT ISNULL(@NumErrorLogs, 6) AS num_logs;
            """
        )
        num_logs = int(log_rows[0]["num_logs"]) if log_rows else 6
        evidence = f"default trace enabled = {int(trace_on)} | NumErrorLogs = {num_logs} (Önerilen: >= 12)"

        if not trace_on:
            return SecurityFinding(
                control_id="SEC-AUD-05",
                category=self.CATEGORY,
                title="Default Trace Kapalı",
                severity="HIGH",
                cis_ref="CIS SQL 5.2",
                summary="SQL Server Default Trace özelliği kapalı. Yapılandırma ve şema değişikliklerinin geçmiş takibi yapılamaz.",
                evidence=evidence,
                remediation="Default Trace'i etkinleştirin ve Error Log saklama sayısını en az 12 yapın.",
                remediation_code="EXEC sp_configure 'show advanced options', 1; RECONFIGURE;\nEXEC sp_configure 'default trace enabled', 1; RECONFIGURE;\nEXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\\Microsoft\\MSSQLServer\\MSSQLServer', N'NumErrorLogs', REG_DWORD, 12;",
            )
        if num_logs < 12:
            return SecurityFinding(
                control_id="SEC-AUD-05",
                category=self.CATEGORY,
                title=f"Error Log Saklama Sayısı Düşük ({num_logs})",
                severity="LOW",
                cis_ref="CIS SQL 5.1",
                summary=f"Default Trace açık ancak saklanan Error Log dosya sayısı ({num_logs}) önerilen 12 değerinin altında.",
                evidence=evidence,
                remediation="Olay inceleme (forensics) için saklanan Error Log sayısını en az 12'ye çıkarın.",
                remediation_code="EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\\Microsoft\\MSSQLServer\\MSSQLServer', N'NumErrorLogs', REG_DWORD, 12;",
            )
        return SecurityFinding(
            control_id="SEC-AUD-05",
            category=self.CATEGORY,
            title="Default Trace ve Error Log Saklama Uyumlu",
            severity="PASS",
            cis_ref="CIS SQL 5.1 / 5.2",
            summary=f"Default Trace aktif ve Error Log saklama sayısı ({num_logs}) CIS önerisine uygun.",
            evidence=evidence,
        )
