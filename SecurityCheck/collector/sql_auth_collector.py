"""
SQL Server Authentication & Authorization (IAM) Security Collector.
Covers CIS SQL Server Benchmark controls for logins, roles, and database permissions.
"""

from typing import List, Callable, Optional
from collector.db_executor import DBExecutor
from config.settings import SecurityFinding


class SQLAuthCollector:
    CATEGORY = "SQL Kimlik & Yetki"

    def __init__(self, db: DBExecutor):
        self.db = db

    def collect_all(self, log_cb: Optional[Callable[[str], None]] = None) -> List[SecurityFinding]:
        checks = [
            self._check_auth_mode,
            self._check_sa_account,
            self._check_password_policy,
            self._check_privileged_roles,
            self._check_guest_connect,
            self._check_orphaned_users,
            self._check_trustworthy_and_chaining,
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
                        control_id="SEC-AUTH-ERR",
                        category=self.CATEGORY,
                        title=f"Kontrol Çalıştırılamadı ({fn.__name__})",
                        severity="INFO",
                        summary=f"Sorgu çalıştırılırken yetki veya bağlantı hatası oluştu: {exc}",
                        remediation="Tarama hesabının VIEW SERVER STATE / VIEW ANY DEFINITION yetkisine sahip olduğundan emin olun.",
                    )
                )
        return findings

    def _check_auth_mode(self) -> SecurityFinding:
        rows = self.db.execute_query(
            "SELECT CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS INT) AS win_only;"
        )
        win_only = bool(rows[0]["win_only"]) if rows else False
        if win_only:
            return SecurityFinding(
                control_id="SEC-AUTH-01",
                category=self.CATEGORY,
                title="Kimlik Doğrulama Modu (Windows Only)",
                severity="PASS",
                cis_ref="CIS SQL 3.1",
                summary="SQL Server yalnızca Windows Authentication modunda çalışıyor.",
                evidence="IsIntegratedSecurityOnly = 1 (Windows Authentication Mode)",
                remediation="Ek aksiyon gerekmiyor.",
            )
        return SecurityFinding(
            control_id="SEC-AUTH-01",
            category=self.CATEGORY,
            title="Mixed Mode Authentication Aktif",
            severity="MEDIUM",
            cis_ref="CIS SQL 3.1",
            summary="SQL Server hem Windows hem SQL Authentication (Mixed Mode) kabul ediyor. Bu durum kaba kuvvet (brute-force) saldırı yüzeyini genişletir.",
            evidence="IsIntegratedSecurityOnly = 0 (SQL Server and Windows Authentication Mode)",
            remediation="Mümkünse tüm uygulama ve kullanıcı erişimlerini Windows Authentication'a taşıyıp yalnızca Windows Auth modunu etkinleştirin.",
            remediation_code="EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\\Microsoft\\MSSQLServer\\MSSQLServer', N'LoginMode', REG_DWORD, 1;\n-- SQL Server servisini yeniden başlatın.",
        )

    def _check_sa_account(self) -> SecurityFinding:
        rows = self.db.execute_query(
            "SELECT name, is_disabled FROM sys.server_principals WHERE sid = 0x01;"
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-AUTH-02",
                category=self.CATEGORY,
                title="'sa' Hesabı Durumu",
                severity="INFO",
                cis_ref="CIS SQL 2.13 / 2.14",
                summary="SID 0x01 hesabı sorgulanamadı.",
            )
        name = str(rows[0]["name"])
        is_disabled = bool(rows[0]["is_disabled"])
        renamed = name.lower() != "sa"

        if is_disabled and renamed:
            return SecurityFinding(
                control_id="SEC-AUTH-02",
                category=self.CATEGORY,
                title="'sa' Hesabı Devre Dışı ve Yeniden Adlandırılmış",
                severity="PASS",
                cis_ref="CIS SQL 2.13 / 2.14",
                summary=f"Varsayılan yönetici hesabı devre dışı bırakılmış ve '{name}' olarak yeniden adlandırılmış.",
                evidence=f"Login Adı: {name} | Devre Dışı: Evet",
            )
        if not is_disabled:
            return SecurityFinding(
                control_id="SEC-AUTH-02",
                category=self.CATEGORY,
                title="'sa' Hesabı Aktif Durumda",
                severity="CRITICAL",
                cis_ref="CIS SQL 2.13 / 2.14",
                summary=f"Varsayılan sysadmin hesabı ('{name}') aktif durumda. 'sa' hesabı otomatik saldırıların birincil hedefidir.",
                evidence=f"Login Adı: {name} | Devre Dışı: Hayır | Yeniden Adlandırılmış: {'Evet' if renamed else 'Hayır'}",
                remediation="'sa' hesabını devre dışı bırakın ve adını tahmin edilemez bir isimle değiştirin. Günlük yönetim için kişisel Windows hesapları kullanın.",
                remediation_code=f"ALTER LOGIN [{name}] DISABLE;\nALTER LOGIN [{name}] WITH NAME = [sql_admin_disabled_01];",
            )
        return SecurityFinding(
            control_id="SEC-AUTH-02",
            category=self.CATEGORY,
            title="'sa' Hesabı Devre Dışı Ancak Adı Değiştirilmemiş",
            severity="LOW",
            cis_ref="CIS SQL 2.14",
            summary="'sa' hesabı devre dışı bırakılmış fakat varsayılan 'sa' adı hâlâ kullanılıyor.",
            evidence=f"Login Adı: {name} | Devre Dışı: Evet",
            remediation="Ek katmanlı güvenlik için 'sa' hesabının adını değiştirin.",
            remediation_code="ALTER LOGIN [sa] WITH NAME = [sql_admin_disabled_01];",
        )

    def _check_password_policy(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT name, is_policy_checked, is_expiration_checked
            FROM sys.sql_logins
            WHERE is_disabled = 0
              AND name NOT LIKE '##%'
              AND (is_policy_checked = 0 OR is_expiration_checked = 0)
            ORDER BY name;
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-AUTH-03",
                category=self.CATEGORY,
                title="SQL Login Şifre Politikası Uyumlu",
                severity="PASS",
                cis_ref="CIS SQL 4.2 / 4.3",
                summary="Aktif tüm SQL Login hesaplarında CHECK_POLICY ve CHECK_EXPIRATION kuralları etkin.",
                evidence="Politika dışı aktif SQL Login sayısı: 0",
            )

        no_policy = [r["name"] for r in rows if not r["is_policy_checked"]]
        lines = [
            f"- {r['name']} | CHECK_POLICY={int(bool(r['is_policy_checked']))}, CHECK_EXPIRATION={int(bool(r['is_expiration_checked']))}"
            for r in rows[:30]
        ]
        sev = "HIGH" if no_policy else "MEDIUM"
        return SecurityFinding(
            control_id="SEC-AUTH-03",
            category=self.CATEGORY,
            title=f"Şifre Politikası Eksik SQL Login'ler ({len(rows)} hesap)",
            severity=sev,
            cis_ref="CIS SQL 4.2 / 4.3",
            summary=(
                f"{len(rows)} aktif SQL Login hesabında şifre karmaşıklık (CHECK_POLICY) veya "
                f"süre sonu (CHECK_EXPIRATION) zorunluluğu kapalı. ({len(no_policy)} hesapta CHECK_POLICY kapalı.)"
            ),
            evidence="\n".join(lines),
            remediation="Tüm aktif SQL login hesaplarında CHECK_POLICY=ON ve mümkünse CHECK_EXPIRATION=ON ayarını etkinleştirin.",
            remediation_code="\n".join(
                f"ALTER LOGIN [{r['name']}] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = ON;"
                for r in rows[:5]
            ),
        )

    def _check_privileged_roles(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT r.name AS role_name, m.name AS member_name, m.type_desc, m.is_disabled
            FROM sys.server_role_members srm
            JOIN sys.server_principals r ON srm.role_principal_id = r.principal_id
            JOIN sys.server_principals m ON srm.member_principal_id = m.principal_id
            WHERE r.name IN ('sysadmin', 'securityadmin', 'serveradmin')
              AND m.name NOT LIKE 'NT SERVICE\\%'
              AND m.name NOT LIKE 'NT AUTHORITY\\SYSTEM'
              AND m.name NOT LIKE '##%'
            ORDER BY r.name, m.name;
            """
        )
        active_sysadmins = [
            r for r in rows if r["role_name"] == "sysadmin" and not r["is_disabled"]
        ]
        has_builtin_admin = any(
            str(r["member_name"]).upper() == "BUILTIN\\ADMINISTRATORS" for r in active_sysadmins
        )
        evidence = "\n".join(
            f"- [{r['role_name']}] {r['member_name']} ({r['type_desc']}, {'Pasif' if r['is_disabled'] else 'Aktif'})"
            for r in rows[:40]
        ) or "Kayıt bulunamadı."

        if has_builtin_admin:
            return SecurityFinding(
                control_id="SEC-AUTH-04",
                category=self.CATEGORY,
                title="BUILTIN\\Administrators sysadmin Rolünde!",
                severity="CRITICAL",
                cis_ref="CIS SQL 3.4",
                summary="BUILTIN\\Administrators grubu doğrudan sysadmin yetkisine sahip. Windows yerel yöneticisi olan herkes tüm veritabanlarına sınırsız erişebilir.",
                evidence=evidence,
                remediation="BUILTIN\\Administrators grubunu sysadmin rolünden kaldırın ve yalnızca yetkili DBA hesaplarına/gruplarına rol atayın.",
                remediation_code="ALTER SERVER ROLE [sysadmin] DROP MEMBER [BUILTIN\\Administrators];",
            )
        if len(active_sysadmins) > 5:
            return SecurityFinding(
                control_id="SEC-AUTH-04",
                category=self.CATEGORY,
                title=f"Yüksek Sayıda Aktif sysadmin Hesabı ({len(active_sysadmins)} hesap)",
                severity="HIGH",
                cis_ref="CIS SQL 3.4 / 3.8",
                summary=f"Sunucuda {len(active_sysadmins)} adet aktif sysadmin üyesi tespit edildi. En az yetki (Least Privilege) ilkesi gereği sysadmin listesi minimize edilmelidir.",
                evidence=evidence,
                remediation="Uygulama veya servis hesaplarını sysadmin rolünden çıkarın; sadece ihtiyaç duydukları veritabanı rollerini (db_datareader/db_datawriter vb.) verin.",
                remediation_code="-- Gereksiz hesabı sysadmin rolünden çıkarmak için:\nALTER SERVER ROLE [sysadmin] DROP MEMBER [KullaniciAdi];",
            )
        return SecurityFinding(
            control_id="SEC-AUTH-04",
            category=self.CATEGORY,
            title=f"Yüksek Yetkili Roller Kontrol Edildi ({len(active_sysadmins)} aktif sysadmin)",
            severity="PASS",
            cis_ref="CIS SQL 3.4",
            summary=f"BUILTIN\\Administrators sysadmin değil ve aktif sysadmin sayısı ({len(active_sysadmins)}) makul aralıkta.",
            evidence=evidence,
        )

    def _check_guest_connect(self) -> SecurityFinding:
        dbs = self.db.execute_query(
            """
            SELECT name FROM sys.databases
            WHERE state = 0
              AND name NOT IN ('master', 'tempdb', 'msdb')
              AND is_read_only = 0;
            """
        )
        exposed: List[str] = []
        for d in dbs:
            db_name = str(d["name"]).replace("]", "]]")
            try:
                res = self.db.execute_query(
                    f"""
                    SELECT dp.name
                    FROM [{db_name}].sys.database_permissions p
                    JOIN [{db_name}].sys.database_principals dp ON p.grantee_principal_id = dp.principal_id
                    WHERE dp.name = 'guest' AND p.permission_name = 'CONNECT' AND p.state = 'G';
                    """
                )
                if res:
                    exposed.append(str(d["name"]))
            except Exception:
                continue

        if not exposed:
            return SecurityFinding(
                control_id="SEC-AUTH-05",
                category=self.CATEGORY,
                title="Kullanıcı Veritabanlarında 'guest' Erişimi Kapalı",
                severity="PASS",
                cis_ref="CIS SQL 3.2",
                summary="Taranan hiçbir kullanıcı veritabanında 'guest' kullanıcısının CONNECT yetkisi açık değil.",
                evidence=f"Taranan veritabanı sayısı: {len(dbs)}",
            )
        return SecurityFinding(
            control_id="SEC-AUTH-05",
            category=self.CATEGORY,
            title=f"'guest' Kullanıcısı CONNECT İzni Açık ({len(exposed)} DB)",
            severity="HIGH",
            cis_ref="CIS SQL 3.2",
            summary=f"{len(exposed)} kullanıcı veritabanında 'guest' kullanıcısına CONNECT izni verilmiş. Sunucuya bağlanabilen herhangi bir login bu veritabanlarına erişebilir.",
            evidence="Etkilenen Veritabanları:\n- " + "\n- ".join(exposed),
            remediation="Etkilenen tüm kullanıcı veritabanlarında guest kullanıcısından CONNECT yetkisini geri alın.",
            remediation_code="\n".join(
                f"USE [{db.replace(']', ']]')}]; REVOKE CONNECT FROM [guest];"
                for db in exposed[:5]
            ),
        )

    def _check_orphaned_users(self) -> SecurityFinding:
        dbs = self.db.execute_query(
            "SELECT name FROM sys.databases WHERE state = 0 AND database_id > 4;"
        )
        orphans: List[str] = []
        for d in dbs:
            db_name = str(d["name"]).replace("]", "]]")
            try:
                res = self.db.execute_query(
                    f"""
                    SELECT dp.name AS user_name
                    FROM [{db_name}].sys.database_principals dp
                    LEFT JOIN sys.server_principals sp ON dp.sid = sp.sid
                    WHERE sp.sid IS NULL
                      AND dp.type IN ('S', 'U', 'G')
                      AND dp.principal_id > 4
                      AND dp.authentication_type <> 0;
                    """
                )
                for r in res:
                    orphans.append(f"{d['name']}.{r['user_name']}")
            except Exception:
                continue

        if not orphans:
            return SecurityFinding(
                control_id="SEC-AUTH-06",
                category=self.CATEGORY,
                title="Sahipsiz Kullanıcı (Orphaned User) Yok",
                severity="PASS",
                cis_ref="CIS SQL 3.3",
                summary="Kullanıcı veritabanlarında karşılığı olmayan (orphaned) veritabanı kullanıcısı tespit edilmedi.",
                evidence=f"Taranan veritabanı sayısı: {len(dbs)}",
            )
        return SecurityFinding(
            control_id="SEC-AUTH-06",
            category=self.CATEGORY,
            title=f"Sahipsiz Veritabanı Kullanıcıları ({len(orphans)} kullanıcı)",
            severity="MEDIUM",
            cis_ref="CIS SQL 3.3",
            summary=f"Sunucu düzeyinde karşılığı olmayan {len(orphans)} adet orphaned user bulundu. Yanlışlıkla eşleşme veya yetki karmaşasına yol açabilir.",
            evidence="\n".join(f"- {o}" for o in orphans[:30]),
            remediation="Kullanılmayan sahipsiz kullanıcıları veritabanlarından kaldırın veya ilgili login ile yeniden eşleştirin.",
            remediation_code="-- Örnek:\nUSE [VeritabaniAdi];\nDROP USER [SahipsizKullanici];",
        )

    def _check_trustworthy_and_chaining(self) -> SecurityFinding:
        rows = self.db.execute_query(
            """
            SELECT name, is_trustworthy_on, is_db_chaining_on
            FROM sys.databases
            WHERE name <> 'msdb'
              AND (is_trustworthy_on = 1 OR is_db_chaining_on = 1);
            """
        )
        if not rows:
            return SecurityFinding(
                control_id="SEC-AUTH-07",
                category=self.CATEGORY,
                title="TRUSTWORTHY ve DB_CHAINING Güvenli",
                severity="PASS",
                cis_ref="CIS SQL 2.11 / 2.9",
                summary="msdb dışındaki hiçbir veritabanında TRUSTWORTHY veya DB_CHAINING açık değil.",
                evidence="Riskli veritabanı sayısı: 0",
            )
        trustworthy = [r["name"] for r in rows if r["is_trustworthy_on"]]
        lines = [
            f"- {r['name']} | TRUSTWORTHY={int(bool(r['is_trustworthy_on']))}, DB_CHAINING={int(bool(r['is_db_chaining_on']))}"
            for r in rows
        ]
        return SecurityFinding(
            control_id="SEC-AUTH-07",
            category=self.CATEGORY,
            title=f"TRUSTWORTHY / DB_CHAINING Açık Veritabanları ({len(rows)} DB)",
            severity="CRITICAL" if trustworthy else "HIGH",
            cis_ref="CIS SQL 2.11 / 2.9",
            summary=(
                "TRUSTWORTHY özelliği açık olan veritabanları, db_owner yetkisine sahip bir kullanıcının "
                "sunucu genelinde sysadmin yetkisine yükselmesine (Privilege Escalation) yol açabilir."
            ),
            evidence="\n".join(lines),
            remediation="Zorunlu değilse TRUSTWORTHY ve DB_CHAINING ayarlarını kapatın; gerekliyse sertifika ile imzalı prosedür kullanın.",
            remediation_code="\n".join(
                f"ALTER DATABASE [{str(r['name']).replace(']', ']]')}] SET TRUSTWORTHY OFF, DB_CHAINING OFF;"
                for r in rows[:5]
            ),
        )
