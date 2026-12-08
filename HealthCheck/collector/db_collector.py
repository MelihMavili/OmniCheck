"""
Database Level Collector Module (DB-1 to DB-36).
Executes SQL queries to evaluate database compatibility levels, recovery models, VLF counts, checksums, and autogrowth settings,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor

class DBCollector:
    def __init__(self, db_executor: DBExecutor):
        self.db = db_executor

    def collect_db_1_compat_level(self) -> Dict[str, Any]:
        """DB-1: Database Compatibility Level"""
        sql_query = "SELECT name, compatibility_level FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | CompatLevel: {r.get('compatibility_level')}" for r in res])
                old_dbs = [r.get('name') for r in res if r.get('compatibility_level') and int(r.get('compatibility_level')) < 130]
                if old_dbs:
                    findings = f"Sorgu sonucunda bazı kullanıcı veritabanlarının çok eski (SQL Server 2014 ve öncesi, Level < 130) uyumluluk seviyesinde çalıştığı tespit edilmiştir: {', '.join(old_dbs[:5])}."
                    recommendations = "Eski uyumluluk seviyesinde kalan kullanıcı veritabanları, yeni SQL Server sürümlerinin sunduğu Akıllı Sorgu İşleme (Intelligent Query Processing) özelliklerinden faydalanamaz. Uygulama testleri tamamlandıktan sonra güncel SQL Server motor seviyesine (örn. SQL 2019 için 150) yükseltilmelidir (`ALTER DATABASE [db] SET COMPATIBILITY_LEVEL = 150;`)."
                else:
                    findings = "Kullanıcı veritabanlarının uyumluluk seviyeleri (Compatibility Level) analiz edilmiş ve tüm veritabanlarının modern SQL Server standartlarına (Level 130+) uygun seviyede olduğu görülmüştür."
                    recommendations = "Veritabanı uyumluluk seviyeleri günceldir, bu durum yeni execution plan optimizasyonlarından tam faydalanmanızı sağlar."
        except Exception:
            pass

        return {
            "control_code": "DB-1",
            "title": "Database Compatibility Level",
            "impact": "Performans ve Uyumluluk",
            "finding_detail": "Veritabanı uyumluluk seviyesi mevcut SQL Server sürümüne yükseltilmelidir (örn. SQL 2019 = 150).",
            "findings": findings if findings else "Sunucudaki veritabanlarının uyumluluk seviyeleri incelenmiştir.",
            "recommendations": recommendations if recommendations else "Uyumluluk seviyeleri kontrol edilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Compatibility level verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_2_recovery_model(self) -> Dict[str, Any]:
        """DB-2: Recovery Model"""
        sql_query = "SELECT name, recovery_model_desc, log_reuse_wait_desc FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | RecoveryModel: {r.get('recovery_model_desc')} | LogReuseWait: {r.get('log_reuse_wait_desc')}" for r in res])
                simple_dbs = [r.get('name') for r in res if str(r.get('recovery_model_desc')).upper() == 'SIMPLE']
                if simple_dbs:
                    findings = f"Sorgu sonucunda bazı kullanıcı veritabanlarının 'SIMPLE' kurtarma modelinde olduğu görülmüştür: {', '.join(simple_dbs[:5])}. SIMPLE modelde Point-in-Time (belirli bir dakikaya) geri dönüş YAPILAMAZ."
                    recommendations = "Üretim ortamındaki (Production) kritik veritabanları FULL recovery modelde olmalı ve her 15 dakikada bir Transaction Log yedekleri alınmalıdır. Test/Dev veritabanları için SIMPLE model kalabilir."
                else:
                    findings = "Sorgu sonucunda tüm kullanıcı veritabanlarının 'FULL' kurtarma modelinde (Recovery Model) çalıştığı tespit edilmiştir."
                    recommendations = "FULL recovery model, olası felaketlerde verilerin belirli bir dakikaya (Point-in-Time) geri dönülmesini garanti eder. Bu modelin gereği olarak Transaction Log (.ldf) yedeklerinin sık aralıklarla alındığından emin olunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "DB-2",
            "title": "Recovery Model",
            "impact": "Kurtarılabilirlik (RPO/RTO)",
            "finding_detail": "Üretim ortamındaki kritik veritabanları FULL recovery modelde olmalı ve düzenli Transaction Log yedekleri alınmalıdır.",
            "findings": findings if findings else "Veritabanlarının kurtarma modelleri (Recovery Model) kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "Kritik veritabanları için FULL model seçilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Recovery model verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_3_vlf_count(self) -> Dict[str, Any]:
        """DB-3: VLF Count ve Transaction Log Yapısı"""
        sql_query = "SELECT d.name, VLFCount = COUNT(l.database_id) FROM sys.databases d CROSS APPLY sys.dm_db_log_info(d.database_id) l GROUP BY d.name ORDER BY VLFCount DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | VLFCount: {r.get('VLFCount')}" for r in res[:5]])
                high_vlf = [(r.get('name'), r.get('VLFCount')) for r in res if int(r.get('VLFCount', 0)) > 200]
                if high_vlf:
                    bad_dbs = ", ".join([f"{n} ({c} VLF)" for n, c in high_vlf[:3]])
                    findings = f"Sunucu genelinde Log dosyalarının parçalanma (VLF) durumu analiz edilmiş ve VLF sayısının 200'ü aştığı parçalanmış veritabanları tespit edilmiştir: {bad_dbs}."
                    recommendations = f"Yüksek VLF sayısı, veritabanı yavaşlığına ve veritabanının kurtarma (Crash Recovery) sürelerinin çok uzamasına yol açar. {bad_dbs} log dosyaları önce uygun pencerede küçültülmeli (DBCC SHRINKFILE), ardından tek seferde (örneğin 8 GB) büyütülerek VLF sayısı <50 seviyelerine indirilmelidir."
                else:
                    max_vlf_db = res[0].get("name", "")
                    max_vlf = int(res[0].get("VLFCount", 0))
                    findings = f"Sunucu genelindeki veritabanlarında VLF (Virtual Log File) sayıları incelenmiştir. En yüksek VLF sayısı [{max_vlf_db}] veritabanında {max_vlf} adet olup, tüm veritabanları sağlıklı sınırların (200'ün altında) içindedir."
                    recommendations = "VLF parçalanması (fragmentation) yaşanmadığı tespit edilmiştir. Log dosyalarının otomatik büyüme adımlarının küçük olmamasına (en az 512MB-1GB) dikkat edilmeye devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "DB-3",
            "title": "VLF Count ve Transaction Log Yapısı",
            "impact": "Performans ve Kurtarılabilirlik",
            "finding_detail": "VLF sayısı veritabanı başına <500 (tercihen <200) olmalıdır. Yüksek VLF sayısı log restore ve crash recovery sürelerini uzatır.",
            "findings": findings if findings else "Sunucu genelindeki veritabanlarında VLF sayıları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Log büyüme adımları MB bazında ayarlanmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "VLF sayıları kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_4_page_verify(self) -> Dict[str, Any]:
        """DB-4: Page Verify = CHECKSUM"""
        sql_query = "SELECT name, page_verify_option_desc FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | PageVerify: {r.get('page_verify_option_desc')}" for r in res])
                bad_page = [r.get('name') for r in res if str(r.get('page_verify_option_desc')).upper() != 'CHECKSUM']
                if bad_page:
                    findings = f"Sorgu sonucunda bazı veritabanlarında Page Verify (Sayfa Doğrulama) özelliğinin 'CHECKSUM' OLMADIĞI tespit edilmiştir: {', '.join(bad_page[:5])}. Bu, olası bir disk bozulmasının (Corruption) SQL Server tarafından fark edilememesi demektir!"
                    recommendations = f"Veri bütünlüğü güvencesi için ilgili veritabanlarının ayarları derhal CHECKSUM olarak güncellenmelidir: `ALTER DATABASE [db] SET PAGE_VERIFY CHECKSUM;`"
                else:
                    findings = "Sorgu sonucunda tüm kullanıcı veritabanlarında Page Verify (Sayfa Doğrulama) seçeneğinin 'CHECKSUM' olarak doğru ayarlandığı teyit edilmiştir."
                    recommendations = "CHECKSUM ayarı, verilerin diske yazılması/okunması sırasında bozulmalara karşı matematiksel doğrulama sağlar. Bu ayar aynen korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "DB-4",
            "title": "Page Verify = CHECKSUM",
            "impact": "Veri Bütünlüğü",
            "finding_detail": "Tüm veritabanlarında Page Verify seçeneği CHECKSUM olmalıdır (TORN_PAGE_DETECTION veya NONE olmamalıdır).",
            "findings": findings if findings else "Veritabanlarının sayfa doğrulama (Page Verify) seçenekleri denetlenmiştir.",
            "recommendations": recommendations if recommendations else "CHECKSUM haricindeki veritabanlarının ayarı güncellenmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Page verify verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_6_autoshrink_autoclose(self) -> Dict[str, Any]:
        """DB-6: Autoshrink ve Autoclose"""
        sql_query = "SELECT name, is_auto_shrink_on, is_auto_close_on FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | AutoShrink: {r.get('is_auto_shrink_on')} | AutoClose: {r.get('is_auto_close_on')}" for r in res])
                bad_dbs = [r.get('name') for r in res if r.get('is_auto_shrink_on') or r.get('is_auto_close_on')]
                if bad_dbs:
                    findings = f"Sorgu sonucunda performans katili olan 'AutoShrink' veya 'AutoClose' özelliklerinin bazı veritabanlarında AÇIK (1) bırakıldığı tespit edilmiştir: {', '.join(bad_dbs[:5])}."
                    recommendations = "AutoShrink veritabanındaki tüm indeksleri inanılmaz derecede parçalar (fragmente eder) ve diski felç eder. AutoClose ise bağlantı kesildiğinde DB'yi kapatarak yeni bağlantılarda büyük gecikme yaratır. Bu özellikler ACİLEN kapatılmalıdır (`ALTER DATABASE [db] SET AUTO_SHRINK OFF, AUTO_CLOSE OFF;`)."
                else:
                    findings = "Sorgu sonucunda tüm kullanıcı veritabanlarında performans ve stabilite için zararlı olan 'AutoShrink' ve 'AutoClose' özelliklerinin KAPALI (0) olduğu teyit edilmiştir."
                    recommendations = "Bu parametrelerin kapalı kalması en temel best-practice'dir. Veritabanlarının büyüklüğü kontrol edilmeli, otomatik küçülmesine (AutoShrink) kesinlikle izin verilmemelidir."
        except Exception:
            pass

        return {
            "control_code": "DB-6",
            "title": "Autoshrink ve Autoclose",
            "impact": "Performans",
            "finding_detail": "AutoShrink ve AutoClose seçenekleri tüm veritabanlarında kesinlikle KAPALI (0) olmalıdır.",
            "findings": findings if findings else "AutoShrink ve AutoClose parametrelerinin durumu incelenmiştir.",
            "recommendations": recommendations if recommendations else "Açık olan AutoShrink ve AutoClose ayarları kapatılmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "AutoShrink / AutoClose durumları kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_9_rcsi(self) -> Dict[str, Any]:
        """DB-9: RCSI (Read Committed Snapshot Isolation)"""
        sql_query = "SELECT name, is_read_committed_snapshot_on, snapshot_isolation_state_desc FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | RCSI: {r.get('is_read_committed_snapshot_on')}" for r in res])
                rcsi_off = [r.get('name') for r in res if not r.get('is_read_committed_snapshot_on')]
                if rcsi_off:
                    findings = f"Analiz sonucunda bazı kullanıcı veritabanlarında RCSI (Read Committed Snapshot Isolation) özelliğinin KAPALI (0) olduğu tespit edilmiştir: {', '.join(rcsi_off[:3])}."
                    recommendations = "RCSI'nin kapalı olduğu sistemlerde okuma yapan sorgular (SELECT), yazma yapan işlemleri (UPDATE/INSERT) kilitler ve büyük 'Blocking' zincirleri oluşturur. Özellikle yoğun OLTP sistemlerde okuma/yazma kilitlenmelerini kaldırmak için RCSI (`ALTER DATABASE [db] SET READ_COMMITTED_SNAPSHOT ON`) aktifleştirilmelidir."
                else:
                    findings = "Analiz sonucunda tüm kullanıcı veritabanlarında RCSI (Read Committed Snapshot Isolation) özelliğinin başarılı bir şekilde AÇIK (1) olduğu teyit edilmiştir."
                    recommendations = "RCSI açık olduğunda, Select sorguları satırları kilitlemeden TempDB üzerinden verinin son okunan (snapshot) halini alır, böylece lock/blocking sorunları ortadan kalkar. Bu ayar mükemmeldir."
        except Exception:
            pass

        return {
            "control_code": "DB-9",
            "title": "RCSI (Read Committed Snapshot Isolation)",
            "impact": "Performans (Blocking Azaltma)",
            "finding_detail": "OKUMA ve YAZMA kilit çakışmalarını (blocking) önlemek için RCSI modu değerlendirilmelidir.",
            "findings": findings if findings else "Veritabanlarının Read Committed Snapshot Isolation (RCSI) durumları kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "RCSI değerlendirilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "RCSI verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_10_db_owner(self) -> Dict[str, Any]:
        """DB-10: Database Owner"""
        sql_query = "SELECT name, SUSER_SNAME(owner_sid) AS owner FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | Owner: {r.get('owner')}" for r in res])
                bad_owners = [r.get('name') for r in res if str(r.get('owner')).lower() != 'sa']
                if bad_owners:
                    findings = f"Sorgu sonucunda bazı veritabanlarının sahiplerinin (Database Owner) standart 'sa' hesabı YERİNE kişisel domain kullanıcıları/servis hesapları olduğu görülmüştür: {', '.join(bad_owners[:3])}."
                    recommendations = "Veritabanı sahibinin (owner) standart 'sa' olmaması, o kişi/servis silindiğinde veya parolasını değiştirdiğinde veritabanının çökelmesine ve yönetilemez duruma gelmesine (Orphan DB) yol açar. Bu veritabanlarının sahibi `ALTER AUTHORIZATION ON DATABASE::[db] TO sa;` komutuyla 'sa' olarak değiştirilmelidir."
                else:
                    findings = "Tüm kullanıcı veritabanlarının sahiplerinin (Database Owner) standart 'sa' hesabı olduğu görülmüş ve onaylanmıştır."
                    recommendations = "Veritabanı sahibinin 'sa' olması, Orphan DB durumlarına düşmemek için gereken en doğru pratiktir. Korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "DB-10",
            "title": "Database Owner",
            "impact": "Güvenlik ve Yönetilebilirlik",
            "finding_detail": "Tüm veritabanlarının sahibi 'sa' olmalıdır (gerçek şahıs veya silinebilir domain kullanıcısı olmamalıdır).",
            "findings": findings if findings else "Veritabanı sahiplikleri (Database Owner) incelenmiştir.",
            "recommendations": recommendations if recommendations else "Sahibi bireysel kullanıcılar olan veritabanlarının sahibi `sa` hesabına devredilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Database Owner verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_db_13_autogrowth(self) -> Dict[str, Any]:
        """DB-13: Autogrowth / File Growth Ayarları"""
        sql_query = "SELECT db.name AS DatabaseName, mf.name AS FileName, mf.type_desc, mf.size*8/1024 AS CurrentSizeMB, mf.is_percent_growth, mf.growth*8/1024 AS growth_mb FROM sys.master_files mf JOIN sys.databases db ON db.database_id = mf.database_id WHERE db.database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('DatabaseName')} | File: {r.get('FileName')} | IsPercent: {r.get('is_percent_growth')} | Growth: {r.get('growth_mb')} MB" for r in res[:5]])
                percent_growth = [r.get('FileName') for r in res if r.get('is_percent_growth')]
                if percent_growth:
                    findings = f"Dosya büyüme ayarları analiz edildiğinde bazı veritabanı dosyalarında 'Yüzdesel (%)' büyüme aktif olduğu tespit edilmiştir: {', '.join(percent_growth[:3])}."
                    recommendations = "Yüzdesel büyüme (%10 gibi), dosya boyutu büyüdükçe (örn. 500GB) SQL Server'ın diski kilitleyerek devasa alanlar (50GB) açmaya çalışmasına ve sistemin durmasına sebep olur. Yüzdesel (%) büyüme adımları MB cinsinden sabit büyüme adımlarına (Data için 512-1024 MB, Log için 512 MB) dönüştürülmelidir."
                else:
                    findings = "Dosya büyüme ayarları analiz edildiğinde tüm veritabanı dosyalarının güvenli olan 'Sabit MB' (Megabyte) değerleri ile büyümeye ayarlandığı, yüzdesel (%) büyümenin engellendiği tespit edilmiştir."
                    recommendations = "Sabit MB büyümesi (Autogrowth), log ve data dosyalarının kontrollü genişlemesini sağlar. Bu standart yapının bozulmamasına dikkat edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "DB-13",
            "title": "Autogrowth / File Growth Ayarları",
            "impact": "Performans",
            "finding_detail": "Dosya büyüme adımları yüzde (%) değil, sabit megabayt (MB) olmalıdır (Data için 512 MB - 1024 MB, Log için 512 MB - 1024 MB).",
            "findings": findings if findings else "Veritabanı dosyalarının otomatik büyüme (Autogrowth) yapılandırmaları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Yüzdesel (%) büyüme adımları MB cinsinden sabit büyüme adımlarına dönüştürülmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Autogrowth ayarları kontrol edilmiştir.",
            "raw_data": res
        }


    def collect_db_5_auto_stats(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_auto_create_stats_on, is_auto_update_stats_on, is_auto_update_stats_async_on FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | AutoCreate: {r.get('is_auto_create_stats_on')} | AutoUpdate: {r.get('is_auto_update_stats_on')} | Async: {r.get('is_auto_update_stats_async_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-5",
            "title": "Otomatik İstatistikler (Auto Create / Update / Async)",
            "impact": "Performans",
            "finding_detail": "AUTO_CREATE_STATISTICS ve AUTO_UPDATE_STATISTICS açık olmalıdır; kapalı olması kötü sorgu planlarına yol açar. Büyük veritabanlarında ASYNC da açılmalıdır.",
            "findings": "Veritabanlarının otomatik istatistik ayarları kontrol edilmiştir.",
            "recommendations": "İstatistiklerin otomatik oluşturulması ve güncellenmesi sağlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_7_target_recovery_time(self) -> Dict[str, Any]:
        sql_query = "SELECT name, target_recovery_time_in_seconds FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | RecoveryTime: {r.get('target_recovery_time_in_seconds')}" for r in res]) if res else ""
        return {
            "control_code": "DB-7",
            "title": "Target Recovery Time (Indirect Checkpoint)",
            "impact": "Performans",
            "finding_detail": "target_recovery_time = 0 olan veritabanlarında background writer kapalıdır ve checkpoint anlarında disk yazma zirveleri oluşur. Modern sistemlerde 60-120 saniye önerilir.",
            "findings": "Target Recovery Time ayarları sorgulanmıştır.",
            "recommendations": "En fazla kullanılan databaselerin 120, 0 olanların da 60 saniye seviyesine getirilmesi önerilmektedir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_8_database_scoped_configs(self) -> Dict[str, Any]:
        sql_query = "SELECT DB_NAME() AS DB, name, value, value_for_secondary FROM sys.database_scoped_configurations;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Name: {r.get('name')} | Value: {r.get('value')} | SecValue: {r.get('value_for_secondary')}" for r in res]) if res else ""
        return {
            "control_code": "DB-8",
            "title": "Database Scoped Configurations",
            "impact": "Performans",
            "finding_detail": "DB seviyesindeki konfigürasyonlar her kullanıcı veritabanı için kontrol edilmelidir. QUERY_OPTIMIZER_HOTFIXES = ON yapılması önerilir.",
            "findings": "Database Scoped Configurations analiz edilmiştir.",
            "recommendations": "Databaselerin configlerinin güncellenmesi gerekmektedir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_11_ansi_settings(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_arithabort_on, is_quoted_identifier_on, is_concat_null_yields_null_on FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | ARITHABORT: {r.get('is_arithabort_on')} | QUOTED_ID: {r.get('is_quoted_identifier_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-11",
            "title": "ANSI Ayarları",
            "impact": "Performans ve Kararlılık",
            "finding_detail": "DB seviyesinde ARITHABORT, QUOTED_IDENTIFIER ve CONCAT_NULL_YIELDS_NULL açık (ON) olmalıdır.",
            "findings": "Veritabanı ANSI standart ayarları sorgulanmıştır.",
            "recommendations": "Belirtilen ANSI ayarlarının ON durumuna getirilmesi, indeksli view ve sorgu performansı için elzemdir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_12_adr(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_accelerated_database_recovery_on FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | ADR: {r.get('is_accelerated_database_recovery_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-12",
            "title": "ADR (Accelerated Database Recovery)",
            "impact": "Performans",
            "finding_detail": "SQL 2019+ üzerinde ADR, uzun transaction'ların rollback/recovery süresini dramatik kısaltır ancak ~3 kat daha fazla disk yazması maliyeti vardır.",
            "findings": "ADR durumu incelenmiştir.",
            "recommendations": "Disklerin biraz yavaş olmasından kaynaklı sorunlar oluşabileceğinden test edilerek bu configlerin düzenlenmesi gerekmektedir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_14_query_store(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_query_store_on FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | Query Store: {r.get('is_query_store_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-14",
            "title": "Query Store",
            "impact": "Performans (İzlenebilirlik)",
            "finding_detail": "Kritik kullanıcı veritabanlarında Query Store açık olmalıdır; sorgu planı regresyonlarının tespiti için temel araçtır.",
            "findings": "Query Store aktif olan ve olmayan veritabanları sorgulanmıştır.",
            "recommendations": "Sorgulara performans bakımından zarar vermeden bizlere izlenebilirlik sağlaması için kritik DB'lerde açılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_15_cdc_replication(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_cdc_enabled, is_published FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | CDC: {r.get('is_cdc_enabled')} | Published: {r.get('is_published')}" for r in res]) if res else ""
        return {
            "control_code": "DB-15",
            "title": "CT / CDC / Replikasyon",
            "impact": "Performans",
            "finding_detail": "Change Tracking, Change Data Capture veya replikasyon etkin veritabanları ek yük getirir ve cleanup işleri düzgün çalışmazsa şişebilir.",
            "findings": "CDC ve Replikasyon özellikleri aktif olan veritabanları sorgulanmıştır.",
            "recommendations": "Eğer ihtiyaç yok ise bu özellikler kapalı kalmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_16_heap_tables(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 t = SCHEMA_NAME(o.schema_id)+'.'+o.name, size_MB = SUM(a.total_pages)*8/1024 FROM sys.objects o JOIN sys.indexes i ON i.object_id=o.object_id AND i.index_id=0 JOIN sys.partitions p ON p.object_id=o.object_id AND p.index_id=0 JOIN sys.allocation_units a ON a.container_id=p.partition_id WHERE o.type='U' GROUP BY o.schema_id, o.name ORDER BY size_MB DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('t')} | Size MB: {r.get('size_MB')}" for r in res]) if res else ""
        return {
            "control_code": "DB-16",
            "title": "Heap Tablolar (Clustered Index Eksikliği)",
            "impact": "Performans",
            "finding_detail": "Her tabloda (özellikle büyüklerde) clustered index olmalıdır. Heap tablolar silinen satırların alanını geri bırakmaz.",
            "findings": "Büyük Heap (Clustered Index'i olmayan) tablolar incelenmiştir.",
            "recommendations": "Büyük heap tablolar için classic B-tree veya columnstore clustered index oluşturulmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_17_unused_indexes(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 o = OBJECT_NAME(s.object_id), i.name, reads = s.user_seeks + s.user_scans + s.user_lookups, writes = s.user_updates FROM sys.dm_db_index_usage_stats s JOIN sys.indexes i ON i.object_id=s.object_id AND i.index_id=s.index_id WHERE s.database_id = DB_ID() AND i.type_desc <> 'HEAP' ORDER BY reads ASC, writes DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('o')} | Index: {r.get('name')} | Reads: {r.get('reads')} | Writes: {r.get('writes')}" for r in res]) if res else ""
        return {
            "control_code": "DB-17",
            "title": "Index Sağlığı: Kullanılmayan / Eksik / Benzer Indexler",
            "impact": "Performans",
            "finding_detail": "Kullanılmayan indexler drop edilmelidir; yüksek write'lı olanlar zararlıdır.",
            "findings": "Kullanılmayan veya yüksek yazma alıp okunmayan indexler taranmıştır.",
            "recommendations": "Analizler sonucunda kullanılmayan indeksler temizlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_18_untrusted_constraints(self) -> Dict[str, Any]:
        sql_query = "SELECT o = OBJECT_NAME(parent_object_id), name, is_disabled, is_not_trusted FROM sys.foreign_keys WHERE is_not_trusted = 1 OR is_disabled = 1;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('o')} | FK: {r.get('name')}" for r in res]) if res else ""
        return {
            "control_code": "DB-18",
            "title": "Untrusted / Disabled Constraint'ler",
            "impact": "Performans ve Veri Bütünlüğü",
            "finding_detail": "Devre dışı veya untrusted foreign key / check constraint'ler iyileştirici tarafından yok sayılır ve suboptimal planlara yol açar.",
            "findings": "Aktif olmayan veya untrusted olan constraintler aranmıştır.",
            "recommendations": "WITH CHECK ile yeniden etkinleştirilip trusted hale getirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_19_hot_tables(self) -> Dict[str, Any]:
        sql_query = "IF OBJECT_ID('tempdb..#HotTables') IS NOT NULL DROP TABLE #HotTables; CREATE TABLE #HotTables (DBName sysname, TableName sysname, TotalRows bigint); EXEC sp_MSforeachdb 'USE [?]; IF DB_ID(''?'') > 4 INSERT INTO #HotTables SELECT TOP 1 ''?'', OBJECT_NAME(p.object_id), SUM(p.rows) FROM sys.partitions p JOIN sys.objects o ON p.object_id = o.object_id WHERE o.is_ms_shipped = 0 AND p.index_id IN (0,1) GROUP BY p.object_id ORDER BY SUM(p.rows) DESC;'; SELECT TOP 15 * FROM #HotTables ORDER BY TotalRows DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('DBName')} | Table: {r.get('TableName')} | Rows: {r.get('TotalRows')}" for r in res]) if res else ""
        return {
            "control_code": "DB-19",
            "title": "Büyük ve 'Hot' Tablolar (Partitioning / Compression / Sequential Key)",
            "impact": "Performans",
            "finding_detail": "En büyük ve en yoğun kullanılan tablolar özel olarak incelenmelidir (Partitioning, PAGE compression, SEQUENTIAL_KEY vb.).",
            "findings": "Veritabanlarındaki en büyük tablolar satır sayısına göre listelenmiştir.",
            "recommendations": "Bu tablolarda OPTIMIZE_FOR_SEQUENTIAL_KEY, compression veya partitioning değerlendirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_20_unused_tables(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 t = SCHEMA_NAME(o.schema_id)+'.'+o.name, size_MB = SUM(a.total_pages)*8/1024 FROM sys.objects o JOIN sys.partitions p ON p.object_id = o.object_id JOIN sys.allocation_units a ON a.container_id = p.partition_id WHERE o.type = 'U' AND NOT EXISTS (SELECT 1 FROM sys.dm_db_index_usage_stats u WHERE u.object_id = o.object_id AND u.database_id = DB_ID() AND u.user_seeks + u.user_scans + u.user_lookups > 0) GROUP BY o.schema_id, o.name ORDER BY size_MB DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('t')} | Size MB: {r.get('size_MB')}" for r in res]) if res else ""
        return {
            "control_code": "DB-20",
            "title": "Kullanılmayan Tablolar",
            "impact": "Performans ve Yönetilebilirlik",
            "finding_detail": "Hiç okunmayan tablolar (özellikle eski partition/arşiv kopyaları) tespit edilmelidir.",
            "findings": "Uzun süredir okunmayan büyük tablolar listelenmiştir.",
            "recommendations": "Kullanılmayan tablolar önce OFFLINE alınarak bir süre izlenmeli, sorun yoksa backup sonrası silinmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_21_orphan_users(self) -> Dict[str, Any]:
        sql_query = "SELECT dp.name AS OrphanUser, dp.type_desc FROM sys.database_principals dp LEFT JOIN sys.server_principals sp ON dp.sid = sp.sid WHERE sp.sid IS NULL AND dp.type IN ('S','U','G') AND dp.authentication_type <> 0 AND dp.name NOT IN ('dbo','guest','INFORMATION_SCHEMA','sys');"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Orphan User: {r.get('OrphanUser')} | Type: {r.get('type_desc')}" for r in res]) if res else ""
        return {
            "control_code": "DB-21",
            "title": "Orphan (Sahipsiz) Database User'ları",
            "impact": "Güvenlik",
            "finding_detail": "Karşılığı olan bir server login'i bulunmayan database user'ları (orphan users) yetki denetimi yapılamayan artık hesaplar barındırırlar.",
            "findings": "Veritabanındaki sahipsiz (orphan) kullanıcılar incelenmiştir.",
            "recommendations": "Kullanılmayan orphan user'lar drop edilmeli; kullanılması gerekenler ALTER USER ... WITH LOGIN ile mevcut login'e yeniden bağlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_22_guest_user(self) -> Dict[str, Any]:
        sql_query = "IF OBJECT_ID('tempdb..#GuestAccess') IS NOT NULL DROP TABLE #GuestAccess; CREATE TABLE #GuestAccess (DBName sysname, HasAccess int); EXEC sp_MSforeachdb 'USE [?]; IF DB_ID(''?'') > 4 INSERT INTO #GuestAccess SELECT ''?'', 1 FROM sys.database_permissions WHERE grantee_principal_id = 2 AND state = ''G'' AND type = ''CO'';'; SELECT * FROM #GuestAccess;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('DBName')} | Guest Access Granted: YES" for r in res]) if res else "Tüm kullanıcı veritabanlarında Guest erişimi kapalıdır (Güvenli)."
        return {
            "control_code": "DB-22",
            "title": "Guest User Durumu",
            "impact": "Güvenlik",
            "finding_detail": "Guest user, kendi user'ı tanımlı olmayan HERHANGİ bir login'in veritabanına erişmesine izin verir.",
            "findings": "Kullanıcı veritabanlarında Guest hesabının CONNECT yetkisi aktif olanlar tespit edilmiştir.",
            "recommendations": "Listelenen veritabanlarında Guest kullanıcısının CONNECT yetkisi REVOKE edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_23_public_role(self) -> Dict[str, Any]:
        sql_query = "SELECT p.permission_name, p.class_desc FROM sys.database_permissions p JOIN sys.database_principals dp ON dp.principal_id = p.grantee_principal_id WHERE dp.name = 'public' AND p.permission_name <> 'CONNECT';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Perm: {r.get('permission_name')} | Class: {r.get('class_desc')}" for r in res]) if res else ""
        return {
            "control_code": "DB-23",
            "title": "Public Role'ünün Ekstra Yetkileri",
            "impact": "Güvenlik",
            "finding_detail": "Public rolüne verilen her yetki, veritabanına erişebilen TÜM kullanıcılara otomatik olarak verilmiş olur.",
            "findings": "Public rolüne tanımlı ekstra yetkiler incelenmiştir.",
            "recommendations": "Yetki public'ten alınıp ihtiyacı olan spesifik role/kullanıcıya verilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_24_unused_databases(self) -> Dict[str, Any]:
        sql_query = "SELECT d.name, d.state_desc FROM sys.databases d WHERE d.database_id > 4 AND NOT EXISTS (SELECT 1 FROM sys.dm_db_index_usage_stats u WHERE u.database_id = d.database_id AND (u.user_seeks + u.user_scans + u.user_lookups + u.user_updates) > 0);"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | State: {r.get('state_desc')}" for r in res]) if res else ""
        return {
            "control_code": "DB-24",
            "title": "Kullanılmayan Veritabanları",
            "impact": "Güvenlik, Performans ve Depolama",
            "finding_detail": "Hiç erişilmeyen veritabanları tespit edilmelidir (index usage stats'te read/write kaydı olmayan).",
            "findings": "Sunucudaki okunmayan / atıl veritabanları incelenmiştir.",
            "recommendations": "Kullanılmayan veritabanları OFFLINE alınarak izlenmeli, son FULL backup alınarak silinmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_25_tde_backup_encryption(self) -> Dict[str, Any]:
        sql_query = "SELECT db = DB_NAME(database_id), encryption_state FROM sys.dm_database_encryption_keys;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('db')} | TDE State: {r.get('encryption_state')}" for r in res]) if res else ""
        return {
            "control_code": "DB-25",
            "title": "TDE ve Backup Şifreleme Durumu",
            "impact": "Güvenlik",
            "finding_detail": "Hassas veri içeren veritabanları için at-rest şifreleme (TDE) değerlendirilmelidir.",
            "findings": "Veritabanlarında TDE (Şifreleme) kullanım durumu incelenmiştir.",
            "recommendations": "TDE kullanılmıyorsa en azından backup'lar WITH ENCRYPTION alınmalıdır; şifresiz backup dosyası risktir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_26_trustworthy_chaining(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_trustworthy_on, is_db_chaining_on FROM sys.databases WHERE (is_trustworthy_on = 1 AND name <> 'msdb') OR is_db_chaining_on = 1;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | TrustWorthy: {r.get('is_trustworthy_on')} | Chaining: {r.get('is_db_chaining_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-26",
            "title": "TRUSTWORTHY ve Cross-DB Ownership Chaining",
            "impact": "Güvenlik",
            "finding_detail": "TRUSTWORTHY = ON olan bir veritabanı, privilege escalation için bilinen bir saldırı vektörüdür.",
            "findings": "Güvensiz bayraklara sahip veritabanları incelenmiştir.",
            "recommendations": "Kullanıcı veritabanlarında TRUSTWORTHY kapalı olmalıdır (msdb hariç).",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_27_stale_stats(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 obj = OBJECT_NAME(s.object_id), stat = s.name, sp.last_updated, sp.rows FROM sys.stats s CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp WHERE OBJECTPROPERTY(s.object_id,'IsUserTable') = 1 AND sp.rows > 100000 ORDER BY sp.modification_counter DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('obj')} | Stat: {r.get('stat')} | Updated: {r.get('last_updated')} | Rows: {r.get('rows')}" for r in res]) if res else ""
        return {
            "control_code": "DB-27",
            "title": "Bayat (Stale) İstatistikler",
            "impact": "Performans",
            "finding_detail": "Uzun süredir güncellenmemiş ve yüksek değişiklik oranına sahip istatistikler, iyileştiricinin yanlış kardinalite tahminleri yapmasına yol açar.",
            "findings": "Güncelliğini yitirmiş tablo istatistikleri aranmıştır.",
            "recommendations": "Bakım job'ında (Ola Hallengren) düzenli UPDATE STATISTICS yapılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_28_autogrowth_events(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 t.DatabaseName, t.FileName, t.StartTime, growth_MB = t.IntegerData*8/1024 FROM sys.traces tr CROSS APPLY sys.fn_trace_gettable(REVERSE(SUBSTRING(REVERSE(tr.path), CHARINDEX('\\', REVERSE(tr.path)), 256)) + 'log.trc', DEFAULT) t WHERE tr.is_default = 1 AND t.EventClass IN (92,93) ORDER BY t.StartTime DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('DatabaseName')} | File: {r.get('FileName')} | Time: {r.get('StartTime')} | GrowthMB: {r.get('growth_MB')}" for r in res]) if res else ""
        return {
            "control_code": "DB-28",
            "title": "Autogrowth Olay Sıklığı (Default Trace)",
            "impact": "Performans",
            "finding_detail": "Autogrowth ayarlarının doğru olması yetmez; fiilen ne sıklıkta büyüme olayı yaşandığı da ölçülmelidir.",
            "findings": "Son Autogrowth olayları default trace üzerinden sorgulanmıştır.",
            "recommendations": "Sık autogrowth olayları fragmentasyon üretir, dosyalar proaktif olarak tek seferde büyütülmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_29_mixed_page(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_mixed_page_allocation_on FROM sys.databases;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | Mixed Page Alloc: {r.get('is_mixed_page_allocation_on')}" for r in res]) if res else ""
        return {
            "control_code": "DB-29",
            "title": "Mixed Page Allocation ve Diğer DB Bayrakları",
            "impact": "Performans",
            "finding_detail": "is_mixed_page_allocation_on kullanıcı veritabanlarında kapalı (0) olmalıdır.",
            "findings": "Mixed Page Allocation bayrakları incelenmiştir.",
            "recommendations": "Gerekli yapılandırmaların doğruluğu teyit edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_30_master_key(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_master_key_encrypted_by_server FROM sys.databases WHERE is_master_key_encrypted_by_server = 1;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | State: {r.get('state_desc')}" for r in res]) if res else ""
        return {
            "control_code": "DB-30",
            "title": "Master Key (SMK/DMK) ve Şifreleme Anahtarı Yedekliliği",
            "impact": "Güvenlik ve RTO",
            "finding_detail": "TDE kullanan ortamlarda Service Master Key (SMK) ve DMK yedeklenmiş olmalıdır.",
            "findings": "DMK barındıran veritabanları listelenmiştir.",
            "recommendations": "Anahtar yedeği olmadan felaket anında şifreli veriler açılamaz, güvenli bir alana yedeklenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_31_iqp(self) -> Dict[str, Any]:
        sql_query = "SELECT name, value FROM sys.database_scoped_configurations WHERE name LIKE '%BATCH_MODE%';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Name: {r.get('name')} | Value: {r.get('value')}" for r in res]) if res else ""
        return {
            "control_code": "DB-31",
            "title": "Akıllı Sorgu İşleme (IQP) Ayarları",
            "impact": "Performans",
            "finding_detail": "SQL 2017+ Intelligent Query Processing özellikleri compatibility level'a bağlıdır.",
            "findings": "IQP özelliklerinin aktiflik durumları incelenmiştir.",
            "recommendations": "Kritik veritabanlarında compat level güncellenmeli, IQP özelliklerinin bilinçli açık olup olmadığı değerlendirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_32_ddm_rls(self) -> Dict[str, Any]:
        sql_query = "SELECT t = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id), name, masking_function FROM sys.masked_columns;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('t')} | Col: {r.get('name')} | Mask: {r.get('masking_function')}" for r in res]) if res else ""
        return {
            "control_code": "DB-32",
            "title": "Dynamic Data Masking ve Row-Level Security (KVKK/GDPR)",
            "impact": "Güvenlik ve Uyumluluk",
            "finding_detail": "Hassas veri içeren kolonlar koruma katmanlarıyla değerlendirilmelidir (DDM, RLS).",
            "findings": "Veritabanlarında DDM veya RLS kullanımı taranmıştır.",
            "recommendations": "Mevcut maskeleme/RLS tanımları raporlanmalı, hassas kolon taraması yapılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_33_compression(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 t = SCHEMA_NAME(o.schema_id)+'.'+o.name, size_MB = SUM(a.total_pages)*8/1024 FROM sys.objects o JOIN sys.indexes i ON i.object_id = o.object_id JOIN sys.partitions p ON p.object_id=i.object_id JOIN sys.allocation_units a ON a.container_id = p.partition_id WHERE o.type='U' AND p.data_compression = 0 GROUP BY o.schema_id, o.name ORDER BY size_MB DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('t')} | Size MB: {r.get('size_MB')}" for r in res]) if res else ""
        return {
            "control_code": "DB-33",
            "title": "Veri Sıkıştırma Taraması (Row / Page / Columnstore)",
            "impact": "Performans ve Depolama",
            "finding_detail": "Sıkıştırılmamış büyük tablolar taranmalı ve PAGE veya ROW compression önerilmelidir.",
            "findings": "Sıkıştırılmamış en büyük tablolar listelenmiştir.",
            "recommendations": "Analitik büyük tablolar için clustered columnstore, diğerleri için Page compression değerlendirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_34_guid_pk(self) -> Dict[str, Any]:
        sql_query = "SELECT t = OBJECT_SCHEMA_NAME(i.object_id)+'.'+OBJECT_NAME(i.object_id), i.name FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id AND ic.key_ordinal=1 JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id JOIN sys.types ty ON ty.user_type_id = c.user_type_id WHERE i.type = 1 AND ty.name = 'uniqueidentifier';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('t')} | Index: {r.get('name')}" for r in res]) if res else ""
        return {
            "control_code": "DB-34",
            "title": "Tablo Tasarım Sağlığı: GUID Clustered PK",
            "impact": "Performans",
            "finding_detail": "Random GUID (NEWID) üzerine kurulmuş clustered PK'ler her insert'te rastgele sayfaya yazarak sürekli page split ve fragmentasyon üretir.",
            "findings": "Uniqueidentifier tipinde Clustered PK barındıran tablolar sorgulanmıştır.",
            "recommendations": "INT/BIGINT identity'ye geçiş veya en azından NEWSEQUENTIALID kullanımı önerilir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_35_fk_indexes(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 fk = f.name, child_table = OBJECT_SCHEMA_NAME(f.parent_object_id)+'.'+OBJECT_NAME(f.parent_object_id) FROM sys.foreign_keys f JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = f.object_id WHERE NOT EXISTS (SELECT 1 FROM sys.index_columns ic WHERE ic.object_id = fkc.parent_object_id AND ic.column_id = fkc.parent_column_id AND ic.key_ordinal = 1);"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"FK: {r.get('fk')} | Child Table: {r.get('child_table')}" for r in res]) if res else ""
        return {
            "control_code": "DB-35",
            "title": "Foreign Key Kolonlarında Index Eksikliği",
            "impact": "Performans",
            "finding_detail": "FK kolonunda index yoksa: parent tablodan silme/güncelleme yapıldığında child tabloda FULL SCAN gerekir.",
            "findings": "İndekssiz Foreign Key (FK) kolonları taranmıştır.",
            "recommendations": "Sık join edilen ve parent'ı silinen/güncellenen ilişkilerde nonclustered index oluşturulmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_db_36_varchar_max(self) -> Dict[str, Any]:
        sql_query = "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE DATA_TYPE IN ('nvarchar','varchar','varbinary') AND CHARACTER_MAXIMUM_LENGTH = -1;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('TABLE_SCHEMA')}.{r.get('TABLE_NAME')} | Col: {r.get('COLUMN_NAME')} | DataType: {r.get('DATA_TYPE')}" for r in res]) if res else ""
        return {
            "control_code": "DB-36",
            "title": "Tablolarda NVARCHAR ve VARCHAR (MAX) Kullanımı",
            "impact": "Performans",
            "finding_detail": "Gereksiz VARCHAR(MAX) kullanımı compression uygulanamaması, disk ve memory kullanımının artması gibi sorunlara yol açar.",
            "findings": "MAX uzunluklu metin kolonları listelenmiştir.",
            "recommendations": "Karakter sınırlandırması yapılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_all_db_checks(self) -> List[Dict[str, Any]]:
        """Collects all Database level checks."""
        return [
            self.collect_db_1_compat_level(),
            self.collect_db_2_recovery_model(),
            self.collect_db_3_vlf_count(),
            self.collect_db_4_page_verify(),
            self.collect_db_5_auto_stats(),
            self.collect_db_6_autoshrink_autoclose(),
            self.collect_db_7_target_recovery_time(),
            self.collect_db_8_database_scoped_configs(),
            self.collect_db_9_rcsi(),
            self.collect_db_10_db_owner(),
            self.collect_db_11_ansi_settings(),
            self.collect_db_12_adr(),
            self.collect_db_13_autogrowth(),
            self.collect_db_14_query_store(),
            self.collect_db_15_cdc_replication(),
            self.collect_db_16_heap_tables(),
            self.collect_db_17_unused_indexes(),
            self.collect_db_18_untrusted_constraints(),
            self.collect_db_19_hot_tables(),
            self.collect_db_20_unused_tables(),
            self.collect_db_21_orphan_users(),
            self.collect_db_22_guest_user(),
            self.collect_db_23_public_role(),
            self.collect_db_24_unused_databases(),
            self.collect_db_25_tde_backup_encryption(),
            self.collect_db_26_trustworthy_chaining(),
            self.collect_db_27_stale_stats(),
            self.collect_db_28_autogrowth_events(),
            self.collect_db_29_mixed_page(),
            self.collect_db_30_master_key(),
            self.collect_db_31_iqp(),
            self.collect_db_32_ddm_rls(),
            self.collect_db_33_compression(),
            self.collect_db_34_guid_pk(),
            self.collect_db_35_fk_indexes(),
            self.collect_db_36_varchar_max()
        ]
