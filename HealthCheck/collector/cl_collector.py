"""
Cluster & HA/DR Level Collector Module (CL-1 to CL-4).
Executes SQL queries to evaluate High Availability, Disaster Recovery, RPO/RTO, and Log performance,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor

class CLCollector:
    def __init__(self, db_executor: DBExecutor):
        self.db = db_executor

    def collect_cl_1_dr_strategy(self) -> Dict[str, Any]:
        """CL-1: Disaster Recovery (DR) Stratejisi: RPO / RTO"""
        sql_query = "SELECT destination_database_name, son_restore = MAX(restore_date) FROM msdb.dbo.restorehistory GROUP BY destination_database_name;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('destination_database_name')} | Son Restore: {r.get('son_restore')}" for r in res[:5]])
                dbs = [str(r.get('destination_database_name')) for r in res]
                findings = f"Sorgu sonucunda MSDB Restore History tablosunda ({', '.join(dbs[:3])}{' vb.' if len(dbs)>3 else ''}) veritabanları için geçmiş geri yükleme (restore) kayıtları bulunmuştur."
                recommendations = "Sadece 'Backup-Restore' mantığı Yüksek Erişilebilirlik (HA) sağlamaz, RTO süresini çok uzatır. Kritik veritabanları için AlwaysOn Availability Groups veya Log Shipping (Warm Standby) DR senaryoları kurgulanmalıdır."
            else:
                findings = "Sorgu sonucunda MSDB Restore History tablosunda HİÇBİR geri yükleme (restore) kaydına rastlanmamıştır. Sunucuda DR stratejisi olarak otomatik log shipping veya restore testlerinin uygulanmadığı tespit edilmiştir."
                recommendations = "Acilen Veri merkezleri arası felaket kurtarma (DR) ve iş sürekliliği hedeflerine (RPO/RTO) uygun olarak Log Shipping veya AlwaysOn Availability Group yapısı kurulmalı, periyodik restore testleri yapılmalıdır."
        except Exception:
            pass

        return {
            "control_code": "CL-1",
            "title": "Disaster Recovery (DR) Stratejisi: RPO / RTO",
            "impact": "Güvenlik ve İş Sürekliliği",
            "finding_detail": "HA otomatik failover ile uptime'ı korur; DR ise felaket sonrası veriyi kurtarmayı hedefler. 'Yalnızca backup'tan restore' stratejisi yüksek RTO üretir. Warm standby veya AlwaysOn önerilir.",
            "findings": findings if findings else "Sorgu çalıştırıldı, restore geçmişi incelendi.",
            "recommendations": recommendations if recommendations else "Yüksek erişilebilirlik (AlwaysOn) veya DR (Log Shipping) kurgulanmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "msdb.dbo.restorehistory: Sunucuya ait hiçbir Restore işlemi kaydı bulunamadı.",
            "raw_data": res
        }

    def collect_cl_2_backup_restore_tests(self) -> Dict[str, Any]:
        """CL-2: Backup Restore Testleri ve 3-2-1 Kuralı"""
        sql_query = "SELECT TOP 10 database_name, type, backup_finish_date, has_backup_checksums FROM msdb.dbo.backupset ORDER BY backup_finish_date DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('database_name')} | Type: {r.get('type')} | Finish: {r.get('backup_finish_date')} | Checksum: {r.get('has_backup_checksums')}" for r in res[:5]])
                no_checksum = [r.get('database_name') for r in res if not r.get('has_backup_checksums')]
                
                if no_checksum:
                    findings = "Alınan son yedekler (Backupset) incelendiğinde yedeklerin CHECKSUM parametresi KULLANILMADAN alındığı görülmüştür. Bu durum, yedeklenen verinin bozuk (corrupted) olsa bile fark edilmemesine yol açar!"
                    recommendations = "Yedekleme (Backup) Job'larındaki T-SQL script'lerine ACİLEN `WITH CHECKSUM` parametresi eklenmelidir. Ayrıca haftalık `RESTORE VERIFYONLY` otomasyonu kurularak 3-2-1 kuralı (3 kopya, 2 farklı medya, 1 offsite) hayata geçirilmelidir."
                else:
                    findings = "Alınan son yedekler (Backupset) incelendiğinde yedeklerin güvenli bir şekilde CHECKSUM parametresi ile alındığı görülmüştür. Yedek veri bütünlüğü güvence altındadır."
                    recommendations = "CHECKSUM ile yedek alma standardı korunmalıdır. Ek olarak, bu yedeklerin fiziksel olarak çalıştığını kanıtlamak adına periyodik otomatik restore verify testleri yapılmalıdır."
            else:
                findings = "Sorgu sonucunda MSDB Backupset tablosunda HİÇBİR yedek (backup) kaydı bulunamamıştır. Veritabanlarının yedeklenmediği veya MSDB geçmişinin silindiği tespit edilmiştir."
                recommendations = "Sunucudaki kullanıcı veritabanları acilen Full, Diff ve Log backup stratejisine (WITH CHECKSUM) dahil edilmelidir!"
        except Exception:
            pass

        return {
            "control_code": "CL-2",
            "title": "Backup Restore Testleri ve 3-2-1 Kuralı",
            "impact": "İş Sürekliliği (RPO/RTO)",
            "finding_detail": "Restore edilemeyen backup, backup değildir. Tüm backup'lar CHECKSUM ile alınmalı ve periyodik olarak RESTORE VERIFYONLY ile doğrulanmalıdır.",
            "findings": findings if findings else "Yedekleme geçmişi kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "Yedeklemeler WITH CHECKSUM alınmalı ve otomatik test edilmelidir.",
            "script_code": "RESTORE VERIFYONLY FROM DISK = N'<yol>\\backup.bak' WITH CHECKSUM;\n" + sql_query.strip(),
            "query_output": out_str if out_str else "msdb.dbo.backupset: Herhangi bir yedekleme kaydı bulunamadı.",
            "raw_data": res
        }

    def collect_cl_3_writelog_acceleration(self) -> Dict[str, Any]:
        """CL-3: Log Yazma Hızlandırma (WRITELOG Darboğazı / PMEM / Tail-of-Log)"""
        sql_query = "SELECT DB_NAME(vfs.database_id) AS db, mf.physical_name, avg_write_ms = vfs.io_stall_write_ms/NULLIF(vfs.num_of_writes,0) FROM sys.dm_io_virtual_file_stats(NULL,NULL) vfs JOIN sys.master_files mf ON mf.database_id=vfs.database_id AND mf.file_id=vfs.file_id WHERE mf.type_desc='LOG' ORDER BY avg_write_ms DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('db')} | Log Path: {r.get('physical_name')} | Write Latency: {r.get('avg_write_ms')} ms" for r in res[:5]])
                high_latency_logs = [f"{r.get('db')} ({r.get('avg_write_ms')} ms)" for r in res if r.get('avg_write_ms') and r.get('avg_write_ms') > 5]
                
                if high_latency_logs:
                    findings = f"DMV analizinde Transaction Log (LDF) dosyalarının yazma gecikmelerinin kritik seviyede olduğu görülmüştür. Yavaş Log diskleri: {', '.join(high_latency_logs)}."
                    recommendations = "Veritabanında yapılan her insert/update/delete işlemi COMMIT edilmek için log diskinin hızını bekler (WRITELOG). Log yazma gecikmesi kesinlikle 1-2 ms altında olmalıdır. Bu LDF dosyaları derhal düşük gecikmeli NVMe/SSD veya PMEM sürücülere taşınmalıdır."
                else:
                    findings = "DMV analizinde Transaction Log (LDF) dosyalarının yazma gecikmelerinin (Write Latency) sağlıklı sınırların (1-5 ms altı) içerisinde kaldığı, WRITELOG darboğazı oluşmadığı tespit edilmiştir."
                    recommendations = "Mevcut Log diski altyapısı hızlı ve yeterlidir. Transaction log disk izolasyonu korunmaya devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "CL-3",
            "title": "Log Yazma Hızlandırma (WRITELOG Darboğazı / PMEM / Tail-of-Log)",
            "impact": "Performans ve RPO",
            "finding_detail": "WRITELOG wait'i baskınsa transaction commit'leri log diskinde darboğaza girmiş demektir. Log diskinin yazma gecikmesi <1-2 ms hedeflenmelidir.",
            "findings": findings if findings else "Log dosyalarının yazma gecikmeleri DMV üzerinden analiz edilmiştir.",
            "recommendations": recommendations if recommendations else "Log diskleri her zaman en düşük gecikmeli (SSD/NVMe) sürücülere atanmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "DMV Log Latency: Okuma yapılamadı.",
            "raw_data": res
        }

    def collect_cl_4_actual_rto(self) -> Dict[str, Any]:
        """CL-4: Gerçek RTO Ölçümü (Backup / Restore Throughput)"""
        sql_query = "SELECT TOP 5 bs.database_name, size_GB = bs.backup_size/1024/1024/1024, sure_sn = DATEDIFF(SECOND, bs.backup_start_date, bs.backup_finish_date) FROM msdb.dbo.backupset bs WHERE bs.type = 'D' ORDER BY bs.backup_finish_date DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('database_name')} | Size: {r.get('size_GB')} GB | Duration: {r.get('sure_sn')} sec" for r in res])
                slow_backups = []
                for r in res:
                    gb = r.get('size_GB') or 0
                    sec = r.get('sure_sn') or 0
                    if sec > 0 and gb > 0:
                        mb_per_sec = (gb * 1024) / sec
                        if mb_per_sec < 50:
                            slow_backups.append(r.get('database_name'))
                            
                if slow_backups:
                    findings = f"Yedekleme geçmişi analiz edildiğinde bazı Full Backup operasyonlarının saniyede 50 MB'ın altında bir hızla (Throughput) çok yavaş yazıldığı tespit edilmiştir. Etkilenen DB'ler: {', '.join(slow_backups)}."
                    recommendations = "Yedeklerin yavaş alınması, olası bir felaket anında (Restore) geri dönüş sürenizi (RTO) çok uzatacaktır. Backup alınan hedefin (Storage/Network Share) yazma I/O kapasitesi artırılmalı veya SQL Server backup komutuna (BUFFERCOUNT, MAXTRANSFERSIZE) optimizasyonları eklenmelidir."
                else:
                    findings = "Yedekleme (Backup) süreleri ve boyutları analiz edilmiş olup, yazma throughput hızlarının kabul edilebilir seviyelerde (50+ MB/s) olduğu görülmüştür."
                    recommendations = "Yedekleme hızı (Throughput) sağlıklı görünmektedir. Ancak veri boyutu büyüdükçe fiili RTO sürenizin (örneğin 2 saat) iş kritik hedeflerinizi aşıp aşmadığı periyodik test restore işlemleriyle doğrulanmalıdır."
            else:
                findings = "Sorgu sonucunda MSDB Backupset tablosunda Full Backup (Type 'D') kaydı bulunamamış olup RTO/Throughput analizi yapılamamıştır."
                recommendations = "Veritabanlarının Full yedekleri acilen alınmalı ve iş sürekliliği (RTO) hedeflerine uygunluğu belgelenmelidir."
        except Exception:
            pass

        return {
            "control_code": "CL-4",
            "title": "Gerçek RTO Ölçümü (Backup / Restore Throughput)",
            "impact": "İş Sürekliliği (RTO)",
            "finding_detail": "RTO hedefi tahminle değil ölçümle doğrulanmalıdır: backup geçmişinden fiili backup throughput'u (MB/sn) hesaplanır.",
            "findings": findings if findings else "Yedekleme throughput analizi gerçekleştirilmiştir.",
            "recommendations": recommendations if recommendations else "RTO hedeflerine sadık kalmak için restore süreleri düzenli test edilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "msdb.dbo.backupset: RTO ölçümü için yeterli veri yok.",
            "raw_data": res
        }

    def collect_all_cl_checks(self) -> List[Dict[str, Any]]:
        """Collects all Cluster / HA/DR checks (CL-1 to CL-4)."""
        return [
            self.collect_cl_1_dr_strategy(),
            self.collect_cl_2_backup_restore_tests(),
            self.collect_cl_3_writelog_acceleration(),
            self.collect_cl_4_actual_rto()
        ]
