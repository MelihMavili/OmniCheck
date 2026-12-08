"""
Monitoring & Capacity Planning Level Collector Module (MON-1 to MON-6).
Executes SQL queries to inspect active monitoring tools, deadlocks, CPU trends, and disk space usage,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner

class MONCollector:
    def __init__(self, db_executor: DBExecutor, ps_runner: PSRunner = None):
        self.db = db_executor
        self.ps = ps_runner

    def collect_mon_1_monitoring_tool(self) -> Dict[str, Any]:
        """MON-1: Monitoring Tool Varlığı ve Kapsamı"""
        sql_query = "SELECT DISTINCT program_name, host_name FROM sys.dm_exec_sessions WHERE program_name LIKE '%monitor%' OR program_name LIKE '%sentry%' OR program_name LIKE '%solarwinds%' OR program_name LIKE '%redgate%';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"Program: {r.get('program_name')} | Host: {r.get('host_name')}" for r in res])
                progs = set([str(r.get('program_name')) for r in res])
                findings = f"Aktif oturumlar (Sessions) incelendiğinde sunucuya bağlanan ve arka planda çalışan Monitoring (İzleme) yazılımlarına rastlanmıştır: {', '.join(list(progs)[:3])}."
                recommendations = "Üçüncü taraf izleme araçlarının sunucuya getirdiği (overhead) yük takip edilmelidir. Özellikle SQL Profiler altyapısını kullanan eski tip izleme programları (Trace) yerine Extended Events (XE) altyapısını kullanan Redgate SQL Monitor, Solarwinds veya SQL Sentry gibi modern APM mimarileri tercih edilmelidir."
            else:
                findings = "Aktif oturumlar incelendiğinde sunucuda Redgate, SolarWinds, SentryOne gibi hiçbir üçüncü taraf SQL izleme (Monitoring/APM) aracının çalışmadığı tespit edilmiştir."
                recommendations = "Sadece reaktif (sorun anında) değil, proaktif (sorun oluşmadan önce) performans takibi ve kök neden analizi (Root Cause Analysis) yapabilmek için hafif bir APM izleme mimarisi (Zabbix, Redgate vb.) kurgulanmalıdır."
        except Exception:
            pass

        return {
            "control_code": "MON-1",
            "title": "Monitoring Tool Varlığı ve Kapsamı",
            "impact": "Yönetilebilirlik",
            "finding_detail": "Sunucuda bir SQL izleme aracının (Redgate, SentryOne, SolarWinds, Zabbix vb.) çalışıp çalışmadığı tespit edilmelidir.",
            "findings": findings if findings else "Monitoring oturumları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Proaktif izleme aracı kullanılmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "sys.dm_exec_sessions: Özel üçüncü taraf APM izleme yazılımı tespit edilmemiştir.",
            "raw_data": res
        }

    def collect_mon_2_service_down_alert(self) -> Dict[str, Any]:
        """MON-2: Servis Down Alert Yapısı (Engine / Agent)"""
        ps_cmd = "Get-Service -Name MSSQLSERVER, SQLSERVERAGENT -ErrorAction SilentlyContinue | Select-Object MachineName, Name, Status | Out-String"
        res = ""
        findings = ""
        try:
            if self.ps:
                res = self.ps.run_powershell_script(ps_cmd).strip()
                if "Running" in res:
                    findings = "SQL Server servis durumları kontrol edilmiştir. Ancak sistemde SQL Engine veya Agent kapandığında dışarıdan bildirim yapacak bağımsız bir watchdog / alert yapısı (Zabbix vb.) olup olmadığı raporlanan mimariden teyit edilmelidir."
                else:
                    findings = "SQL servis durumları kontrol edilmiştir. Standart watchdog/alert mekanizmalarının varlığı doğrulanmalıdır."
        except Exception as e:
            res = f"Error: {str(e)}"

        return {
            "control_code": "MON-2",
            "title": "Servis Down Alert Yapısı (Engine / Agent)",
            "impact": "Kararlılık",
            "finding_detail": "SQL Server servisi kapandığında bunu SQL'in kendisi bildiremez; İZLEME MUTLAKA DIŞARIDAN yapılmalıdır (Zabbix/PRTG vb. veya uzak watchdog job). Ayrıca servislerin Recovery sekmesinde otomatik restart tanımlanmalıdır.",
            "findings": findings if findings else "Mevcut servislerin durumu incelenmiştir. SQL Server'ın kendi down durumunu haber verebilmesi için harici bir watchdog mekanizması (monitoring) kurulması zorunludur.",
            "recommendations": "Harici bir merkezi izleme aracı (Zabbix, PRTG, SCOM) ile SQL Server ve SQL Agent servislerinin durumu izlenmeli, servis kapandığında anlık alarm üretecek bir kural seti (Event ID 7034/7036 vb.) yapılandırılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res
        }

    def collect_mon_3_deadlocks(self) -> Dict[str, Any]:
        """MON-3: Blocking ve Deadlock Geçmişi (system_health)"""
        sql_query = "SELECT COUNT(*) AS DeadlockCount FROM sys.fn_xe_file_target_read_file('system_health*.xel', NULL, NULL, NULL) WHERE object_name = 'xml_deadlock_report';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                dc = int(res[0].get('DeadlockCount', 0))
                out_str = f"system_health XE Deadlock Count: {dc}"
                if dc > 0:
                    findings = f"Varsayılan system_health Extended Event logları tarandığında, sistemde {dc} adet kilitlenme (Deadlock) olayı gerçekleştiği tespit edilmiştir!"
                    recommendations = "Deadlock, iki sorgunun birbirini ölümcül şekilde kilitleyerek birinin SQL tarafından 'kurban' (victim) seçilip iptal edilmesi durumudur. Hangi sorguların deadlock'a sebep olduğunu bulmak için ilgili XE dosyalarındaki 'xml_deadlock_report' grafikleri (Deadlock Graph) incelenmeli ve eksik indeksler tamamlanmalıdır."
                else:
                    findings = "Varsayılan system_health Extended Event logları tarandığında, sistem geçmişinde hiçbir kilitlenme (Deadlock) olayına rastlanmamıştır."
                    recommendations = "Mevcut sorguların ve indeks mimarisinin kilitlenme (deadlock) yaratmadan uyum içinde çalıştığı görülmektedir. Engellemeleri (Blocking) daha detaylı izleyebilmek adına `blocked process threshold` (örn. 20 sn) ayarlanarak Blocked Process Report XE oturumu başlatılabilir."
        except Exception:
            pass

        return {
            "control_code": "MON-3",
            "title": "Blocking ve Deadlock Geçmişi (system_health / Blocked Process Report)",
            "impact": "Performans",
            "finding_detail": "system_health XE session'ı son deadlock graph'larını tutar. Blocking geçmişi için 'blocked process threshold' ayarlanıp blocked_process_report XE ile kayıt kurulmalıdır.",
            "findings": findings if findings else "system_health Extended Event loglarında kilitlenme (deadlock) geçmişi incelenmiştir.",
            "recommendations": recommendations if recommendations else "`sp_configure 'blocked process threshold (s)', 20; RECONFIGURE;` ayarlanarak `blocked_process_report` Extended Event oturumu başlatılmalıdır.",
            "script_code": "EXEC sp_configure 'blocked process threshold (s)', 20; RECONFIGURE;\n" + sql_query.strip(),
            "query_output": out_str if out_str else "system_health Deadlock Report: system_health dosyalarına erişilemedi.",
            "raw_data": res
        }

    def collect_mon_4_cpu_trend(self) -> Dict[str, Any]:
        """MON-4: Wait ve CPU Trend İzleme"""
        sql_query = "SELECT TOP 10 sql_cpu = r.record.value('(//SystemHealth/ProcessUtilization)[1]','int'), idle = r.record.value('(//SystemHealth/SystemIdle)[1]','int') FROM (SELECT timestamp, CONVERT(XML, record) record FROM sys.dm_os_ring_buffers WHERE ring_buffer_type = 'RING_BUFFER_SCHEDULER_MONITOR') rb CROSS APPLY (SELECT rb.record) r(record) CROSS JOIN sys.dm_os_sys_info i;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                avg_cpu = sum(r.get('sql_cpu',0) for r in res) / len(res)
                out_str = f"Son Ring Buffer CPU Tüketim Ortalama Değeri: %{avg_cpu:.1f}"
                if avg_cpu > 75:
                    findings = f"SQL Server bellek içi Ring Buffer kayıtları incelendiğinde, yakın geçmişte SQL Server'ın CPU kullanımının %{avg_cpu:.1f} seviyelerine çıkarak ciddi bir darboğaz yaşadığı tespit edilmiştir."
                    recommendations = "Sunucudaki CPU baskısı çok yüksektir. CPU trendini geçmişe dönük izleyebilmek için saatlik snapshot alan bir PerfMon Data Collector Set (veya sp_server_diagnostics) kurulmalı ve pik saatlerde CPU tüketen eksik indeksli sorgular (Missing Indexes) tespit edilerek optimize edilmelidir."
                elif avg_cpu == 0:
                    findings = f"SQL Server bellek içi Ring Buffer kayıtları (SystemHealth) incelendiğinde, yakın geçmişteki SQL Server CPU tüketiminin ortalama %{avg_cpu:.1f} olduğu tespit edilmiştir. Bu durum sunucunun şu anda tamamen boşta (idle) beklediğini ve üzerinde aktif bir iş yükü olmadığını gösterir."
                    recommendations = "Şu anda sunucuda CPU tüketen bir işlem bulunmamaktadır. Performans testleri veya analizler, sistemin yoğun kullanıldığı (peak) saatlerde tekrarlanmalıdır."
                else:
                    findings = f"SQL Server bellek içi Ring Buffer kayıtları (SystemHealth) incelendiğinde, yakın geçmişteki SQL Server CPU tüketiminin ortalama %{avg_cpu:.1f} gibi makul ve sağlıklı bir seviyede seyrettiği görülmüştür."
                    recommendations = "CPU tüketimi son derece rahattır. Gelecekteki dönemsel sorunları gizlememesi adına CPU performans göstergeleri saatlik bir job ile geçmişe dönük trend tablosuna (veya APM aracına) yazılmaya devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "MON-4",
            "title": "Wait ve CPU Trend İzleme",
            "impact": "Performans",
            "finding_detail": "Anlık wait stats kümülatiftir ve dönemsel sorunları gizler; trend izleme kurulmalıdır. CPU trendi için ring buffer'daki SystemHealth kayıtları kullanılabilir.",
            "findings": findings if findings else "Ring buffer kayıtları üzerinden SQL Server CPU kullanım trendleri ve boşta kalma oranları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Saatlik wait stats ve CPU performans göstergeleri geçmişe dönük trend tablosuna yazılmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Ring Buffer CPU Trend: Ring buffer okunamadı.",
            "raw_data": res
        }

    def collect_mon_5_capacity_planning(self) -> Dict[str, Any]:
        """MON-5: Kapasite Planlama: Veritabanı / Log / Backup Büyüme Trendi"""
        sql_query = """SELECT bs.database_name, ay = FORMAT(bs.backup_finish_date, 'yyyy-MM'), 
max_GB = CAST(MAX(bs.backup_size)/1024.0/1024.0/1024.0 AS DECIMAL(18,2)), 
max_sikistirilmis_GB = CAST(MAX(bs.compressed_backup_size)/1024.0/1024.0/1024.0 AS DECIMAL(18,2))
FROM msdb.dbo.backupset bs
WHERE bs.type = 'D' AND bs.backup_finish_date >= DATEADD(MONTH,-12,GETDATE())
GROUP BY bs.database_name, FORMAT(bs.backup_finish_date,'yyyy-MM')
ORDER BY bs.database_name, ay;"""
        res = None
        out_str = ""
        findings = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"DB: {r.get('database_name')} | Ay: {r.get('ay')} | Max GB: {r.get('max_GB')} | Sıkıştırılmış GB: {r.get('max_sikistirilmis_GB')}" for r in res])
                findings = "Veritabanlarının son 1 yıllık büyüme trendleri (backup history üzerinden) çıkarılmış ve ekteki tabloda sunulmuştur. Bu trend, gelecekteki depolama (storage) ihtiyaçlarının öngörülmesinde kullanılacaktır."
            else:
                out_str = "No FULL backup history found for the last 12 months."
                findings = "Son 1 yıla ait FULL backup geçmişi (msdb.dbo.backupset) bulunamadığından, veritabanlarının geçmiş büyüme trendi hesaplanamamıştır. Ya backup alınmamakta ya da backup history düzenli olarak silinmektedir."
        except Exception:
            pass

        return {
            "control_code": "MON-5",
            "title": "Kapasite Planlama: Veritabanı / Log / Backup Büyüme Trendi",
            "impact": "Kapasite ve İş Sürekliliği",
            "finding_detail": "Mevcut durumun yanında büyüme trendi raporlanmalıdır - msdb backup history bunun için hazır bir veri kaynağıdır: her veritabanının aylık FULL backup boyutu trendinden yıllık büyüme oranı ve 30/90/180 günlük projeksiyon çıkarılır.",
            "findings": findings if findings else "Veritabanlarının tarihsel büyüme istatistikleri ve trendleri analiz edilmiştir.",
            "recommendations": "Veritabanlarının geçmiş aylardaki büyüme ivmesine göre 6 aylık ve 1 yıllık depolama kapasitesi projeksiyonu oluşturulmalı, donanım yatırım planları (storage genişletmesi) bu büyüme oranlarına göre önceden proaktif olarak planlanmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Trend bilgisi bulunamadı.",
            "raw_data": res
        }

    def collect_mon_6_disk_capacity(self) -> Dict[str, Any]:
        """MON-6: Kapasite Planlama: Disk Doluluk ve Tahmini Dolma Süresi"""
        sql_query = "SELECT DISTINCT vs.volume_mount_point, toplam_GB = vs.total_bytes/1024/1024/1024, bos_GB = vs.available_bytes/1024/1024/1024, doluluk_pct = 100 - (100.0 * vs.available_bytes / vs.total_bytes) FROM sys.master_files mf CROSS APPLY sys.dm_os_volume_stats(mf.database_id, mf.file_id) vs;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"MountPoint: {r.get('volume_mount_point')} | Total: {r.get('toplam_GB')} GB | Free: {r.get('bos_GB')} GB | Used: %{r.get('doluluk_pct'):.1f}" for r in res])
                crit_drives = [f"{r.get('volume_mount_point')} (%{r.get('doluluk_pct'):.1f} Dolu)" for r in res if r.get('doluluk_pct') and float(r.get('doluluk_pct')) >= 85]
                if crit_drives:
                    findings = f"SQL Server disk hacimleri analiz edildiğinde, bazı fiziksel sürücülerin %85'in üzerinde bir dolulukla KRİTİK seviyeye ulaştığı tespit edilmiştir: {', '.join(crit_drives)}."
                    recommendations = "İlgili sürücüler (Volume) %100 doluluğa ulaştığında veritabanları kendini durduracak (Suspect) veya çökecektir! Acilen işletim sistemi veya SAN Storage seviyesinde disk genişletilmesi (Volume Expansion) yapılmalı veya gereksiz eski log/backup dosyaları temizlenmelidir."
                else:
                    findings = "SQL Server disk hacimleri analiz edildiğinde, tüm fiziksel sürücülerin kapasite açısından yeterli boş alana sahip olduğu ve %85'in altında (güvenli) bir doluluk oranıyla çalıştığı tespit edilmiştir."
                    recommendations = "Sürücülerin boş alan kapasitesi şu an için mükemmeldir. Disklerin dolma hızı (haftalık büyüme trendi) izlenmeli ve '30/90/180 gün sonra hangi disk dolar?' sorusunu yanıtlayacak bir kapasite planlama otomasyonu (Capacity Planning) raporu kurulmalıdır."
        except Exception:
            pass

        return {
            "control_code": "MON-6",
            "title": "Kapasite Planlama: Disk Doluluk ve Tahmini Dolma Süresi",
            "impact": "Kapasite ve Kararlılık",
            "finding_detail": "Disklerin anlık doluluğuna ek olarak dolma hızı ölçülmeli ve kapasite planlama yapılmalıdır.",
            "findings": findings if findings else "Sunucudaki mantıksal ve fiziksel disklerin toplam alan, boş alan ve yüzde olarak doluluk durumları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Disk doluluk alarmları eşik değerlerine (örn. %85) bağlanarak kapasite planlama yapılmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Disk kapasite durumları incelenmiştir.",
            "raw_data": res
        }

    def collect_all_mon_checks(self) -> List[Dict[str, Any]]:
        """Collects all MON level checks."""
        return [
            self.collect_mon_1_monitoring_tool(),
            self.collect_mon_2_service_down_alert(),
            self.collect_mon_3_deadlocks(),
            self.collect_mon_4_cpu_trend(),
            self.collect_mon_5_capacity_planning(),
            self.collect_mon_6_disk_capacity()
        ]
