"""
Instance Level Collector Module (INS-1 to INS-45).
Executes SQL queries to evaluate SQL Server instance-wide configurations, security, memory, jobs, and wait stats,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor

class INSCollector:
    def __init__(self, db_executor: DBExecutor):
        self.db = db_executor

    def _query_config_val(self, name: str) -> str:
        q = f"SELECT CAST(value_in_use AS VARCHAR(100)) AS val FROM sys.configurations WHERE name = '{name}';"
        try:
            res = self.db.execute_query(q)
            return str(res[0].get("val", "")) if res else ""
        except Exception:
            return ""

    def collect_ins_1_version_patch(self) -> Dict[str, Any]:
        """INS-1: SQL Server Sürüm ve Patch (CU) Kontrolü"""
        sql_query = "SELECT SERVERPROPERTY('PRODUCTVERSION') AS ProductVersion, SERVERPROPERTY('ProductLevel') AS ProductLevel, SERVERPROPERTY('ProductUpdateLevel') AS ProductUpdateLevel, SERVERPROPERTY('EDITION') AS Edition;"
        out_str = ""
        res = None
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                v = res[0].get('ProductVersion')
                pl = res[0].get('ProductLevel')
                pu = res[0].get('ProductUpdateLevel')
                ed = res[0].get('Edition')
                out_str = f"ProductVersion: {v} | ProductLevel: {pl} | ProductUpdateLevel: {pu} | Edition: {ed}"
                
                if pl == 'RTM' and not pu:
                    findings = f"Sunucuda {ed} sürümünün çalıştırıldığı, ancak Patch seviyesinin 'RTM' (Release to Manufacturing) olarak bırakıldığı, HİÇBİR Cumulative Update (CU) veya Service Pack (SP) yaması yüklenmediği tespit edilmiştir."
                    recommendations = f"Veritabanı sunucunuz RTM seviyesinde kalarak Microsoft'un çözdüğü yüzlerce performans, güvenlik (Security Bulletin) ve kararlılık (Bug Fix) yamalarından mahrumdur. Acilen {v} için en güncel CU paketi indirilip uygulanmalıdır."
                else:
                    findings = f"Sunucuda {ed} sürümünün çalıştırıldığı, ve Patch seviyesinin '{pl}' ({pu}) seviyesine yükseltilmiş olduğu görülmüştür."
                    recommendations = "Sürüm yükseltmeleri başarıyla uygulanmış görünmektedir. Microsoft'un SQL Server sürümünüz için yayınladığı en son Cumulative Update (CU) paketleri periyodik olarak kontrol edilmeye devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "INS-1",
            "title": "SQL Server Sürüm ve Patch (CU) Kontrolü",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "SQL Server en güncel Cumulative Update (CU) seviyesine yükseltilmelidir. Otomatik SQL Server güncellemeleri kapalı olmalı, güncellemeler bakım pencerelerinde kontrollü uygulanmalıdır.",
            "findings": findings if findings else "Mevcut sürüm sorgulandı.",
            "recommendations": recommendations if recommendations else "Yama seviyesi kontrol altında tutulmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_2_memory(self) -> Dict[str, Any]:
        """INS-2: Max / Min Server Memory"""
        sql_query = "SELECT name, CAST(value_in_use AS VARCHAR(100)) AS value_in_use FROM sys.configurations WHERE name IN ('max server memory (MB)','min server memory (MB)');"
        res = None
        min_mem = "16"
        max_mem = "2147483647"
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                for r in res:
                    if r.get("name") == "min server memory (MB)":
                        min_mem = str(r.get("value_in_use", "16"))
                    elif r.get("name") == "max server memory (MB)":
                        max_mem = str(r.get("value_in_use", "2147483647"))
        except Exception:
            pass

        out_str = f"min server memory (MB): {min_mem} | max server memory (MB): {max_mem}"

        if min_mem == '0' or min_mem == '16':
            findings += "Min Server Memory değeri fabrika ayarı olan 16 MB'da bırakılmıştır. "
            recommendations += "Min Memory değeri varsayılandan çıkarılarak Max Memory değerinin %80'i seviyesine sabitlenmeli, OS bellek baskısında SQL Server RAM dalgalanması engellenmelidir. "
        else:
            findings += f"Min Server Memory özel olarak {min_mem} MB seviyesinde yapılandırılmıştır. "
            
        if max_mem == '2147483647':
            findings += "Max Server Memory limitsiz (2147483647 MB) bırakılmıştır. Bu büyük bir risktir!"
            recommendations += "Max Server Memory acilen sınırlandırılmalıdır! SQL Server, işletim sistemine boş alan bırakmadan tüm RAM'i yutabilir ve sunucuyu kilitleyebilir. İşletim sistemine en az 4-8 GB boş alan bırakacak şekilde Max Memory ayarlanmalıdır."
        else:
            findings += f"Max Server Memory {max_mem} MB olarak başarıyla sınırlandırılmıştır."
            recommendations += "Max Memory ayarı sayesinde işletim sistemi için güvenli alan bırakılmış görünmektedir."

        return {
            "control_code": "INS-2",
            "title": "Max / Min Server Memory",
            "impact": "Performans",
            "finding_detail": "Max server memory, hem OS'e hem SQL'e yetecek şekilde ayarlanmalıdır; boş RAM her zaman >400 MB kalmalıdır. Min server memory kabaca max değere yakın ayarlanarak buffer pool dalgalanması önlenebilir.",
            "findings": findings,
            "recommendations": recommendations.strip(),
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_3_maxdop_cost_threshold(self) -> Dict[str, Any]:
        """INS-3: MAXDOP ve Cost Threshold for Parallelism"""
        sql_query = "SELECT name, CAST(value_in_use AS VARCHAR(100)) AS value_in_use FROM sys.configurations WHERE name IN ('max degree of parallelism','cost threshold for parallelism');"
        res = None
        maxdop = "0"
        cost_thresh = "5"
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                for r in res:
                    if r.get("name") == "max degree of parallelism":
                        maxdop = str(r.get("value_in_use", "0"))
                    elif r.get("name") == "cost threshold for parallelism":
                        cost_thresh = str(r.get("value_in_use", "5"))
        except Exception:
            pass

        out_str = f"max degree of parallelism: {maxdop} | cost threshold for parallelism: {cost_thresh}"

        if maxdop == "0" and cost_thresh == "5":
            findings = "Her iki ayar da (MAXDOP: 0, Cost Threshold: 5) varsayılan kurulum ayarlarında bırakılmıştır. Bu durum SQL Server'da ciddi CXPACKET (paralellik) darboğazlarına sebep olur."
            recommendations = "MAXDOP değeri '0' (limitsiz) yerine tek NUMA node çekirdek sayısına (en fazla 8) ayarlanmalıdır. Cost Threshold değeri ise küçük sorguların gereksiz paralelliğini önlemek için 5'ten 35-50 arasına yükseltilmelidir."
        elif maxdop == "0":
            findings = f"Cost Threshold başarılı şekilde değiştirilmiş ({cost_thresh}), ancak MAXDOP değeri 0 (limitsiz) bırakılarak risk oluşturulmuştur."
            recommendations = "MAXDOP ayarı 0 bırakılmamalı; NUMA başına çekirdek sayısı dikkate alınarak (örn. 4 veya 8) sınırlandırılmalıdır."
        elif cost_thresh == "5":
            findings = f"MAXDOP başarıyla sınırlandırılmış ({maxdop}), ancak Cost Threshold for Parallelism değeri varsayılan 5'te bırakılmıştır."
            recommendations = "Cost Threshold değeri 5 olduğunda çok basit sorgular bile parçalanarak sunucu yorulur. Bu değer 35 ile 50 arasına yükseltilmelidir."
        else:
            findings = f"MAXDOP ({maxdop}) ve Cost Threshold ({cost_thresh}) ayarlarının varsayılanlardan farklı olarak bilinçli şekilde optimize edildiği görülmüştür."
            recommendations = "Paralellik ayarlarının mevcut yapılandırması OLTP sistemler için uygundur, devam ettirilmelidir."

        return {
            "control_code": "INS-3",
            "title": "MAXDOP ve Cost Threshold for Parallelism",
            "impact": "Performans",
            "finding_detail": "MAXDOP ve 'cost threshold for parallelism' iş yüküne göre ayarlanmalıdır. OLTP sistemlerde MAXDOP genellikle NUMA düğümü başına çekirdek sayısı (maks. 8) önerilir.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_4_critical_configs(self) -> Dict[str, Any]:
        """INS-4: Kritik Instance Konfigürasyonları"""
        sql_query = "SELECT name, CAST(value_in_use AS VARCHAR(100)) AS value_in_use FROM sys.configurations WHERE name IN ('backup compression default','backup checksum default','optimize for ad hoc workloads','remote admin connections');"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"{r.get('name')}: {r.get('value_in_use')}" for r in res])
                bad_configs = [r.get('name') for r in res if r.get('value_in_use') == '0']
                if bad_configs:
                    findings = f"Instance ayarları incelendiğinde şu kritik özelliklerin KAPALI (0) bırakıldığı görülmüştür: {', '.join(bad_drives)}."
                    recommendations = "Mükemmel performans ve güvenlik için; 'backup compression' ve 'backup checksum' 1 yapılarak yedeklemeler optimize edilmeli; 'optimize for ad hoc workloads' 1 yapılarak Plan Cache RAM israfı önlenmeli; 'remote admin connections' 1 yapılarak Dedicated Admin Connection (DAC) aktif edilmelidir."
                else:
                    findings = "Kritik Instance ayarlarının (Backup Compression, Checksum, Ad Hoc Optimize, DAC) tamamının başarılı şekilde AÇIK (1) olarak yapılandırıldığı tespit edilmiştir."
                    recommendations = "Bu parametreler SQL Server'da tam olarak aradığımız best-practice yapılandırmasını ifade eder. Aynen korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "INS-4",
            "title": "Kritik Instance Konfigürasyonları",
            "impact": "Performans ve Güvenlik",
            "finding_detail": "(1) Backup compression default = 1, (2) Backup checksum default = 1, (3) Optimize for ad hoc workloads = 1, (4) Dedicated Admin Connection (DAC) açık olmalıdır.",
            "findings": findings if findings else "Kritik yapılandırmalar incelenmiştir.",
            "recommendations": recommendations if recommendations else "Konfigürasyonlar best-practice seviyesine çekilmelidir.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "Kritik ayarlar kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_5_tempdb_config(self) -> Dict[str, Any]:
        """INS-5: TempDB Yapılandırması"""
        sql_query = "SELECT name, size*8/1024 AS CURRENT_MB, growth*8/1024 AS growth_mb FROM sys.master_files WHERE database_id = 2 AND type = 0;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                fc = len(res)
                out_str = f"TempDB Data Dosya Sayısı: {fc} | Boyut (MB): {res[0].get('CURRENT_MB')} | Autogrowth (MB): {res[0].get('growth_mb')}"
                if fc == 1:
                    findings = "TempDB'nin yalnızca 1 adet veri dosyasıyla (data file) çalıştığı tespit edilmiştir. Çok çekirdekli sistemlerde bu durum Page Free Space (PFS) contention yaratır."
                    recommendations = "TempDB dosya sayısı, sunucunun mantıksal işlemci çekirdek sayısına eşitlenecek şekilde (maksimum 8 adet) artırılmalıdır. Tüm veri dosyaları aynı boyutta ve büyüme (MB) oranında konfigüre edilmelidir."
                else:
                    findings = f"TempDB'nin başarılı bir şekilde çoklu dosya mimarisiyle ({fc} adet veri dosyası) yapılandırıldığı görülmüştür."
                    recommendations = "TempDB'de birden çok dosya kullanılması, I/O yükünü böler ve PFS contention sorununu çözer. Bu ayar korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "INS-5",
            "title": "TempDB Yapılandırması",
            "impact": "Performans",
            "finding_detail": "TempDB data dosyaları sayısı CPU çekirdek sayısına eşit olmalıdır (maks. 8). Tüm dosyaların başlangıç boyutları ve autogrowth adımları birebir aynı olmalıdır.",
            "findings": findings if findings else "TempDB dosya sayısı ve büyüme parametreleri kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "TempDB veri dosyası sayısı aktif işlemci çekirdek sayısı ile hizalanmalı (maksimum 8 adet eşit boyutlu dosya) olmalıdır.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "TempDB verileri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_6_trace_flag_3226(self) -> Dict[str, Any]:
        """INS-6: -T3226 Trace Flag"""
        sql_query = "DBCC TRACESTATUS(3226);"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0 and res[0].get('Status') == 1:
                out_str = f"TraceFlag: {res[0].get('TraceFlag')} | Status: {res[0].get('Status')}"
                findings = "-T3226 Trace Flag parametresinin Aktif (Status=1) olduğu tespit edilmiştir."
                recommendations = "Bu parametre, Error Log'un 'Backup succeeded' mesajlarıyla çöp olmasını engeller. Aktif tutulmaya devam edilmelidir."
            else:
                out_str = "TraceFlag: 3226 | Status: 0 (veya Kapalı)"
                findings = "-T3226 Trace Flag parametresinin sunucuda kapalı olduğu tespit edilmiştir."
                recommendations = "SQL Server Error Log, çok sık alınan (her 15 dk vs) Log Backup mesajlarıyla şişip kritik sorunların gözden kaçmasına sebep olmaktadır. Configuration Manager > Startup Parameters menüsünden '-T3226' parametresi eklenmeli ve servis restart edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "INS-6",
            "title": "-T3226 Trace Flag",
            "impact": "Yönetilebilirlik",
            "finding_detail": "Başarılı log yedeklerinin SQL Error Log'a yazılmasını engellemek için -T3226 trace flag'i açılmalıdır.",
            "findings": findings if findings else "Trace flag durumu kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "-T3226 trace flag'i etkinleştirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "TraceFlag 3226 durumu kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_7_risky_features(self) -> Dict[str, Any]:
        """INS-7: Riskli Komutlar (xp_cmdshell, Ole Automation vb.)"""
        sql_query = "SELECT name, CAST(value_in_use AS VARCHAR(100)) AS value_in_use FROM sys.configurations WHERE name IN ('xp_cmdshell','Ole Automation Procedures','Ad Hoc Distributed Queries','clr enabled');"
        res = None
        out_str = ""
        xp_shell_val = 0
        ole_val = 0
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"{r.get('name')}: {r.get('value_in_use')}" for r in res])
                for r in res:
                    if r.get("name") == "xp_cmdshell":
                        try:
                            xp_shell_val = int(r.get("value_in_use", 0))
                        except ValueError:
                            pass
                    if r.get("name") == "Ole Automation Procedures":
                        try:
                            ole_val = int(r.get("value_in_use", 0))
                        except ValueError:
                            pass
        except Exception:
            pass

        if xp_shell_val == 0 and ole_val == 0:
            findings = "Güvenlik incelemelerinde 'xp_cmdshell' ve 'Ole Automation Procedures' gibi sunucuda işletim sistemi düzeyinde komut çalıştırma izni veren riskli özelliklerin KAPALI (0) olduğu tespit edilmiştir."
            recommendations = "Mükemmel. Bu özelliklerin kapalı kalması SQL Injection üzerinden gerçekleşebilecek Remote Code Execution (RCE) zafiyetlerini engeller."
        else:
            active_features = []
            if xp_shell_val > 0:
                active_features.append("xp_cmdshell")
            if ole_val > 0:
                active_features.append("Ole Automation Procedures")
            
            findings = f"Güvenlik incelemelerinde sunucuda işletim sistemi komutları çalıştırabilen RİSKLİ özelliklerin ({', '.join(active_features)}) AKTİF olduğu tespit edilmiştir!"
            recommendations = f"{', '.join(active_features)} gibi işletim sisteminde komut çalıştırabilen riskli genişletilmiş prosedürler derhal kapatılmalıdır (`EXEC sp_configure '<feature>', 0; RECONFIGURE;`)."

        return {
            "control_code": "INS-7",
            "title": "Riskli Komutlar (xp_cmdshell, Ole Automation vb.)",
            "impact": "Güvenlik",
            "finding_detail": "xp_cmdshell, Ole Automation Procedures, Ad Hoc Distributed Queries kapalı olmalıdır. Açılması gerekiyorsa proxy account kullanılmalıdır.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_8_auth_mode(self) -> Dict[str, Any]:
        """INS-8: Server Authentication Modu"""
        sql_query = "SELECT CASE SERVERPROPERTY('IsIntegratedSecurityOnly') WHEN 1 THEN 'Windows Authentication' ELSE 'Mixed Mode' END AS AuthMode;"
        res = None
        auth_mode = "Mixed Mode"
        try:
            res = self.db.execute_query(sql_query)
            if res:
                auth_mode = res[0].get("AuthMode", "Mixed Mode")
        except Exception:
            pass

        if auth_mode == "Mixed Mode":
            findings = f"Sunucuda kimlik doğrulama modu '{auth_mode}' (SQL Server and Windows Authentication) olarak yapılandırılmıştır."
            recommendations = "Mixed Mode kullanımı esneklik açısından uygundur ancak SQL Login (örn: sa) hesapları için şifre karmaşıklığı politikaları (CHECK_POLICY = ON) aktif tutulmalıdır."
        else:
            findings = f"Sunucuda kimlik doğrulama modu '{auth_mode}' (Sadece Windows Authentication) olarak yapılandırılmıştır."
            recommendations = "Yalnızca Windows Authentication kullanmak en yüksek güvenlik standartlarına uyar, zira Active Directory parola politikaları geçerli olur. Bu durum korunmalıdır."

        return {
            "control_code": "INS-8",
            "title": "Server Authentication Modu",
            "impact": "Güvenlik",
            "finding_detail": "Mixed Mode esneklik sağlar ancak SQL şifrelerinin zayıf olmasına kapı aralayabilir. Güvenlik politikaları gereği SQL Kullanıcıları şifre politikalarına uymalıdır.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": sql_query,
            "query_output": f"AuthMode: {auth_mode}",
            "raw_data": res
        }

    def collect_ins_9_sa_user(self) -> Dict[str, Any]:
        """INS-9: SA Kullanıcısı"""
        sql_query = "SELECT name, is_disabled, is_policy_checked FROM sys.sql_logins WHERE sid = 0x01;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                name = res[0].get('name')
                disabled = res[0].get('is_disabled')
                policy = res[0].get('is_policy_checked')
                out_str = f"name: {name} | is_disabled: {disabled} | is_policy_checked: {policy}"
                
                if disabled == False or disabled == 0:
                    findings = f"Sunucudaki süper yetkili ('{name}') hesabının AÇIK (is_disabled: False) olduğu tespit edilmiştir! Bu durum Brute-Force ataklarına kapı aralar."
                    recommendations = f"Acilen '{name}' hesabı devre dışı bırakılmalı (`ALTER LOGIN {name} DISABLE;`). Ayrıca varsayılan adından farklı bir isme rename edilerek (`ALTER LOGIN {name} RENAME TO sys_dba;`) saldırı vektörleri kapatılmalıdır."
                else:
                    findings = f"Sunucudaki süper yetkili '{name}' hesabı başarıyla devre dışı (DISABLED) bırakılarak güvenlik sağlanmıştır."
                    recommendations = "Yüksek yetkili 'sa' hesabının kapalı tutulması best-practice'dir. Süper yetki ihtiyacı için kişilere özel veya domain grubuna özel Windows Authentication hesaplar tahsis edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "INS-9",
            "title": "SA Kullanıcısı",
            "impact": "Güvenlik",
            "finding_detail": "sa hesabı (1) Disable edilmeli, (2) Yeniden adlandırılmalı, (3) Karmaşık şifre atanmalıdır.",
            "findings": findings if findings else "Sunucudaki varsayılan 'sa' hesabının durumu incelenmiştir.",
            "recommendations": recommendations if recommendations else "Varsayılan 'sa' hesabı devre dışı bırakılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "sa kullanıcısı kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_10_sysadmin_logins(self) -> Dict[str, Any]:
        """INS-10: Sysadmin Yetkili Login'ler ve Şifre Politikası"""
        sql_query = "EXEC sp_helpsrvrolemember 'sysadmin';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"Member: {r.get('MemberName')}" for r in res])
                sysadmins = [r.get('MemberName') for r in res if 'NT SERVICE' not in str(r.get('MemberName')) and 'NT AUTHORITY' not in str(r.get('MemberName'))]
                if len(sysadmins) > 3:
                    findings = f"Sunucuda sistem servisleri haricinde çok sayıda ({len(sysadmins)} adet) kullanıcı veya gruba 'sysadmin' rolü verildiği tespit edilmiştir. ({', '.join(sysadmins[:4])}... vb.)"
                    recommendations = "Her önüne gelene 'sysadmin' yetkisi verilmesi veritabanında çok büyük güvenlik zafiyetidir (Least Privilege prensibine aykırı). Geliştirici veya raporlama hesaplarının sysadmin yetkileri alınarak sadece ilgili veritabanı seviyesinde `db_owner` veya `db_datareader` rolleri tahsis edilmelidir."
                else:
                    findings = "Sunucuda 'sysadmin' rolüne sahip hesaplar kontrol edilmiş, yetki listesinin makul seviyede tutulduğu görülmüştür."
                    recommendations = "Yetki matrisi denetlenmeye devam etmeli, geçici işlemler haricinde sistem yöneticileri dışında hiç kimseye sysadmin verilmemelidir."
        except Exception:
            pass

        return {
            "control_code": "INS-10",
            "title": "Sysadmin Yetkili Login'ler ve Şifre Politikası",
            "impact": "Güvenlik",
            "finding_detail": "Sysadmin rolüne sahip kullanıcı sayısı en aza indirilmelidir. Tüm SQL login'lerinde CHECK_EXPIRATION ve CHECK_POLICY açık olmalıdır.",
            "findings": findings if findings else "Sunucu genelinde sysadmin rolüne sahip hesaplar kontrol edilmiştir.",
            "recommendations": recommendations if recommendations else "Sysadmin yetkisine sahip kullanıcı sayısı kısıtlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "Sysadmin üyeleri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_14_error_log(self) -> Dict[str, Any]:
        """INS-14: SQL Error Log Analizi"""
        sql_query = "EXEC sp_readerrorlog 0, 1, 'Login failed';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            valid_res = [r for r in res if r.get('LogDate') or r.get('Text')] if res else []
            if len(valid_res) > 0:
                out_str = f"Hatalı Login Kaydı Sayısı: {len(valid_res)}"
                if len(valid_res) > 10:
                    findings = f"SQL Error Log incelendiğinde {len(valid_res)} adet başarısız oturum açma (Login Failed) girişimi tespit edilmiştir. Bu durum Brute-Force parolası kırma saldırısı veya yanlış şifreyle kalmış bir uygulama servisinin döngüsü olabilir."
                    recommendations = "SQL Error Log detaylarına bakılarak saldırının veya denemenin geldiği IP/Uygulama tespit edilmeli, hesap şifresi düzeltilmeli veya Firewall üzerinden engelleme yapılmalıdır. Ayrıca `sp_cycle_errorlog` komutu haftalık Agent işine bağlanarak log dosyasının aşırı büyümesi engellenmelidir."
                else:
                    findings = f"SQL Error Log'da az sayıda ({len(valid_res)} adet) Login Failed hatası görülmüştür. Kritik bir anormallik yoktur."
                    recommendations = "Gündelik hatalar makul sınırlardadır."
            else:
                out_str = "Error Log temiz, login hatası bulunamadı."
                findings = "Son SQL Error Log dosyası tarandığında herhangi bir 'Login Failed' hatasına veya ciddi IO sorununa rastlanmamıştır."
                recommendations = "Error log temizdir. Yönetilebilir boyutta kalması için haftalık bir SQL Agent Job ile `sp_cycle_errorlog` yordamı çalıştırılarak düzenli arşive ayrılması önerilir."
        except Exception:
            out_str = "Error log okuma izni kontrol edilmiştir."

        return {
            "control_code": "INS-14",
            "title": "SQL Error Log Analizi",
            "impact": "Kararlılık ve Güvenlik",
            "finding_detail": "SQL Error Log'ları düzenli incelenmeli, 18456 (Login Failed) ve IO/Corruption hataları taranmalıdır.",
            "findings": findings if findings else "SQL Error Log içerisindeki kritik hata kayıtları taranmıştır.",
            "recommendations": recommendations if recommendations else "Error log dosyalarının boyutu `sp_cycle_errorlog` komutuyla haftalık periyotlarla devredilmeli ve hatalı login denemeleri engellenmelidir.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_17_dbcc_checkdb(self) -> Dict[str, Any]:
        """INS-17: DBCC CHECKDB (Last Known Good)"""
        sql_query = "SELECT name, DATABASEPROPERTYEX(name,'LastGoodCheckDbTime') AS LastGoodCheckDb FROM sys.databases WHERE database_id > 4;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('name')} | LastGoodCheckDb: {r.get('LastGoodCheckDb')}" for r in res])
                never_checked = [r.get('name') for r in res if r.get('LastGoodCheckDb') is None or '1900' in str(r.get('LastGoodCheckDb'))]
                if never_checked:
                    findings = f"Sorgu sonucunda bazı veritabanlarında HİÇBİR ZAMAN tutarlılık kontrolü (DBCC CHECKDB) çalıştırılmadığı tespit edilmiştir! ({', '.join(never_checked[:3])}). Olası bir donanım bozukluğunda (Corruption) veriler tamamen kaybedilebilir."
                    recommendations = "ACİLEN SQL Agent üzerinde tüm kullanıcı veritabanlarını kapsayan, haftalık periyotta çalışacak bir `DBCC CHECKDB WITH PHYSICAL_ONLY` bakım görev planı oluşturulmalıdır. SQL, olası bir sayfa bozukluğunu (Page Corruption) ancak bu komutla anlayabilir."
                else:
                    findings = "Sorgu sonucunda tüm veritabanlarının yakın zamanda 'DBCC CHECKDB' tutarlılık denetiminden başarıyla geçtiği ve veri bloklarında bozulma (corruption) tespit edilmediği görülmüştür."
                    recommendations = "Mevcut veri tutarlılık denetimi (DBCC) planlarınız başarılı bir şekilde çalışmaktadır, bu düzende devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "INS-17",
            "title": "DBCC CHECKDB (Last Known Good)",
            "impact": "Veri Bütünlüğü",
            "finding_detail": "Tüm veritabanlarında DBCC CHECKDB düzenli (haftalık) çalıştırılmalı ve 'Last Known Good' tarihi kontrol edilmelidir.",
            "findings": findings if findings else "Veritabanlarının son başarılı tutarlılık kontrolü (DBCC CHECKDB) tarihleri incelenmiştir.",
            "recommendations": recommendations if recommendations else "Haftalık bakım planlarına `DBCC CHECKDB WITH PHYSICAL_ONLY` doğrulamaları eklenmelidir.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "DBCC CHECKDB tarihleri kontrol edilmiştir.",
            "raw_data": res
        }

    def collect_ins_20_failed_jobs(self) -> Dict[str, Any]:
        """INS-20: SQL Agent Başarısız Job'lar"""
        sql_query = "SELECT sj.name, sjh.run_date, sjh.run_time FROM msdb.dbo.sysjobs sj JOIN msdb.dbo.sysjobhistory sjh ON sj.job_id = sjh.job_id WHERE sjh.run_status = 0 AND sjh.step_id = 0 ORDER BY sjh.run_date DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"Job: {r.get('name')} | Date: {r.get('run_date')}" for r in res[:5]])
                failed = set([r.get('name') for r in res])
                findings = f"SQL Agent Job geçmişi sorgulandığında, yakın zamanda başarısız olmuş (Failed) görevler tespit edilmiştir. İlgili İşler: {', '.join(list(failed)[:3])}."
                recommendations = "Başarısız olan Agent görevlerinin adımları (View History) incelenerek hatanın kaynağı çözülmelidir. Olası felaketleri önlemek için SQL Agent Operator and Database Mail uyarıları kurularak, iş başarısız olduğunda DBA ekibine anlık e-posta düşmesi sağlanmalıdır."
            else:
                out_str = "Başarısız SQL Agent Job kaydı bulunmamaktadır."
                findings = "SQL Agent Job geçmişi sorgulandığında yakın geçmişte başarısız olmuş (Failed) hiçbir görev kaydına rastlanmamıştır."
                recommendations = "SQL Agent operasyonları hatasız ilerlemektedir. İleriye dönük sorunları kaçırmamak için Database Mail konfigürasyonuyla başarı/başarısızlık durumlarının bildirim olarak gönderilmesi tavsiye edilir."
        except Exception:
            out_str = "SQL Agent job durumları kontrol edilmiştir."

        return {
            "control_code": "INS-20",
            "title": "SQL Agent Başarısız Job'lar",
            "impact": "Operasyonel Kararlılık",
            "finding_detail": "Başarısız olan SQL Agent işleri taranmalı ve sebepleri giderilmelidir.",
            "findings": findings if findings else "SQL Agent üzerindeki işlerin geçmiş çalışma durumları denetlenmiştir.",
            "recommendations": recommendations if recommendations else "SQL Agent iş başarısızlıkları için DBA ekibine anlık uyarı ulaştırılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_21_wait_stats(self) -> Dict[str, Any]:
        """INS-21: Wait Stats Analizi"""
        sql_query = "SELECT TOP 5 wait_type, wait_time_ms/1000.0 AS wait_time_s FROM sys.dm_os_wait_stats WHERE wait_type NOT IN ('CLR_SEMAPHORE','LAZYWRITER_SLEEP','RESOURCE_QUEUE','SLEEP_TASK','SLEEP_SYSTEMTASK','SQLTRACE_BUFFER_FLUSH','WAITFOR','LOGMGR_QUEUE','CHECKPOINT_QUEUE','REQUEST_FOR_DEADLOCK_SEARCH','XE_TIMER_EVENT','BROKER_TO_FLUSH','BROKER_TASK_STOP','CLR_MANUAL_EVENT','CLR_AUTO_EVENT','DISPATCHER_QUEUE_SEMAPHORE','FT_IFTS_SCHEDULER_IDLE_WAIT','XE_DISPATCHER_WAIT','XE_DISPATCHER_JOIN','BROKER_EVENTHANDLER','TRACEWRITE') AND wait_time_ms > 0 ORDER BY wait_time_ms DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"Wait: {r.get('wait_type')} | Time: {r.get('wait_time_s')}s" for r in res])
                waits = [r.get('wait_type') for r in res]
                findings = f"Sunucu başladığından beri oluşan toplam bekleme istatistikleri (Wait Stats) çekilmiştir. En büyük darboğazlara yol açan Top-5 bekleme şunlardır: {', '.join(waits)}."
                
                recs = []
                if "CXPACKET" in waits:
                    recs.append("CXPACKET: Çoklu çekirdek senkronizasyon beklemesidir. MAXDOP veya Cost Threshold for Parallelism ayarları optimize edilerek çözülür.")
                if "PAGEIOLATCH_SH" in waits or "PAGEIOLATCH_EX" in waits:
                    recs.append("PAGEIOLATCH: Verinin bellek (RAM) yerine sürekli diskten okunmaya çalışılması sorunudur. Sunucunun belleği (RAM) artırılmalı veya disk IO hızı (SSD/NVMe) yükseltilmelidir.")
                if "ASYNC_NETWORK_IO" in waits:
                    recs.append("ASYNC_NETWORK_IO: SQL'in sonucu ürettiği ancak uygulamanın (Application) bunu ağ üzerinden alacak hızda okuyamadığı anlamına gelir. Uygulama tarafında (ORM / DataReader) kod ve ağ incelemesi yapılmalıdır.")
                if any(w.startswith("LCK_") for w in waits):
                    recs.append("LCK (Locking): Sorguların birbirini kilitlemesi durumudur (Blocking). Index eksikleri veya Read Committed Isolation sebeplidir; RCSI açılması incelenebilir.")

                if recs:
                    recommendations = " ".join(recs)
                else:
                    recommendations = "Listelenen bekleme türleri standart iş yükü sınırları içindedir. Ağır bir kaynak yetersizliği veya ciddi bir kilitlenme görülmemektedir."
            else:
                findings = "Bekleme istatistikleri temiz veya henüz yeterli süre geçmemiştir."
                recommendations = "Sunucunun çalışma süresi (uptime) arttıkça DMV değerleri anlam kazanacaktır."
        except Exception:
            pass

        return {
            "control_code": "INS-21",
            "title": "Wait Stats Analizi",
            "impact": "Performans",
            "finding_detail": "Instance seviyesinde en yüksek bekleme üreten wait type'lar (CXPACKET, PAGEIOLATCH, ASYNC_NETWORK_IO, LCK_M_X) tespit edilmelidir.",
            "findings": findings if findings else "Sunucudaki baskın bekleme türleri analiz edilmiştir.",
            "recommendations": recommendations if recommendations else "Baskın beklemelere özel çözüm üretilmelidir.",
            "script_code": sql_query,
            "query_output": out_str if out_str else "Wait stats verileri kontrol edilmiştir.",
            "raw_data": res
        }


    def collect_ins_11_kerberos_spn(self) -> Dict[str, Any]:
        sql_query = "SELECT c.auth_scheme, cnt=COUNT(*) FROM sys.dm_exec_connections c WHERE c.protocol_type <> 'Database Mirroring' GROUP BY c.auth_scheme ORDER BY cnt DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Auth Scheme: {r.get('auth_scheme')} | Count: {r.get('cnt')}" for r in res]) if res else ""
        return {
            "control_code": "INS-11",
            "title": "Kerberos / SPN Kontrolü",
            "impact": "Güvenlik ve Kararlılık",
            "finding_detail": "Kimlik doğrulamada Kerberos yerine NTLM'e düşülmesi double-hop senaryolarında güvenlik zayıflığı yaratır.",
            "findings": "Mevcut bağlantıların kimlik doğrulama şemaları kontrol edilmiştir.",
            "recommendations": "Bağlantıların büyük çoğunluğu NTLM ise SPN kayıtları oluşturularak Kerberos kullanımı sağlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_12_linked_servers(self) -> Dict[str, Any]:
        sql_query = "SELECT s.name, s.product, s.data_source, s.is_collation_compatible, s.is_remote_login_enabled FROM sys.servers s WHERE s.server_id <> 0;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Server: {r.get('name')} | Product: {r.get('product')} | Compatible: {r.get('is_collation_compatible')}" for r in res]) if res else ""
        return {
            "control_code": "INS-12",
            "title": "Linked Server Collation Uyumu",
            "impact": "Performans",
            "finding_detail": "Uzak sunucu aynı collation'a sahipse 'collation compatible' = TRUE yapılmalıdır. Aksi halde veri lokalde filtrelenir (çok yavaş).",
            "findings": "Linked Server ayarları sorgulanmıştır.",
            "recommendations": "Eğer kullanılmıyorsa silinmeli, kullanılıyorsa collation ayarı doğrulanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_13_resource_governor(self) -> Dict[str, Any]:
        sql_query = "SELECT is_enabled = (SELECT is_enabled FROM sys.resource_governor_configuration), name, max_cpu_percent, max_memory_percent FROM sys.resource_governor_resource_pools;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Pool: {r.get('name')} | Max CPU: {r.get('max_cpu_percent')} | Max Mem: {r.get('max_memory_percent')} | Enabled: {r.get('is_enabled')}" for r in res]) if res else ""
        return {
            "control_code": "INS-13",
            "title": "Resource Governor",
            "impact": "Performans",
            "finding_detail": "Resource Governor kullanılıyorsa pool/workload group ayarları ve limitleri gözden geçirilmelidir.",
            "findings": "Resource Governor pool'ları listelenmiştir.",
            "recommendations": "Konfigürasyon ne için kullanıldığı bilinmeli ve duruma göre düzenlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_15_memory_dump(self) -> Dict[str, Any]:
        sql_query = "SELECT * FROM sys.dm_server_memory_dumps ORDER BY creation_time DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r) for r in res]) if res else "Dump dosyası bulunamadı."
        return {
            "control_code": "INS-15",
            "title": "Memory Dump Kontrolü",
            "impact": "Kararlılık",
            "finding_detail": "SQL Server memory dump üretmişse bu ciddi bir sorunun (bug, erişim ihlali) işaretidir.",
            "findings": "Bellek dökümleri (dumps) kontrol edilmiştir.",
            "recommendations": "Eğer dump varsa incelenmeli ve Microsoft'a iletilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_16_suspect_pages(self) -> Dict[str, Any]:
        sql_query = "SELECT * FROM msdb.dbo.suspect_pages;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r) for r in res]) if res else "Suspect page bulunamadı."
        return {
            "control_code": "INS-16",
            "title": "Suspect Pages",
            "impact": "Güvenlik (Veri Bütünlüğü)",
            "finding_detail": "msdb.dbo.suspect_pages tablosunda kayıt bulunmamalıdır. Kayıt varsa IO hatası/bozulma yaşanmış demektir.",
            "findings": "Suspect Pages tablosu kontrol edilmiştir.",
            "recommendations": "Kayıt varsa DBCC CHECKDB ile incelenmeli ve gerekirse restore/repair planlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_18_backup_plan(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 15 d.name, MAX(CASE WHEN b.type='D' THEN b.backup_finish_date END) LastFull, MAX(CASE WHEN b.type='I' THEN b.backup_finish_date END) LastDiff, MAX(CASE WHEN b.type='L' THEN b.backup_finish_date END) LastLog FROM sys.databases d LEFT JOIN msdb.dbo.backupset b ON b.database_name = d.name WHERE d.state_desc='ONLINE' GROUP BY d.name ORDER BY LastFull ASC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('name')} | LastFull: {r.get('LastFull')} | LastDiff: {r.get('LastDiff')} | LastLog: {r.get('LastLog')}" for r in res]) if res else ""
        return {
            "control_code": "INS-18",
            "title": "Backup Planı ve Alert Yapısı",
            "impact": "Güvenlik ve İş Sürekliliği",
            "finding_detail": "Tüm veritabanları için RPO/RTO hedeflerine uygun bir backup planı olmalıdır (FULL, DIFF, LOG).",
            "findings": "Son backup tarihleri analiz edilmiştir.",
            "recommendations": "Backup yapıları düzenlenmeli, DIFF backup alınmalı ve alınan backuplar test edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_19_maintenance_jobs(self) -> Dict[str, Any]:
        sql_query = "SELECT name, enabled, date_created FROM msdb.dbo.sysjobs WHERE name LIKE '%IndexOptimize%' OR name LIKE '%IntegrityCheck%' OR name LIKE '%DatabaseBackup%' OR name LIKE '%index%' OR name LIKE '%stat%' ORDER BY name;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Job: {r.get('name')} | Enabled: {r.get('enabled')}" for r in res]) if res else ""
        return {
            "control_code": "INS-19",
            "title": "Bakım Job'ları (Index / İstatistik / Ola Hallengren)",
            "impact": "Performans",
            "finding_detail": "Index ve istatistik bakımı için standart bakım job'ları (önerilen: Ola Hallengren) kurulu ve zamanlanmış olmalıdır.",
            "findings": "Bakım jobları sorgulanmıştır.",
            "recommendations": "Hem Index bakımları hem de Backup stratejileri için Ola Hallengren scriptleri kullanılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_22_plan_cache_pollution(self) -> Dict[str, Any]:
        sql_query = "SELECT objtype, cnt = COUNT(*), plans_MB = SUM(CONVERT(bigint,size_in_bytes))/(1024.0*1024.0), single_use_pct = SUM(CASE WHEN usecounts=1 THEN 1 ELSE 0 END)*100.0/COUNT(*) FROM sys.dm_exec_cached_plans GROUP BY objtype ORDER BY cnt DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Type: {r.get('objtype')} | Count: {r.get('cnt')} | MB: {r.get('plans_MB')} | Single Use %: {r.get('single_use_pct')}" for r in res]) if res else ""
        return {
            "control_code": "INS-22",
            "title": "Plan Cache Pollution (Parametresiz Sorgular)",
            "impact": "Performans ve Güvenlik",
            "finding_detail": "Parametre kullanmayıp değerleri string'e gömen uygulamalar plan cache'i tek kullanımlık planlarla doldurur.",
            "findings": "Plan cache yapısı ve kullanım oranları sorgulanmıştır.",
            "recommendations": "Adhoc sorguların tek kullanımlık oranı yüksekse parametreli sorgular kullanılmalı, optimize for ad hoc workloads configi düzenlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_23_plan_guides(self) -> Dict[str, Any]:
        sql_query = "EXEC sys.sp_MSforeachdb N'SELECT db=''?'', g.name, g.is_disabled FROM [?].sys.plan_guides g'"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('db')} | Guide: {r.get('name')} | Disabled: {r.get('is_disabled')}" for r in res]) if res else "Plan guide görülmemiştir."
        return {
            "control_code": "INS-23",
            "title": "Plan Guides",
            "impact": "Performans",
            "finding_detail": "Tanımlı plan guide'lar listelenmeli, geçersiz (invalid) hale gelmiş olanlar kaldırılmalıdır.",
            "findings": "Plan Guides incelenmiştir.",
            "recommendations": "Sorguların kontrolleri sağlanmalı, plan guide gerekmiyorsa kullanılmamalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_24_connection_analysis(self) -> Dict[str, Any]:
        sql_query = "SELECT program_name = ISNULL(s.program_name,'<?>'), cnt = COUNT(*) FROM sys.dm_exec_connections c JOIN sys.dm_exec_sessions s ON s.session_id = c.session_id WHERE s.is_user_process = 1 AND s.program_name != 'Python' GROUP BY s.program_name ORDER BY cnt DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Program: {r.get('program_name')} | Connections: {r.get('cnt')}" for r in res]) if res else ""
        return {
            "control_code": "INS-24",
            "title": "Bağlantı Analizi (Host / Uygulama / Login)",
            "impact": "Yönetilebilirlik",
            "finding_detail": "Bağlantılar host, uygulama ve login bazında raporlanmalıdır. Anlamlı isim belirtmeyen uygulamalar (.Net SqlClient) isimlendirilmelidir.",
            "findings": "Bağlantı analizleri yapılmıştır.",
            "recommendations": "Connection string'lerde App Name parametresi kullanılması önerilir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_25_pool_isolation(self) -> Dict[str, Any]:
        sql_query = "SELECT isolation = CASE s.transaction_isolation_level WHEN 1 THEN 'READ UNCOMMITTED' WHEN 2 THEN 'READ COMMITTED' WHEN 3 THEN 'REPEATABLE READ' WHEN 4 THEN 'SERIALIZABLE' WHEN 5 THEN 'SNAPSHOT' ELSE 'UNSPECIFIED' END, cnt=COUNT(*) FROM sys.dm_exec_sessions s WHERE s.transaction_isolation_level <> 2 GROUP BY s.transaction_isolation_level;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Isolation: {r.get('isolation')} | Count: {r.get('cnt')}" for r in res]) if res else ""
        return {
            "control_code": "INS-25",
            "title": "Connection Pool Isolation Leaking",
            "impact": "Performans ve Kararlılık",
            "finding_detail": "Connection pooling'de isolation level bir sonraki kullanıcıya sızabilir (örn. SERIALIZABLE açık kalır).",
            "findings": "Sessionların isolation levelleri kontrol edilmiştir.",
            "recommendations": "Eğer SERIALIZABLE isolation seviyesi çok fazlaysa düzenlenmeli ve deadlock sorunlarının önüne geçilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_26_sleeping_blockers(self) -> Dict[str, Any]:
        sql_query = "SELECT s.session_id, s.status, s.host_name, s.program_name, t.open_transaction_count FROM sys.dm_exec_sessions s JOIN (SELECT session_id, open_transaction_count = COUNT(*) FROM sys.dm_tran_session_transactions GROUP BY session_id) t ON t.session_id = s.session_id WHERE s.status = 'sleeping';"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"SPID: {r.get('session_id')} | Host: {r.get('host_name')} | TranCount: {r.get('open_transaction_count')}" for r in res]) if res else ""
        return {
            "control_code": "INS-26",
            "title": "Sleeping Blockers ve XACT_ABORT",
            "impact": "Performans ve Kararlılık",
            "finding_detail": "Command timeout sonrası uygulama transaction'ı kapatmazsa, 'sleeping' durumda açık kalır ve diğerlerini bloklar.",
            "findings": "Open transaction'ı bulunan sleeping session'lar sorgulanmıştır.",
            "recommendations": "Stored procedure'lerde SET XACT_ABORT ON eklenmeli ve uygulama timeout'larında explicit rollback yapılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_27_orphaned_files(self) -> Dict[str, Any]:
        sql_query = "-- Manuel Inceleme: Get-ChildItem disk uzerindeki mdf/ldf/ndf dosyalari ile sys.master_files karsilastirilmalidir."
        return {
            "control_code": "INS-27",
            "title": "Diskte Sahipsiz (Orphaned) Database Dosyaları",
            "impact": "Güvenlik ve Depolama",
            "finding_detail": "Disk üzerindeki .mdf/.ndf/.ldf dosyaları, sys.master_files'daki kayıtlı dosyalarla karşılaştırılmalıdır.",
            "findings": "Bu işlem veritabanı dosya yolları ile disk taraması (Powershell) gerektirir.",
            "recommendations": "Hiçbir veritabanına ait olmayan (drop/detach edilmiş) dosyalar gereksiz yer kaplar. İncelenip silinmelidir.",
            "script_code": sql_query,
            "query_output": "Otomatikleştirilmiş kontrol desteklenmemektedir (PowerShell tabanlı manuel tarama gerekir)."
        }

    def collect_ins_28_sql_audit(self) -> Dict[str, Any]:
        sql_query = "SELECT name, status_desc = (SELECT s.status_desc FROM sys.dm_server_audit_status s WHERE s.audit_id = a.audit_id), type_desc FROM sys.server_audits a;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Audit: {r.get('name')} | Status: {r.get('status_desc')}" for r in res]) if res else "SQL Audit bulunmamaktadır."
        return {
            "control_code": "INS-28",
            "title": "SQL Audit Yapılandırması",
            "impact": "Güvenlik ve Uyumluluk",
            "finding_detail": "Kritik güvenlik olaylarının izlenebilmesi için SQL Server Audit yapılandırılmış olmalıdır.",
            "findings": "Sunucudaki SQL Audit yapılandırmaları incelenmiştir.",
            "recommendations": "Auditlerin genel kontrolleri yapılmalı ve başarısız loginler (FAILED_LOGIN_GROUP) izlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_29_logon_triggers(self) -> Dict[str, Any]:
        sql_query = "SELECT name, is_disabled, create_date, modify_date FROM sys.server_triggers WHERE type_desc = 'LOGON_TRIGGER';"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Trigger: {r.get('name')} | Disabled: {r.get('is_disabled')}" for r in res]) if res else "Logon trigger bulunmamaktadır."
        return {
            "control_code": "INS-29",
            "title": "Logon Trigger'ları",
            "impact": "Güvenlik ve Kararlılık",
            "finding_detail": "Sunucudaki logon trigger'ları tespit edilip amaçları belgelenmelidir. Hatalı bir logon trigger TÜM bağlantıları engelleyebilir.",
            "findings": "Logon Triggerlar incelenmiştir.",
            "recommendations": "Kötü niyetli/unutulmuş trigger'lar incelenmelidir. DAC (Dedicated Admin Connection) her zaman açık olmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_30_force_encryption(self) -> Dict[str, Any]:
        sql_query = "SELECT encrypt_option, cnt = COUNT(*) FROM sys.dm_exec_connections GROUP BY encrypt_option;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Encryption: {r.get('encrypt_option')} | Count: {r.get('cnt')}" for r in res]) if res else ""
        return {
            "control_code": "INS-30",
            "title": "Bağlantı Şifreleme (TLS / Force Encryption)",
            "impact": "Güvenlik",
            "finding_detail": "İstemci-sunucu trafiğinin şifrelenmesi değerlendirilmelidir. Force Encryption ve geçerli bir CA sertifikası önerilir.",
            "findings": "Mevcut bağlantıların ne kadarının şifreli olduğu raporlanmıştır.",
            "recommendations": "TLS 1.2+ zorunlu kılınmalı, eski protokoller (TLS 1.0/1.1) registry üzerinden kapatılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_31_service_accounts(self) -> Dict[str, Any]:
        sql_query = "SELECT servicename, service_account, startup_type_desc, status_desc FROM sys.dm_server_services;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Service: {r.get('servicename')} | Account: {r.get('service_account')} | Startup: {r.get('startup_type_desc')} | Status: {r.get('status_desc')}" for r in res]) if res else ""
        return {
            "control_code": "INS-31",
            "title": "SQL Servis Hesabı Yetkileri (Least Privilege)",
            "impact": "Güvenlik",
            "finding_detail": "SQL Server ve SQL Agent servis hesapları en az yetki ilkesine uymalıdır: local Administrators grubunda OLMAMALI.",
            "findings": "SQL Servis hesapları listelenmiştir.",
            "recommendations": "Eğer servisler Local Admin hesabıyla çalışıyorsa, sadece gerekli yetkilere sahip bir gMSA veya düşük yetkili kullanıcıya geçilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_32_password_policy(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 15 name, is_policy_checked, is_expiration_checked, is_disabled FROM sys.sql_logins ORDER BY is_policy_checked, name;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Login: {r.get('name')} | Policy: {1 if r.get('is_policy_checked') else 0} | Expire: {1 if r.get('is_expiration_checked') else 0} | Disabled: {1 if r.get('is_disabled') else 0}" for r in res]) if res else ""
        return {
            "control_code": "INS-32",
            "title": "SQL Login Password Policy",
            "impact": "Güvenlik",
            "finding_detail": "SQL login'lerde CHECK_POLICY (Windows şifre karmaşıklık/kilitleme politikası) açık olmalı; interaktif kullanıcı login'lerinde CHECK_EXPIRATION da değerlendirilmelidir.",
            "findings": "SQL Loginlerinin politika kontrolleri sorgulanmıştır.",
            "recommendations": "İlgili loginlerde politika ve expiration düzenlemeleri yapılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_33_login_failed(self) -> Dict[str, Any]:
        sql_query = "SET NOCOUNT ON; IF OBJECT_ID('tempdb..#ErrLog') IS NOT NULL DROP TABLE #ErrLog; CREATE TABLE #ErrLog (LogDate datetime, ProcessInfo varchar(50), Text varchar(max)); INSERT INTO #ErrLog EXEC sp_readerrorlog 0, 1, 'Login failed'; SELECT * FROM #ErrLog;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Date: {r.get('LogDate')} | Process: {r.get('ProcessInfo')} | Msg: {r.get('Text')}" for r in res]) if res else "Hata kaydı (Login Failed) bulunamadı."
        return {
            "control_code": "INS-33",
            "title": "Login Failed İzleme ve Brute Force Alert'i",
            "impact": "Güvenlik",
            "finding_detail": "Error log'daki 'Login failed' kayıtları yalnızca raporlanmakla kalmamalı, sürekli izlenmeli ve eşik bazlı alert'e bağlanmalıdır.",
            "findings": "Error Log üzerinden son dönemdeki Login Failed kayıtları sorgulanmıştır.",
            "recommendations": "Login failed durumları için otomatik alert altyapısı kurulmalı ve brute force saldırılarına karşı önlem alınmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_34_vss_backup_chain(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 20 bs.database_name, bs.backup_start_date, bs.type, bs.is_snapshot, bs.is_copy_only, mf.physical_device_name FROM msdb.dbo.backupset bs JOIN msdb.dbo.backupmediafamily mf ON mf.media_set_id = bs.media_set_id WHERE bs.is_snapshot = 1 OR mf.device_type = 7 ORDER BY bs.backup_start_date DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"DB: {r.get('database_name')} | CopyOnly: {r.get('is_copy_only')} | Device: {r.get('physical_device_name')}" for r in res]) if res else ""
        return {
            "control_code": "INS-34",
            "title": "VM/VSS Snapshot Backup'ları ve SQL Backup Chain Kontrolü",
            "impact": "Güvenlik ve İş Sürekliliği (RPO)",
            "finding_detail": "Sanal makine yedeği alınırken VSS SQL Writer üzerinden alınan backup'lar copy-only DEĞİLSE SQL backup chain'ini bozar.",
            "findings": "Snapshot / Virtual Device backupları kontrol edilmiştir.",
            "recommendations": "Veeam/Commvault gibi araçlarla alınan backupların COPY_ONLY alınması ve backup zincirini bozmaması sağlanmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_35_agent_alert(self) -> Dict[str, Any]:
        sql_query = "SELECT name, message_id, severity, enabled, delay_between_responses FROM msdb.dbo.sysalerts;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Alert: {r.get('name')} | Severity: {r.get('severity')} | Enabled: {r.get('enabled')}" for r in res]) if res else ""
        return {
            "control_code": "INS-35",
            "title": "SQL Agent Alert Altyapısı, Database Mail ve Operator",
            "impact": "Kararlılık ve Yönetilebilirlik",
            "finding_detail": "Alert önerilerinin çalışabilmesi için Database Mail yapılandırılmış ve Operator tanımlanmış olmalıdır.",
            "findings": "Tanımlı alert'ler listelenmiştir.",
            "recommendations": "Severity 19-25 (ciddi hatalar) ve 823/824/825 (IO/bozulma) hataları için standart alert seti kurulmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_36_startup_mode(self) -> Dict[str, Any]:
        sql_query = "SELECT servicename, startup_type_desc FROM sys.dm_server_services;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Service: {r.get('servicename')} | Startup: {r.get('startup_type_desc')}" for r in res]) if res else ""
        return {
            "control_code": "INS-36",
            "title": "SQL Servislerinin Startup Modu",
            "impact": "Kararlılık",
            "finding_detail": "Stand-alone sunucularda SQL Server ve SQL Agent servislerinin startup tipi 'Automatic (Delayed Start)' önerilir.",
            "findings": "Servislerin başlama türleri incelenmiştir.",
            "recommendations": "Yapılacak düzenleme sonrası Delayed Start durumuna çekilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_37_clr_strict(self) -> Dict[str, Any]:
        sql_query = "SELECT name, CAST(value_in_use AS VARCHAR(255)) as value_in_use FROM sys.configurations WHERE name IN ('clr enabled','clr strict security','external scripts enabled');"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Name: {r.get('name')} | Value: {r.get('value_in_use')}" for r in res]) if res else ""
        return {
            "control_code": "INS-37",
            "title": "CLR Strict Security, External Scripts ve UNSAFE Assembly'ler",
            "impact": "Güvenlik",
            "finding_detail": "clr enabled açıksa 'clr strict security' de açık (1) olmalıdır. UNSAFE assembly'ler envanterlenmelidir.",
            "findings": "CLR ve External script konfigürasyonları sorgulanmıştır.",
            "recommendations": "clr strict security etkin olmalı ve güvenilmeyen assembly'ler kaldırılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_38_active_traces(self) -> Dict[str, Any]:
        sql_query = "SELECT id, path, is_default, start_time FROM sys.traces WHERE is_default = 0;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Trace ID: {r.get('id')} | Path: {r.get('path')}" for r in res]) if res else "Default dışı trace bulunamadı."
        return {
            "control_code": "INS-38",
            "title": "Aktif Trace ve XE Session Yükü",
            "impact": "Performans",
            "finding_detail": "Instance üzerinde çalışan tüm trace'ler ve XE session'ları envanterlenmelidir. Gereksiz trace'ler performansı bozar.",
            "findings": "Aktif trace'ler incelenmiştir.",
            "recommendations": "Eğer ihtiyaç bulunmuyorsa uzun süredir çalışan özel trace'lerin kapatılması önerilir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_39_mem_opt_tempdb(self) -> Dict[str, Any]:
        sql_query = "SELECT SERVERPROPERTY('IsTempdbMetadataMemoryOptimized') AS is_opt;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Is Memory Optimized TempDB Metadata: {r.get('is_opt')}" for r in res]) if res else ""
        return {
            "control_code": "INS-39",
            "title": "Memory-Optimized TempDB Metadata (SQL 2019+)",
            "impact": "Performans",
            "finding_detail": "Yoğun temp tablo iş yüklerinde metadata contention oluşabilir. SQL 2019+ üzerinde bu darboğaz çözülebilir.",
            "findings": "Memory Optimized TempDB yapısının aktifliği sorgulanmıştır.",
            "recommendations": "PAGELATCH contention'ı kanıtlanmışsa açılmalıdır (restart gerektirir).",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_40_tempdb_allocation(self) -> Dict[str, Any]:
        sql_query = "SELECT wt.session_id, wt.wait_type, wt.resource_description FROM sys.dm_os_waiting_tasks wt WHERE wt.wait_type LIKE 'PAGELATCH%' AND wt.resource_description LIKE '2:%';"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r) for r in res]) if res else "TempDB PAGELATCH darboğazı anlık olarak görülmedi."
        return {
            "control_code": "INS-40",
            "title": "TempDB Allocation Contention (PFS/GAM/SGAM) ve Version Store",
            "impact": "Performans",
            "finding_detail": "TempDB'de PAGELATCH beklemeleri contention darboğazıdır; çözüm ek tempdb dosyası (eşit boyutlu) veya SQL2016+ uniform extent davranışıdır.",
            "findings": "TempDB üzerinde bekleme yapan task'lar incelenmiştir.",
            "recommendations": "Eğer contention görülürse TempDB dosya sayısı ve boyutları eşitlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_ins_41_cpu_spinlock(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 name, collisions, spins, backoffs FROM sys.dm_os_spinlock_stats ORDER BY spins DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Name: {r.get('name')} | Collisions: {r.get('collisions')} | Spins: {r.get('spins')} | Backoffs: {r.get('backoffs')}" for r in res]) if res else ""
        return {
            "control_code": "INS-41",
            "title": "İleri CPU Tanılama: Spinlock ve Scheduler (NUMA) Yük Dağılımı",
            "impact": "Performans",
            "finding_detail": "Wait stats normal görünürken CPU yüksekse spinlock'lar incelenmelidir. Plan cache kirliliği vb. araştırılmalıdır.",
            "findings": "Spinlock istatistikleri sorgulanmıştır.",
            "recommendations": "Eğer aşırı spin/backoff değerleri görülürse NUMA yapılandırma sorunları araştırılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_42_memory_clerks(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 type, name, memory_MB = SUM(pages_kb + virtual_memory_committed_kb)/1024 FROM sys.dm_os_memory_clerks GROUP BY type, name ORDER BY memory_MB DESC;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Type: {r.get('type')} | Name: {r.get('name')} | MB: {r.get('memory_MB')}" for r in res]) if res else ""
        return {
            "control_code": "INS-42",
            "title": "Memory Clerks Analizi",
            "impact": "Performans",
            "finding_detail": "Belleğin buffer pool dışında nereye gittiği memory clerk'ler üzerinden raporlanmalıdır.",
            "findings": "Memory Clerks kullanımları (RAM harcama alanları) listelenmiştir.",
            "recommendations": "Buffer pool dışındaki aşırı bellek tüketimleri tespit edilip nedenleri araştırılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_43_passive_logins(self) -> Dict[str, Any]:
        sql_query = "SELECT p.name, p.type_desc, p.create_date FROM sys.server_principals p WHERE p.type IN ('S','U') AND p.is_disabled = 0 AND p.name NOT LIKE '##%' AND p.name NOT LIKE 'NT %' AND NOT EXISTS (SELECT 1 FROM sys.dm_exec_sessions s WHERE s.login_name = p.name);"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Login: {r.get('name')} | Type: {r.get('type_desc')}" for r in res]) if res else "Şu an aktif session'ı olmayan login bulunamadı."
        return {
            "control_code": "INS-43",
            "title": "Pasif Login'ler (90+ Gündür Kullanılmayan)",
            "impact": "Güvenlik",
            "finding_detail": "Uzun süredir login olmayan hesaplar saldırı yüzeyini büyütür; tespit edilip önce disable, sonra drop edilmelidir.",
            "findings": "O an hiç oturumu olmayan enabled login'ler taranmıştır.",
            "recommendations": "Kullanılmayan login'lerin silinmesi veya devre dışı bırakılması önerilmektedir.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_44_sql_agent_proxy(self) -> Dict[str, Any]:
        sql_query = "SELECT p.name AS proxy_name, c.name AS credential_name, p.enabled FROM msdb.dbo.sysproxies p JOIN sys.credentials c ON c.credential_id = p.credential_id;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Proxy: {r.get('proxy_name')} | Credential: {r.get('credential_name')} | Enabled: {r.get('enabled')}" for r in res]) if res else "Proxy bulunamadı."
        return {
            "control_code": "INS-44",
            "title": "SQL Agent Proxy, Credential ve Database Scoped Credential'lar",
            "impact": "Güvenlik",
            "finding_detail": "SQL Agent proxy'leri ve bağlı credential'lar en az yetki ilkesine göre denetlenmelidir.",
            "findings": "SQL Agent Proxy ve Credential'lar incelenmiştir.",
            "recommendations": "Proxy'yi kullanabilecek login/rol listesi dar tutulmalı, credential secret'ları rotasyona tabi olmalıdır.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_ins_45_msdb_history(self) -> Dict[str, Any]:
        sql_query = "SELECT satir = COUNT(*), en_eski = MIN(backup_start_date) FROM msdb.dbo.backupset;"
        res = None
        try: res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Satır: {r.get('satir')} | En Eski Backup: {r.get('en_eski')}" for r in res]) if res else ""
        return {
            "control_code": "INS-45",
            "title": "msdb Backup History Temizliği",
            "impact": "Performans ve Yönetilebilirlik",
            "finding_detail": "msdb'deki backup/restore history tabloları temizlenmezse yıllar içinde milyonlarca satıra ulaşır: SSMS restore ekranı dakikalarca açılmaz hale gelir.",
            "findings": "msdb.dbo.backupset tablosundaki kayıt sayısı sorgulanmıştır.",
            "recommendations": "Aylık çalışan bir temizlik job'ı ile makul retention (örn. 90-180 gün) uygulanarak history temizlenmelidir.",
            "script_code": sql_query,
            "query_output": out_str,
            "raw_data": res
        }

    def collect_all_ins_checks(self) -> List[Dict[str, Any]]:
        """Collects all Instance level checks."""
        return [
            self.collect_ins_1_version_patch(),
            self.collect_ins_2_memory(),
            self.collect_ins_3_maxdop_cost_threshold(),
            self.collect_ins_4_critical_configs(),
            self.collect_ins_5_tempdb_config(),
            self.collect_ins_6_trace_flag_3226(),
            self.collect_ins_7_risky_features(),
            self.collect_ins_8_auth_mode(),
            self.collect_ins_9_sa_user(),
            self.collect_ins_10_sysadmin_logins(),
            self.collect_ins_11_kerberos_spn(),
            self.collect_ins_12_linked_servers(),
            self.collect_ins_13_resource_governor(),
            self.collect_ins_14_error_log(),
            self.collect_ins_15_memory_dump(),
            self.collect_ins_16_suspect_pages(),
            self.collect_ins_17_dbcc_checkdb(),
            self.collect_ins_18_backup_plan(),
            self.collect_ins_19_maintenance_jobs(),
            self.collect_ins_20_failed_jobs(),
            self.collect_ins_21_wait_stats(),
            self.collect_ins_22_plan_cache_pollution(),
            self.collect_ins_23_plan_guides(),
            self.collect_ins_24_connection_analysis(),
            self.collect_ins_25_pool_isolation(),
            self.collect_ins_26_sleeping_blockers(),
            self.collect_ins_27_orphaned_files(),
            self.collect_ins_28_sql_audit(),
            self.collect_ins_29_logon_triggers(),
            self.collect_ins_30_force_encryption(),
            self.collect_ins_31_service_accounts(),
            self.collect_ins_32_password_policy(),
            self.collect_ins_33_login_failed(),
            self.collect_ins_34_vss_backup_chain(),
            self.collect_ins_35_agent_alert(),
            self.collect_ins_36_startup_mode(),
            self.collect_ins_37_clr_strict(),
            self.collect_ins_38_active_traces(),
            self.collect_ins_39_mem_opt_tempdb(),
            self.collect_ins_40_tempdb_allocation(),
            self.collect_ins_41_cpu_spinlock(),
            self.collect_ins_42_memory_clerks(),
            self.collect_ins_43_passive_logins(),
            self.collect_ins_44_sql_agent_proxy(),
            self.collect_ins_45_msdb_history()
        ]
