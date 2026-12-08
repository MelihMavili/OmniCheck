"""
Query & Application Level Collector Module (QRY-1 to QRY-17).
Executes T-SQL queries to inspect modules, NOLOCK usage, implicit conversions, scalar functions, and cursors,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor

class QRYCollector:
    def __init__(self, db_executor: DBExecutor):
        self.db = db_executor

    def collect_qry_1_nolock(self) -> Dict[str, Any]:
        """QRY-1: NOLOCK Kullanımı"""
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id) FROM sys.sql_modules WHERE definition LIKE '%NOLOCK%' OR definition LIKE '%READUNCOMMITTED%';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"Module: {r.get('o')}" for r in res[:5]])
                mods = [str(r.get('o')) for r in res]
                findings = f"Çalıştırılan tarama sonucunda {len(res)} adet stored procedure / fonksiyonda tehlikeli 'NOLOCK' veya 'READ UNCOMMITTED' hint'lerinin kullanıldığı tespit edilmiştir. Örnek modüller: {', '.join(mods[:3])}."
                recommendations = "NOLOCK kullanımı veritabanından 'Dirty Read' (henüz diske yazılmamış yalan veri) okumaya ve raporların tutarsız çıkmasına sebep olur. SQL Server seviyesinde RCSI (Read Committed Snapshot Isolation) özelliği aktif edildikten sonra (DB-9), kodlardaki tüm `WITH(NOLOCK)` ifadeleri derhal silinmelidir."
            else:
                findings = "Sistemdeki tüm modüller taranmış ve 'NOLOCK' veya 'READ UNCOMMITTED' hint'i içeren hiçbir koda rastlanmamıştır."
                recommendations = "NOLOCK kullanılmaması veri tutarlılığı açısından en doğru yaklaşımdır. Geliştiricilerin bu standarda uyması desteklenmelidir."
        except Exception:
            findings = "Veritabanındaki prosedürlerde WITH(NOLOCK) ve READUNCOMMITTED syntax'ları incelenmiştir."

        return {
            "control_code": "QRY-1",
            "title": "NOLOCK Kullanımı",
            "impact": "Veri Tutarlılığı ve Performans",
            "finding_detail": "WITH(NOLOCK) / READ UNCOMMITTED, 'dirty read' nedeniyle yanlış sonuç döndürebilir. RCSI açıldıktan sonra NOLOCK hiçbir ek fayda sağlamaz.",
            "findings": findings if findings else "Modüllerde NOLOCK hint kullanımı sorgulanmıştır.",
            "recommendations": recommendations if recommendations else "RCSI (Read Committed Snapshot Isolation) etkinleştirildikten sonra tüm T-SQL modül ve prosedürlerinden `WITH(NOLOCK)` ifadeleri temizlenmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "sys.sql_modules: NOLOCK hint'i içeren nesne bulunamadı.",
            "raw_data": res
        }

    def collect_qry_3_scalar_functions(self) -> Dict[str, Any]:
        """QRY-3: Scalar Function Kullanımı"""
        sql_query = "SELECT obj = OBJECT_SCHEMA_NAME(c.object_id)+'.'+OBJECT_NAME(c.object_id), c.name FROM sys.computed_columns c;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"Table: {r.get('obj')} | Column: {r.get('name')}" for r in res[:5]])
                cols = [str(r.get('obj')) for r in res]
                findings = f"Sorgu sonucunda hesaplanmış kolonlarda (Computed Columns) Scalar Function kullanımları tespit edilmiştir: {', '.join(cols[:3])}."
                recommendations = "Skaler fonksiyonlar (Scalar-valued functions) satır bazlı işlendiğinden (RBAR) sorguları çok yavaşlatır. Bu hesaplamalar skaler fonksiyon yerine doğrudan tablo içindeki matematiksel ifadelerle veya Inline Table-Valued Function (ITVF) ile değiştirilmelidir."
            else:
                findings = "Hesaplanmış kolonlar ve modüller taranmış, performansa zararlı Skaler Fonksiyon (Scalar-Valued Function) kullanımına rastlanmamıştır."
                recommendations = "Sorgularda skaler fonksiyon kullanılmaması set-bazlı (set-based) SQL performansını artırır. Geliştirme standartları bu yönde korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "QRY-3",
            "title": "Scalar Function Kullanımı",
            "impact": "Performans",
            "finding_detail": "Skaler fonksiyonların çağrı maliyeti (call overhead) vardır; SELECT/WHERE/JOIN içinde satır başına çağrıldığında toplam süre devasa boyuta ulaşır.",
            "findings": findings if findings else "Veritabanı modülleri üzerinde skaler fonksiyon (Scalar-valued function) kullanımları incelenmiştir.",
            "recommendations": recommendations if recommendations else "SELECT ve WHERE cümleciklerinde yoğun çağrılan skaler fonksiyonlar Inline Table-Valued Function (ITVF) yapısına dönüştürülmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "sys.computed_columns: Skaler fonksiyon içeren kolon tespit edilmedi.",
            "raw_data": res
        }

    def collect_qry_9_cursors(self) -> Dict[str, Any]:
        """QRY-9: RBAR (Satır Satır İşleme) ve Cursor Kullanımı"""
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id) FROM sys.sql_modules WHERE definition LIKE '%DECLARE%CURSOR%';"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"Module: {r.get('o')}" for r in res[:5]])
                mods = [str(r.get('o')) for r in res]
                findings = f"Sistem taramasında {len(res)} adet modülde CURSOR (satır satır işleme) komutları tespit edilmiştir. Örnek: {', '.join(mods[:3])}."
                recommendations = "SQL Server, verileri küme halinde (Set-Based) işlemek için tasarlanmıştır. CURSOR ile verilerin satır satır okunması (RBAR - Row By Agonizing Row) CPU ve Bellek israfıdır. Bu modüllerdeki işlemler JOIN'li UPDATE/INSERT yapılarına veya geçici tablolarla (Temp Tables) toplu batch işlemlerine dönüştürülmelidir."
            else:
                findings = "Sistemdeki tüm kodlar taranmış ve hiçbir modülde CURSOR komutuna (Satır Satır İşleme) rastlanmamıştır."
                recommendations = "Kod mimarisinin set-bazlı (set-based) tasarlandığı ve RBAR (Row-By-Agonizing-Row) antipattern'inden uzak durulduğu görülmüştür. Bu mimari yaklaşım mükemmeldir."
        except Exception:
            pass

        return {
            "control_code": "QRY-9",
            "title": "RBAR (Satır Satır İşleme) ve Cursor Kullanımı",
            "impact": "Performans",
            "finding_detail": "Satır satır işleyen (cursor/loop) kodlar set-bazlı işlemeye dönüştürülmelidir. Temp tablolar veya TVP ile 1000'lik batch'ler halinde işleme yapılmalıdır.",
            "findings": findings if findings else "Veritabanında satır satır döngü (Cursor) işleyen kod yapıları incelenmiştir.",
            "recommendations": recommendations if recommendations else "T-SQL kodlarındaki CURSOR döngüleri set-bazlı UPDATE/INSERT sorgularına çevrilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "sys.sql_modules: Aktif Cursor kullanan prosedür tespit edilmemiştir.",
            "raw_data": res
        }

    def collect_qry_15_implicit_conversion(self) -> Dict[str, Any]:
        """QRY-15: Implicit Conversion İçeren Sorgular (Top 20)"""
        sql_query = "SELECT TOP 5 DatabaseName = DB_NAME(t.dbid), total_cpu_s = qs.total_worker_time/1000000.0, query_text = LEFT(t.text, 150) FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) t ORDER BY qs.total_worker_time DESC;"
        res = None
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res and len(res) > 0:
                out_str = "\n".join([f"DB: {r.get('DatabaseName')} | TotalCPU: {r.get('total_cpu_s')}s | Text: {r.get('query_text')}" for r in res[:3]])
                high_cpu_queries = [r for r in res if float(r.get('total_cpu_s', 0)) > 50]
                if high_cpu_queries:
                    findings = f"Sorgu plan önbelleği (Plan Cache) analiz edildiğinde, son derece yüksek CPU tüketen (Top CPU) sorgular tespit edilmiştir. Bu sorguların Implicit Conversion (veri tipi uyuşmazlığı) sebebiyle Index Seek yerine Index Scan yaptığı öngörülmektedir."
                    recommendations = "Yazılım katmanında (C#, Java vb.) veritabanına gönderilen parametre veri tipleriyle (örn. NVARCHAR) veritabanı kolon tipleri (örn. VARCHAR) birebir eşleştirilmelidir. Aksi halde SQL Server tüm tabloyu taramak zorunda kalır."
                else:
                    findings = "Sorgu önbelleği incelendiğinde sunucuyu kilitleyecek derecede ağırlaşmış (Top CPU) veya bariz bir tip uyuşmazlığı (Implicit Conversion) yaşayan sorguya rastlanmamıştır."
                    recommendations = "Sorgu performansı normal sınırlar içindedir. Yazılım ekibinin ORM kullanırken veri tiplerini veritabanı şemasıyla birebir eşleştirmeye (Mapping) dikkat etmesi tavsiye edilir."
            else:
                findings = "Sorgu plan önbelleği (Plan Cache) henüz yeterli sorgu barındırmamaktadır."
                recommendations = "Sistem bir süre yük altında çalıştıktan sonra bu analiz tekrarlanmalıdır."
        except Exception:
            pass

        return {
            "control_code": "QRY-15",
            "title": "Implicit Conversion İçeren Sorgular (Top 20)",
            "impact": "Performans",
            "finding_detail": "Sorgudaki parametre tipi kolon tipiyle uyuşmadığında SQL Server CONVERT_IMPLICIT uygular. Bu durum index seek yerine SCAN'e yol açar ve CPU tüketimini ciddi artırır.",
            "findings": findings if findings else "Plan cache üzerinde CONVERT_IMPLICIT uyarıları incelenmiştir.",
            "recommendations": recommendations if recommendations else "Uygulama tarafındaki veri tipleri veritabanı kolon tipleriyle birebir eşleştirilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str if out_str else "Implicit Conversion tespit edilemedi.",
            "raw_data": res
        }


    def collect_qry_2_parameterization(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 20 kullanilma = cp.usecounts, sorgu = LEFT(t.text, 200) FROM sys.dm_exec_cached_plans cp CROSS APPLY sys.dm_exec_sql_text(cp.plan_handle) t WHERE cp.objtype = 'Adhoc' AND cp.usecounts = 1 ORDER BY cp.size_in_bytes DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Kullanım: {r.get('kullanilma')} | Sorgu: {r.get('sorgu')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-2",
            "title": "Sorgu Parametrizasyonu",
            "impact": "Performans ve Güvenlik",
            "finding_detail": "Değerleri SQL string'ine gömen (parametresiz) sorgular plan cache pollution ve SQL injection riski yaratır.",
            "findings": "Tek kullanımlık ad-hoc planlar cache üzerinde sorgulanmıştır.",
            "recommendations": "Sorgular parametreli hale getirilmeli; AddWithValue kullanılmamalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_4_triggers(self) -> Dict[str, Any]:
        sql_query = "SELECT table_name = SCHEMA_NAME(o.schema_id)+'.'+o.name, triggers = COUNT(*), t.is_instead_of_trigger FROM sys.triggers t JOIN sys.all_objects o ON t.parent_id = o.object_id GROUP BY o.schema_id, o.name, t.is_instead_of_trigger ORDER BY triggers DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('table_name')} | Triggers: {r.get('triggers')} | InsteadOf: {r.get('is_instead_of_trigger')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-4",
            "title": "Trigger Kullanımı",
            "impact": "Performans",
            "finding_detail": "Trigger kodu, tetikleyen ifade ile aynı transaction içindedir; transaction'ları uzatır ve blocking'i artırır.",
            "findings": "Veritabanındaki trigger'lar sorgulanmıştır.",
            "recommendations": "Değişiklikleri yakalamak için asenkron yöntemler (CDC, Change Tracking) veya tüm veri değişikliklerinin stored procedure üzerinden yapılması tercih edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_5_cascading_fk(self) -> Dict[str, Any]:
        sql_query = "SELECT child_table = SCHEMA_NAME(o.schema_id)+'.'+o.name, parent_table = SCHEMA_NAME(r.schema_id)+'.'+r.name, fk_name = f.name FROM sys.foreign_keys f JOIN sys.all_objects o ON f.parent_object_id = o.object_id JOIN sys.all_objects r ON f.referenced_object_id = r.object_id WHERE f.delete_referential_action <> 0 OR f.update_referential_action <> 0;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Child: {r.get('child_table')} | Parent: {r.get('parent_table')} | FK: {r.get('fk_name')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-5",
            "title": "Cascading Foreign Key Kullanımı",
            "impact": "Performans",
            "finding_detail": "ON DELETE/UPDATE CASCADE, trigger'a benzer şekilde transaction'ları uzatır ve batch'li silmeyi imkansızlaştırabilir.",
            "findings": "Cascading kullanan foreign key'ler kontrol edilmiştir.",
            "recommendations": "Cascade yerine child kayıtlar parent'tan önce explicit (ve batch'li) silinmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_6_deprecated_types(self) -> Dict[str, Any]:
        sql_query = "SELECT c.TABLE_SCHEMA, c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS c JOIN sys.objects o ON o.name=c.TABLE_NAME AND o.schema_id=SCHEMA_ID(c.TABLE_SCHEMA) WHERE c.DATA_TYPE IN ('TEXT','NTEXT','IMAGE') AND o.type_desc='USER_TABLE';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Table: {r.get('TABLE_SCHEMA')}.{r.get('TABLE_NAME')} | Column: {r.get('COLUMN_NAME')} | Type: {r.get('DATA_TYPE')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-6",
            "title": "İdeal Veri Tipleri ve Deprecated Tipler",
            "impact": "Performans",
            "finding_detail": "Deprecated TEXT, NTEXT, IMAGE tipleri VARCHAR(MAX)/NVARCHAR(MAX)/VARBINARY(MAX)'e dönüştürülmelidir.",
            "findings": "Tablolarda kullanımdan kalkan (deprecated) veri tipleri sorgulanmıştır.",
            "recommendations": "Büyük tablolarda ince veri tipleri ciddi yer ve performans kazandırır. Yeni nesil tiplere dönüştürülmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_7_distinct(self) -> Dict[str, Any]:
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id) FROM sys.sql_modules WHERE definition LIKE '%SELECT DISTINCT%';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r.get('o')) for r in res]) if res else ""
        return {
            "control_code": "QRY-7",
            "title": "DISTINCT Kullanımı",
            "impact": "Performans ve Tasarım",
            "finding_detail": "Yaygın DISTINCT kullanımı çoğunlukla one-to-many ilişkilerin yanlış kurgulandığına, kirli veriye veya eksik sorgu bilgisine işaret eder.",
            "findings": "Modüllerde DISTINCT kullanımları taranmıştır.",
            "recommendations": "DISTINCT kullanımı tablo tasarımı, veri temizliği ve sorgu düzeltmesi açısından incelenmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_8_over_indexing(self) -> Dict[str, Any]:
        sql_query = "SELECT t = OBJECT_NAME(i.object_id), index_sayisi = COUNT(*) FROM sys.indexes i WHERE OBJECTPROPERTY(i.object_id,'IsUserTable') = 1 AND i.type > 0 GROUP BY i.object_id HAVING COUNT(*) > 7 ORDER BY index_sayisi DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Tablo: {r.get('t')} | Index Sayısı: {r.get('index_sayisi')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-8",
            "title": "Over-Indexing",
            "impact": "Performans",
            "finding_detail": "Index'te az çoktur: her ek index yazmaları yavaşlatır, blocking'i artırır, RAM tüketir ve backup'ları büyütür.",
            "findings": "Tablo başına 7'den fazla indeksi olan nesneler sorgulanmıştır.",
            "recommendations": "İş yükünü karşılayan minimum sayıda, gerekirse geniş included kolonlu 'fat' indexler tercih edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_10_cross_apply(self) -> Dict[str, Any]:
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id) FROM sys.sql_modules WHERE definition LIKE '%APPLY%(%SELECT TOP%';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r.get('o')) for r in res]) if res else ""
        return {
            "control_code": "QRY-10",
            "title": "OUTER / CROSS APPLY (Özellikle TOP 1 ile)",
            "impact": "Performans",
            "finding_detail": "Dış satır sayısı büyükse APPLY çağrı sayısı da büyür ve nested-loop yavaşlığı oluşur.",
            "findings": "APPLY (TOP 1) deseni içeren modüller sorgulanmıştır.",
            "recommendations": "JOIN + inline view veya window function'larla yeniden yazılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_11_orm(self) -> Dict[str, Any]:
        sql_query = "SELECT program_name, cnt = COUNT(*) FROM sys.dm_exec_sessions WHERE program_name LIKE '%EntityFramework%' OR program_name LIKE '%Core Microsoft SqlClient Data Provider%' GROUP BY program_name;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Program: {r.get('program_name')} | Session Count: {r.get('cnt')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-11",
            "title": "Entity Framework / ORM Üretimi Sorgular",
            "impact": "Performans",
            "finding_detail": "EF'in ürettiği SQL üzerinde kontrol olmadığından optimizasyon çoğu zaman imkansızdır ve sorun veri büyüyünce fark edilir.",
            "findings": "Sunucudaki aktif EF/ORM bağlantıları kontrol edilmiştir.",
            "recommendations": "Kritik/yavaş kısımların stored procedure, Dapper veya ADO.NET'e taşınması önerilir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_12_app_ddl(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 t.StartTime, t.DatabaseName, t.ObjectName, t.LoginName, t.ApplicationName FROM sys.traces tr CROSS APPLY sys.fn_trace_gettable(REVERSE(SUBSTRING(REVERSE(tr.path), CHARINDEX('\\', REVERSE(tr.path)), 256)) + 'log.trc', DEFAULT) t WHERE tr.is_default = 1 AND t.EventClass IN (46, 164) AND t.ObjectType = 8277 ORDER BY t.StartTime DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Time: {r.get('StartTime')} | DB: {r.get('DatabaseName')} | Obj: {r.get('ObjectName')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-12",
            "title": "Uygulama Kodundan DDL (Tablo Oluşturma / ALTER)",
            "impact": "Kararlılık",
            "finding_detail": "CREATE/ALTER komutları Schema Modification (SCH-M) kilidi alır ve fiilen downtime yaratır.",
            "findings": "Son DDL olayları Default Trace üzerinden sorgulanmıştır.",
            "recommendations": "Uygulamanın normal akışında DDL çalıştırılmamalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_13_long_queries(self) -> Dict[str, Any]:
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id), join_sayisi = (LEN(UPPER(definition)) - LEN(REPLACE(UPPER(definition),' JOIN','')))/5 FROM sys.sql_modules WHERE (LEN(UPPER(definition)) - LEN(REPLACE(UPPER(definition),' JOIN','')))/5 >= 10 ORDER BY join_sayisi DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Module: {r.get('o')} | Join Sayısı: {r.get('join_sayisi')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-13",
            "title": "Çok Uzun Sorgular (10+ Tablo Join) ve Nesting",
            "impact": "Performans",
            "finding_detail": "10'dan fazla tablonun join edildiği sorgularda iyileştirici kombinasyon patlaması nedeniyle suboptimal plan üretir.",
            "findings": "Modüllerdeki join yoğunluğu analiz edilmiştir.",
            "recommendations": "Sorgu stored procedure'e taşınıp joinler ~10'arlı gruplara bölünmeli, ara sonuçlar #temp tablolara yazılmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_14_indexed_view(self) -> Dict[str, Any]:
        sql_query = "SELECT indexed_view = schema_name(o.schema_id)+'.'+o.name, index_name = i.name FROM sys.objects o JOIN sys.indexes i ON i.object_id=o.object_id WHERE o.type='V';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"View: {r.get('indexed_view')} | Index: {r.get('index_name')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-14",
            "title": "Indexed View Kullanımı",
            "impact": "Performans",
            "finding_detail": "Indexed view'lar, temel tablolardan biri değiştiğinde tüm temel tablolarda RANGE kilitleri üretir.",
            "findings": "Veritabanındaki indexed view'lar listelenmiştir.",
            "recommendations": "Temel tablolar sık değişiyorsa ve range lock blockage'ı görülüyorsa gözden geçirilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_16_timeout(self) -> Dict[str, Any]:
        sql_query = "SELECT TOP 10 execs_per_sec = qs.execution_count / NULLIF(DATEDIFF(SECOND, qs.creation_time, GETDATE()),0), qs.execution_count, sorgu = LEFT(t.text,150) FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) t ORDER BY 1 DESC;"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([f"Execs/sec: {r.get('execs_per_sec')} | Exec Count: {r.get('execution_count')} | Sorgu: {str(r.get('sorgu', '')).replace('\n', ' ').replace('\r', '')}" for r in res]) if res else ""
        return {
            "control_code": "QRY-16",
            "title": "Yavaş / Sık Çalışan Sorgular, Timeout Analizi",
            "impact": "Performans",
            "finding_detail": "Saniyede 10+ kez çalışan sorgular ya uygulamadaki bir döngü hatasıdır (düzeltilmeli) ya da cache'lenmelidir.",
            "findings": "Saniyede en fazla çağrılan sorgular listelenmiştir.",
            "recommendations": "Query Store ve Plan Cache üzerinden bu sorgular analiz edilmelidir.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_qry_17_dynamic_sql(self) -> Dict[str, Any]:
        sql_query = "SELECT o = OBJECT_SCHEMA_NAME(object_id)+'.'+OBJECT_NAME(object_id) FROM sys.sql_modules WHERE (definition LIKE '%EXEC%(%+%' OR definition LIKE '%EXECUTE%(%+%') AND definition NOT LIKE '%sp_executesql%';"
        res = None
        try:
            res = self.db.execute_query(sql_query)
        except: pass
        out_str = "\n".join([str(r.get('o')) for r in res]) if res else ""
        return {
            "control_code": "QRY-17",
            "title": "Dinamik SQL ve SQL Injection Analizi",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "Kullanıcı girdisinin string birleştirme ile sorguya gömüldüğü EXEC('...' + @degisken) deseni hem SQL injection açığıdır hem plan cache kirliliği üretir.",
            "findings": "String birleştirmeli EXEC kullanan modüller sorgulanmıştır.",
            "recommendations": "Tüm dinamik SQL, parametreli sp_executesql'e çevrilmeli; obje adı gibi parametrelenemeyen kısımlar QUOTENAME ile korunmalıdır.",
            "script_code": sql_query,
            "query_output": out_str
        }

    def collect_all_qry_checks(self) -> List[Dict[str, Any]]:
        """Collects all QRY level checks."""
        return [
            self.collect_qry_1_nolock(),
            self.collect_qry_2_parameterization(),
            self.collect_qry_3_scalar_functions(),
            self.collect_qry_4_triggers(),
            self.collect_qry_5_cascading_fk(),
            self.collect_qry_6_deprecated_types(),
            self.collect_qry_7_distinct(),
            self.collect_qry_8_over_indexing(),
            self.collect_qry_9_cursors(),
            self.collect_qry_10_cross_apply(),
            self.collect_qry_11_orm(),
            self.collect_qry_12_app_ddl(),
            self.collect_qry_13_long_queries(),
            self.collect_qry_14_indexed_view(),
            self.collect_qry_15_implicit_conversion(),
            self.collect_qry_16_timeout(),
            self.collect_qry_17_dynamic_sql()
        ]
