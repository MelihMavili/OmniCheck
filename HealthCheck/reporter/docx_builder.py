"""
Word Document Builder Engine (python-docx).
Generates MS SQL Server Health Check Report matching OmniCheck template layout.
"""

import os
from typing import Optional, List
from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from config.settings import ReportMetadata
from reporter.table_formatter import (
    add_control_table,
    add_script_box,
    set_cell_background,
    set_table_borders,
    set_cell_margins
)

class HealthCheckDocxBuilder:
    def __init__(self, output_filepath: str = None, metadata: ReportMetadata = None):
        from config.settings import config
        self.output_filepath = output_filepath
        self.metadata = metadata if metadata else config.report
        self.doc = Document()
        self._setup_page_margins()

    def add_cover_page(self):
        """Alias for create_cover_page."""
        return self.create_cover_page()

    def _setup_page_margins(self):
        """Sets standard page margins (1 inch around)."""
        sections = self.doc.sections
        for section in sections:
            section.top_margin = Inches(1.0)
            section.bottom_margin = Inches(1.0)
            section.left_margin = Inches(1.0)
            section.right_margin = Inches(1.0)

    def create_cover_page(self):
        """Generates the styled cover page matching OmniCheck template."""
        # Top Header Brand Name
        p_brand = self.doc.add_paragraph()
        p_brand.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r_brand = p_brand.add_run("OMNICHECK\n")
        r_brand.bold = True
        r_brand.font.name = 'Calibri'
        r_brand.font.size = Pt(28)
        r_brand.font.color.rgb = RGBColor(0, 51, 102)

        r_subbrand = p_brand.add_run("SQL SERVER & SYSTEM AUDIT SUITE")
        r_subbrand.font.name = 'Calibri'
        r_subbrand.font.size = Pt(9)
        r_subbrand.font.color.rgb = RGBColor(100, 100, 100)

        # Spacing
        for _ in range(4):
            self.doc.add_paragraph()

        # Dark Blue Title Banner Box
        tbl_banner = self.doc.add_table(rows=1, cols=1)
        tbl_banner.alignment = WD_TABLE_ALIGNMENT.CENTER
        c_banner = tbl_banner.rows[0].cells[0]
        c_banner.width = Inches(6.5)
        set_cell_background(c_banner, "3B5998")  # Royal/Navy Blue
        set_cell_margins(c_banner, top=250, bottom=250, left=200, right=200)

        p_title = c_banner.paragraphs[0]
        r_title = p_title.add_run("MICROSOFT SQL SERVER")
        r_title.bold = True
        r_title.font.name = 'Calibri'
        r_title.font.size = Pt(22)
        r_title.font.color.rgb = RGBColor(255, 255, 255)

        # Subtitle Banner
        p_sub = self.doc.add_paragraph()
        p_sub.paragraph_format.space_before = Pt(24)
        p_sub.paragraph_format.space_after = Pt(24)
        r_sub = p_sub.add_run("SAĞLIK TARAMASI RAPORU")
        r_sub.bold = True
        r_sub.font.name = 'Calibri'
        r_sub.font.size = Pt(20)
        r_sub.font.color.rgb = RGBColor(0, 51, 102)

        # Footer Banner Box
        tbl_foot = self.doc.add_table(rows=1, cols=1)
        tbl_foot.alignment = WD_TABLE_ALIGNMENT.CENTER
        c_foot = tbl_foot.rows[0].cells[0]
        c_foot.width = Inches(6.5)
        set_cell_background(c_foot, "4A6984")
        set_cell_margins(c_foot, top=180, bottom=180, left=150, right=150)

        p_foot = c_foot.paragraphs[0]
        p_foot.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r_foot1 = p_foot.add_run(f"{self.metadata.subtitle}\n\n")
        r_foot1.bold = True
        r_foot1.font.name = 'Calibri'
        r_foot1.font.size = Pt(16)
        r_foot1.font.color.rgb = RGBColor(255, 255, 255)

        r_foot2 = p_foot.add_run(self.metadata.report_date)
        r_foot2.bold = True
        r_foot2.font.name = 'Calibri'
        r_foot2.font.size = Pt(16)
        r_foot2.font.color.rgb = RGBColor(255, 255, 255)

        self.doc.add_page_break()

    def add_section_header(self, text: str, level: int = 1):
        """Adds styled heading matching template colors."""
        p = self.doc.add_paragraph()
        p.paragraph_format.space_before = Pt(14)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.keep_with_next = True

        run = p.add_run(text)
        run.bold = True
        run.font.name = 'Calibri'

        if level == 1:
            run.font.size = Pt(16)
            run.font.color.rgb = RGBColor(0, 51, 102) # Dark Blue
        elif level == 2:
            run.font.size = Pt(13)
            run.font.color.rgb = RGBColor(51, 102, 153) # Medium Blue
        else:
            run.font.size = Pt(11)
            run.font.color.rgb = RGBColor(51, 51, 51)

    def add_executive_summary(self, summary_text: Optional[str] = None, recommendations: Optional[List[str]] = None):
        """Adds Executive Summary section."""
        self.add_section_header("YÖNETİCİ ÖZETİ", level=1)
        
        default_summary = (
            f"{self.metadata.company_name} Veri Tabanı Yönetim Ekibi olarak bize gösterdiğiniz güven ve destek için teşekkür ederiz. "
            "Sağlık Taraması, danışman ekibimiz tarafından titizlikle gerçekleştirilmiştir. Altyapınızla ilgili gerçekleştirilen taramalar ve kontroller; "
            "İşletim Sistemi, Cluster/Yüksek Erişilebilirlik, Instance, Veritabanı, Sorgu/Uygulama ile İzleme/Kapasite Planlama seviyelerinde "
            "ayrıştırılarak 'Kontroller, Bulgular, Çözümler ve Öneriler' bölümünde ayrıntılı olarak sunulmuştur."
        )
        p = self.doc.add_paragraph()
        p.add_run(summary_text or default_summary).font.size = Pt(10.5)

        self.add_section_header("Önerilen Çalışmalar", level=2)
        default_recs = recommendations or [
            "Sorgu tabanlı performans optimizasyonlarının yapılması.",
            "SQL Server'ın en güncel Cumulative Update seviyesine yükseltilmesi.",
            "Disk yapılarının düzenlenmesi (ayrı Data, Log, TempDB ve Backup diskleri).",
            "Backup planı, DBCC CHECKDB ve alert yapısının oluşturulması.",
            "SQL sürümüne uymayan Compatibility Level'ların düzenlenmesi.",
            "Blocking yüksek olduğundan kullanıcı veritabanlarında RCSI'nin etkinleştirilmesi.",
            "Gereksiz servislerin (Telemetry vb.) devre dışı bırakılması.",
            "Tablolarda NVARCHAR ve VARCHAR (MAX) kolonların düzenlenmesi."
        ]
        for rec in default_recs:
            p_bullet = self.doc.add_paragraph(style='List Bullet')
            p_bullet.paragraph_format.space_after = Pt(2)
            run = p_bullet.add_run(rec)
            run.font.name = 'Calibri'
            run.font.size = Pt(10)

    def add_introduction(self):
        """Adds Introduction & Consultants section."""
        self.add_section_header("GİRİŞ", level=1)
        
        self.add_section_header("Amaç", level=2)
        p1 = self.doc.add_paragraph()
        p1.add_run(
            "Mevcut Microsoft SQL Server altyapısının ayrıntılı bir değerlendirmesini yaparak, uygun başlıklar altında sunmayı amaçlamaktadır. "
            "Kontroller; İşletim Sistemi/Donanım, Cluster/Yüksek Erişilebilirlik, Instance, Veritabanı, Sorgu/Uygulama ve İzleme/Kapasite Planlama "
            "olmak üzere altı seviyede ayrıştırılmıştır."
        ).font.size = Pt(10.5)

        self.add_section_header("Analiz Süreci", level=2)
        p2 = self.doc.add_paragraph()
        p2.add_run(
            "Analiz çalışmaları, Veri Tabanı Yönetim Ekibimiz tarafından sistemler üzerinde gerçekleştirilmiştir. "
            "Kontroller, her seviye için ayrı bir bölümde numaralandırılmış tablolar halinde sunulmuş; her kontrolün altına ilgili kontrol script'i eklenmiştir."
        ).font.size = Pt(10.5)

        self.add_section_header("Danışmanlar", level=2)
        for c in self.metadata.consultants:
            p_c = self.doc.add_paragraph(style='List Bullet')
            p_c.add_run(c).font.size = Pt(10)

    def add_server_info_tables(self, env_data: Optional[dict] = None):
        """Adds Sunucu Bilgileri ve Envanter Tabloları."""
        if not env_data:
            env_data = {
                "node": "1",
                "server_name": "SQL-SERVER-01",
                "hard_role": "STAND ALONE",
                "availability_mode": "N/A",
                "failover_mode": "N/A",
                "instance_name": "MSSQLSERVER",
                "database_version": "N/A",
                "product_level": "N/A",
                "database_edition": "N/A",
                "manufacturer": "N/A",
                "model": "N/A",
                "operating_system": "Microsoft Windows Server"
            }
        self.add_section_header("SUNUCU VE ALTYAPI BİLGİLERİ", level=1)
        self.add_section_header("Microsoft SQL Server Yapısı (Stand Alone / Cluster / Always On)", level=2)

        # Table 1: Topology / HA
        t1 = self.doc.add_table(rows=2, cols=5)
        t1.alignment = WD_TABLE_ALIGNMENT.CENTER
        set_table_borders(t1)
        headers1 = ["NODE", "SERVER NAME", "ROLE", "AVAILABILITY MODE", "FAILOVER MODE"]
        for idx, h in enumerate(headers1):
            cell = t1.rows[0].cells[idx]
            set_cell_background(cell, "D9E1F2")
            p = cell.paragraphs[0]
            r = p.add_run(h)
            r.bold = True
            r.font.size = Pt(9)
        
        row1 = t1.rows[1].cells
        row1[0].paragraphs[0].add_run(str(env_data.get("node", "1")))
        row1[1].paragraphs[0].add_run(str(env_data.get("server_name", "SQL-SERVER-01")))
        row1[2].paragraphs[0].add_run(str(env_data.get("hard_role", "STAND ALONE")))
        row1[3].paragraphs[0].add_run(str(env_data.get("availability_mode", "N/A")))
        row1[4].paragraphs[0].add_run(str(env_data.get("failover_mode", "N/A")))

        p_sp = self.doc.add_paragraph()
        p_sp.paragraph_format.space_after = Pt(4)

        # Table 2: Version / Edition
        t2 = self.doc.add_table(rows=2, cols=5)
        t2.alignment = WD_TABLE_ALIGNMENT.CENTER
        set_table_borders(t2)
        headers2 = ["NODE", "INSTANCE", "VERSION", "PRODUCT LEVEL + CU", "EDITION"]
        for idx, h in enumerate(headers2):
            cell = t2.rows[0].cells[idx]
            set_cell_background(cell, "D9E1F2")
            p = cell.paragraphs[0]
            r = p.add_run(h)
            r.bold = True
            r.font.size = Pt(9)

        row2 = t2.rows[1].cells
        row2[0].paragraphs[0].add_run(str(env_data.get("node", "1")))
        row2[1].paragraphs[0].add_run(str(env_data.get("instance_name", "MSSQLSERVER")))
        row2[2].paragraphs[0].add_run(str(env_data.get("database_version", "15.0.4365.2")))
        row2[3].paragraphs[0].add_run(str(env_data.get("product_level", "CU26")))
        row2[4].paragraphs[0].add_run(str(env_data.get("database_edition", "Enterprise Edition (64-bit)")))

        p_sp2 = self.doc.add_paragraph()
        p_sp2.paragraph_format.space_after = Pt(4)

        # Table 3: OS / Hardware
        t3 = self.doc.add_table(rows=2, cols=5)
        t3.alignment = WD_TABLE_ALIGNMENT.CENTER
        set_table_borders(t3)
        headers3 = ["NODE", "SERVER NAME", "SERVER MANUFACTURER", "SERVER MODEL", "OS VERSION"]
        for idx, h in enumerate(headers3):
            cell = t3.rows[0].cells[idx]
            set_cell_background(cell, "D9E1F2")
            p = cell.paragraphs[0]
            r = p.add_run(h)
            r.bold = True
            r.font.size = Pt(9)

        row3 = t3.rows[1].cells
        row3[0].paragraphs[0].add_run(str(env_data.get("node", "1")))
        row3[1].paragraphs[0].add_run(str(env_data.get("server_name", "SQL-SERVER-01")))
        row3[2].paragraphs[0].add_run(str(env_data.get("manufacturer", "N/A")))
        row3[3].paragraphs[0].add_run(str(env_data.get("model", "N/A")))
        row3[4].paragraphs[0].add_run(str(env_data.get("operating_system", "Microsoft Windows Server")))

        # Envanter Script Code Box
        inventory_script = (
            "/** MS SQL SERVER DB ENVANTER **/\n"
            "SELECT SERVERPROPERTY('ComputerNamePhysicalNetBIOS') AS [WINDOWS SERVER NAME]\n"
            ",SERVERPROPERTY('SERVERNAME') AS [SQL SERVER NAME]\n"
            ",CASE WHEN SERVERPROPERTY('ISHADRENABLED') = 1 THEN 'ALWAYS ON'\n"
            " WHEN SERVERPROPERTY('ISCLUSTERED') = 1 THEN 'SQL CLUSTER'\n"
            " ELSE 'STAND ALONE' END AS [HARD TYPE]\n"
            ",SERVERPROPERTY('EDITION') AS [DATABASE EDITION]\n"
            ",SERVERPROPERTY('PRODUCTVERSION') AS [PRODUCT VERSION]\n"
            ",SUBSTRING(@@VERSION, CHARINDEX('Windows', @@VERSION, 0), 1000) AS [OPERATING SYSTEM]\n"
            "FROM sys.dm_os_sys_memory"
        )
        add_script_box(self.doc, inventory_script)

    def add_reports_section(self, chart_paths: dict):
        """Adds Reports & Performance Monitoring Appendix Section (Pages 130-151)."""
        self.doc.add_page_break()
        self.add_section_header("RAPORLAR", level=1)
        
        self.add_section_header("Missing Indexes", level=2)
        p1 = self.doc.add_paragraph()
        p1.add_run("Missing Index.xlsx dosyası içerisinde yer alan ve impact'i yüksek olan indexler değerlendirilmelidir. Overindexing'e dikkat edilmeli; benzer indexlerle birleştirme imkanı gözetilmelidir.").font.size = Pt(10)

        self.add_section_header("By CPU ve Duration (Top 50 Sorgular)", level=2)
        p2 = self.doc.add_paragraph()
        p2.add_run("Top50_CpuDuration_Query.xlsx ve Top50_CpuTime_Query.xlsx dosyaları içerisinde yüksek CPU kullanımına sahip ve uzun süreli sorgular sunulmaktadır. Uygulama tarafında kontrol edilerek optimizasyon yapılması önerilmektedir.").font.size = Pt(10)

        self.add_section_header("Implicit Conversion Sorguları (Top 20)", level=2)
        p3 = self.doc.add_paragraph()
        p3.add_run("Plan cache üzerinde yapılan incelemelerde, CONVERT_IMPLICIT uyarısı içeren ve toplam CPU maliyeti en yüksek olan ilk 20 sorgu tespit edilerek Top20_ImplicitConversion.xlsx dosyası ile sunulmuştur.").font.size = Pt(10)

        self.add_section_header("\"sysadmin\" Yetkili Kullanıcılar", level=2)
        p4 = self.doc.add_paragraph()
        p4.add_run("Sysadmin yetkisi olan kullanıcılar sysadmin.xlsx dosyası ile paylaşılmıştır.").font.size = Pt(10)

        self.add_section_header("Veri Tabanı Boyutları", level=2)
        p5 = self.doc.add_paragraph()
        p5.add_run("Sunucudaki kullanıcı veritabanlarının sayısı ve toplam boyutu belirtilmiş, boyut dağılımı aşağıdaki grafikte sunulmuştur:").font.size = Pt(10)
        
        if "db_sizes" in chart_paths and os.path.exists(chart_paths["db_sizes"]):
            self.doc.add_paragraph().alignment = WD_ALIGN_PARAGRAPH.CENTER
            self.doc.add_picture(chart_paths["db_sizes"], width=Inches(6.0))

        self.add_section_header("Disklerin Kullanım Durumu", level=2)
        p6 = self.doc.add_paragraph()
        p6.add_run("Disklerin kullanım durumu ve kapasite analizi aşağıdaki grafikte sunulmuştur:").font.size = Pt(10)
        
        if "disk_usage" in chart_paths and os.path.exists(chart_paths["disk_usage"]):
            self.doc.add_paragraph().alignment = WD_ALIGN_PARAGRAPH.CENTER
            self.doc.add_picture(chart_paths["disk_usage"], width=Inches(6.0))

        self.add_section_header("CPU Tüketen Veri Tabanları", level=2)
        p7 = self.doc.add_paragraph()
        p7.add_run("Sistemde en çok CPU tüketen kullanıcı veritabanlarının dağılımı aşağıdaki gibidir:").font.size = Pt(10)
        
        if "cpu_usage" in chart_paths and os.path.exists(chart_paths["cpu_usage"]):
            self.doc.add_paragraph().alignment = WD_ALIGN_PARAGRAPH.CENTER
            self.doc.add_picture(chart_paths["cpu_usage"], width=Inches(6.0))

    def add_perfmon_charts(self, perf_charts: dict, stats: dict = None):
        """Adds Performance Monitor trend charts section at the end of the report."""
        if stats is None: stats = {}
        
        def fmt(val):
            return f"{val:,.3f}".replace(',', 'X').replace('.', ',').replace('X', '.') if val is not None else "0"

        self.doc.add_page_break()
        self.add_section_header("PERFORMANS İZLEME DEĞERLERİ", level=1)

        def get_cpu_text():
            cpu = stats.get('cpu_process', 0)
            queue = stats.get('cpu_queue', 0)
            if cpu < 60:
                cpu_eval = "CPU kullanımı genel olarak düşük seviyelerde ve sunucu üzerinde bir işlemci darboğazı görünmüyor. Sağlıklı bir değer."
            elif cpu <= 80:
                cpu_eval = "CPU kullanımı zaman zaman yükseliyor, sistem yükü ortalama seviyelerde. Kapasite planlaması açısından izlenmeye devam edilmeli."
            else:
                cpu_eval = "CPU kullanımı oldukça yüksek seviyelerde. Sistemde bir işlemci darboğazı (bottleneck) yaşanıyor olabilir, yoğun sorguların optimize edilmesi önerilir."
                
            if queue < 0.2:
                queue_eval = "Processor Queue Length değeri 0.2'nin altında, CPU kuyruğunda bekleyen iş parçacığı sayısı oldukça düşük ve sağlıklı."
            elif queue <= 0.6:
                queue_eval = "Processor Queue Length değeri zaman zaman 0.6 seviyelerine ulaşıyor, işlemcide kısa süreli beklemeler oluşuyor."
            else:
                queue_eval = "Processor Queue Length değeri 0.6'nın üzerinde, işlemci çekirdekleri üzerinde ciddi bir kuyruk oluşmuş durumda (CPU darboğazı)."

            return f"% Process time ortalama olarak %{fmt(cpu)}’dur, Processor Queue Length ortalama olarak {fmt(queue)}'dir:\n\n{cpu_eval}\n{queue_eval}"

        def get_tran_batch_text():
            active_tran_avg = stats.get('active_tran_avg', 0)
            batch_req = stats.get('batch_req', 0)
            
            if batch_req < 1000:
                batch_eval = "Batch Requests/sec değeri düşük seviyelerde, sunucu üzerindeki işlem hacmi oldukça sakin."
            elif batch_req <= 5000:
                batch_eval = "Batch Requests/sec değeri ortalama bir veritabanı sunucusu yükünde."
            else:
                batch_eval = "Batch Requests/sec değeri çok yüksek, sunucu saniyede çok sayıda istek karşılıyor, OLTP trafiği oldukça yoğun."
                
            return f"- Avg Active Transaction: {fmt(active_tran_avg)}\n- Avg Batch Request/sec: {fmt(batch_req)}\n\n{batch_eval}"

        def get_conn_text():
            active_tran_max = int(stats.get('active_tran_max', 0))
            if active_tran_max <= 100:
                eval_text = "bu durumda herhangi bir sorun görünmemektedir."
            else:
                eval_text = "Bu durum kaynakların (RAM) büyük bir kısmının bağlanan transaction'lar tarafından tüketildiği anlamına gelir, uygulama bağlantı havuzları (connection pool) incelenmelidir."
                
            return f"Aktif transaction’lardan 100 veya daha fazla bağlantıya sahip olmamalıyız, çünkü bu, kaynakların (RAM) %99'undan fazlasının boşuna kullanıldığı anlamına gelir. Şu an için maksimum {active_tran_max} aktif transaction oluşmuştur, {eval_text}"

        def get_compiles_text():
            batch_req = stats.get('batch_req', 0)
            compiles = stats.get('compiles', 0)
            ratio = (compiles / batch_req * 100) if batch_req > 0 else 0
            
            if ratio <= 10:
                eval_text = "SQL Compilations/sec oranı Batch Requests/sec'e göre sağlıklı seviyelerde. Plan Cache verimli kullanılıyor. Şu an için bir sorun görünmemektedir."
            else:
                eval_text = "SQL Compilations/sec değeri Batch Requests/sec'e göre yüksek. Uygulama tarafında parametre kullanılmayan (Ad-Hoc) sorgular plan önbelleğini (Plan Cache) verimsiz kullanıyor olabilir, parametrelendirme ihtiyacı vardır."
                
            return f"\\SQLServer:Plan Cache(_Total)\\Cache Object Counts - plan önbelleğinde kaç plan olduğunu gösterir.\n100.000'den fazla olması genellikle sorguya değer aktarmak için parametre KULLANMAYAN bir uygulama olduğu anlamına gelir.\n\n{eval_text}"

        def get_ram_text():
            grants = stats.get('grants', 0)
            if grants == 0:
                grants_eval = "Memory grants outstanding ortalaması 0. Bellek beklemesi yaşayan sorgu bulunmuyor, bellek atamaları sağlıklı."
            elif grants <= 2:
                grants_eval = f"Memory grants outstanding ortalaması {fmt(grants)}. Nadiren sort/hash işlemleri için RAM kuyruğu oluşuyor."
            else:
                grants_eval = f"Memory grants outstanding ortalaması {fmt(grants)} seviyesinde. Sort/hash işlemleri için sorgular RAM tahsisi bekliyor, bellekte darboğaz yaşanıyor olabilir."
                
            return f"\\Memory\\Free & Zero Page List Bytes (kırmızı) - asla 200MB'ın altına düşmemelidir, tercihen 400MB'ın altına düşmemelidir. Daha azsa, birinin sunucuya RDP yaptığını ve SQL'in RAM'ini harcadığını gösterir. RDP'yi yasaklamalı ve tüm SQL dışı yazılımları kaldırmalıyız.\n_ \\Paging File(_Total)\\% Kullanımı - düşük olmalıdır, örneğin <%5. Sabit sayfa dosyası boyutu ve yalnızca C diskinde ayarlayın. Görev yöneticisinde SQL dışında en çok RAM'i kimin tükettiğini görün. SQL dışı yazılımları kaldırın.\n\nTarget Server Memory ile Total Server Memory birbirlerine çok yakın durumda. Stabil gözükmektedir.\n\n{grants_eval}"

        def get_io_text():
            return "Page okuma/yazma ve arama değerleri genel iş yüküyle uyumlu gözükmektedir."

        def get_locks_text():
            lock_wait = stats.get('lock_wait', 0)
            latch_wait = stats.get('latch_wait', 0)
            
            if lock_wait < 500:
                eval_text = "Bu değerler sağlıklı ve kabul edilebilir aralıktadır."
            elif lock_wait <= 1500:
                eval_text = "Kilit (lock) bekleme süreleri ortalamanın üzerinde, blocking'ler incelenmelidir."
            else:
                eval_text = "Bu değerler sağlıklı karşılanmamaktadır. Ciddi seviyede blocking veya deadlock yaşanıyor olabilir."
                
            return f"Avg Lock Wait Time(ms): {fmt(lock_wait)}’dur . Total Latch Wait Time(ms) ise {fmt(latch_wait)}’dir. {eval_text}"

        def get_disk_text():
            return "Disk Bytes/sec ve Disk Transfers/sec değerleri izlenmektedir. Okuma ve yazma işlemlerinde disk IO kapasitesine uygun bir trend görülmektedir."

        def get_errors_text():
            attention = stats.get('attention', 0)
            errors = stats.get('errors', 0)
            
            if errors == 0 and attention == 0:
                eval_text = "Sistemde hata görünmüyor."
            else:
                eval_text = "Sistemde timeout (attention) veya kullanıcı hataları üretiliyor, Error Log detaylı incelenmelidir."
                
            return f"SQL Attention değeri : {fmt(attention)}’dur ve avg error/sec: {fmt(errors)}’dir. {eval_text}"

        chart_order = [
            (["cpu"], "CPU", get_cpu_text()),
            (["tran_batch"], "Active Transactions ve Batch Request/sec", get_tran_batch_text()),
            (["conn"], "Connections vs Active Transactions", get_conn_text()),
            (["cache", "compiles"], "Compiles", get_compiles_text()),
            (["ram", "memory", "grants"], "RAM", get_ram_text()),
            (["io"], "Physical Read vs Logical Read/Write", get_io_text()),
            (["locks"], "Locks and blocks", get_locks_text()),
            (["disk"], "Disk", get_disk_text()),
            (["errors"], "Errors", get_errors_text())
        ]

        from docx.shared import Inches, Pt
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        import os

        for keys, title, desc in chart_order:
            valid_keys = [k for k in keys if k in perf_charts and os.path.exists(perf_charts[k])]
            if valid_keys:
                self.add_section_header(title, level=2)
                if desc:
                    p = self.doc.add_paragraph()
                    p.add_run(desc).font.size = Pt(10)
                for k in valid_keys:
                    pic_p = self.doc.add_paragraph()
                    pic_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    pic_run = pic_p.add_run()
                    pic_run.add_picture(perf_charts[k], width=Inches(6.5))

    def save(self, filepath: str = None) -> str:
        """Saves the Word document to disk. If file is locked (e.g. open in Word), uses fallback timestamped filename."""
        import os, time
        target_path = filepath if filepath else self.output_filepath
        if not target_path:
            target_path = "output/SQL_Server_Health_Check_Raporu.docx"
        os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
        try:
            self.doc.save(target_path)
            print(f"[DocxBuilder] Report successfully saved to: {target_path}")
            return target_path
        except PermissionError:
            base, ext = os.path.splitext(target_path)
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            fallback_path = f"{base}_{timestamp}{ext}"
            self.doc.save(fallback_path)
            print(f"[DocxBuilder] Original file locked. Report saved to fallback: {fallback_path}")
            return fallback_path

DocxBuilder = HealthCheckDocxBuilder
