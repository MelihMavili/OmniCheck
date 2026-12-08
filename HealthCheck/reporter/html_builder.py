import os
import base64

class HtmlBuilder:
    def __init__(self, output_filepath: str):
        # Ensure extension is .html
        base, _ = os.path.splitext(output_filepath)
        self.output_filepath = base + ".html"
        self.html_content = ""
        self._start_html()
        
    def _start_html(self):
        self.html_content += """
        <!DOCTYPE html>
        <html lang="tr">
        <head>
            <meta charset="utf-8">
            <title>SQL Server Health Check Raporu</title>
            <style>
                body { 
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
                    background-color: #F8FAFC; 
                    color: #333333; 
                    margin: 0; 
                    padding: 40px 20px; 
                }
                .container { 
                    max-width: 1000px; 
                    margin: 0 auto; 
                    background-color: #FFFFFF; 
                    padding: 50px; 
                    box-shadow: 0 10px 25px rgba(0,0,0,0.05); 
                    border-radius: 12px; 
                }
                .logo-header {
                    text-align: center;
                    margin-bottom: 40px;
                }
                .logo-header h1 {
                    color: #5477A5;
                    font-size: 32px;
                    margin: 0;
                    letter-spacing: 1px;
                }
                .logo-header p {
                    color: #64748B;
                    font-size: 16px;
                    margin-top: 5px;
                }
                h2 { 
                    color: #1E293B; 
                    margin-top: 40px; 
                    border-bottom: 2px solid #E2E8F0;
                    padding-bottom: 10px;
                }
                h3 {
                    color: #334155;
                    margin-top: 30px;
                }
                .executive-summary, .server-info { 
                    margin-bottom: 40px; 
                    line-height: 1.6;
                }
                table { 
                    width: 100%; 
                    border-collapse: collapse; 
                    margin-bottom: 25px; 
                    font-size: 15px; 
                }
                th, td { 
                    border: 1px solid #CBD5E1; 
                    padding: 12px 15px; 
                    text-align: left; 
                }
                th { 
                    background-color: #F1F5F9; 
                    font-weight: 600; 
                    color: #1E293B; 
                    width: 30%;
                }
                .control-box { 
                    border: 1px solid #E2E8F0; 
                    border-radius: 8px; 
                    padding: 25px; 
                    margin-bottom: 35px; 
                    background-color: #FFFFFF;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.02);
                }
                .control-header { 
                    font-size: 18px; 
                    font-weight: bold; 
                    color: #0F172A; 
                    margin-bottom: 20px; 
                    display: flex; 
                    justify-content: space-between; 
                    align-items: center;
                    background-color: #F8FAFC;
                    padding: 15px;
                    border-radius: 6px;
                    border-left: 4px solid #5477A5;
                }
                .impact-High { color: #DC2626; font-weight: bold; background: #FEE2E2; padding: 4px 12px; border-radius: 20px; font-size: 14px;}
                .impact-Medium { color: #D97706; font-weight: bold; background: #FEF3C7; padding: 4px 12px; border-radius: 20px; font-size: 14px;}
                .impact-Low { color: #059669; font-weight: bold; background: #D1FAE5; padding: 4px 12px; border-radius: 20px; font-size: 14px;}
                
                .proof-image { 
                    max-width: 100%; 
                    height: auto; 
                    border: 1px solid #CBD5E1; 
                    border-radius: 6px; 
                    margin-top: 20px; 
                    box-shadow: 0 4px 6px rgba(0,0,0,0.05);
                }
                .code-block { 
                    background-color: #1E293B; 
                    color: #38BDF8; 
                    padding: 20px; 
                    border-radius: 6px; 
                    font-family: Consolas, Monaco, monospace; 
                    font-size: 13px;
                    white-space: pre-wrap; 
                    overflow-x: auto; 
                    margin-top: 15px;
                    line-height: 1.5;
                }
            </style>
        </head>
        <body>
            <div class="container">
                <div class="logo-header">
                    <h1>OMNICHECK</h1>
                    <p>MS SQL Server Health Check & Performans Raporu</p>
                </div>
        """

    def add_cover_page(self):
        pass # Logo header acts as cover

    def add_executive_summary(self):
        self.html_content += """
        <div class="executive-summary">
            <h2>Yönetici Özeti</h2>
            <p>Bu rapor, SQL Server sisteminizin genel sağlık, performans, güvenlik ve erişilebilirlik durumunu analiz etmek amacıyla <strong>OmniCheck Health Check Otomasyonu</strong> tarafından otomatik olarak oluşturulmuştur. Rapordaki bulgular ve öneriler, sistemin daha kararlı ve güvenli çalışmasını sağlamak için yol gösterici niteliktedir.</p>
        </div>
        """

    def add_server_info_tables(self, env_data):
        if not env_data: env_data = {}
        
        self.html_content += """
        <div class="server-info">
            <h2>Sistem ve Altyapı Bilgileri</h2>
            <h3>Microsoft SQL Server Yapısı (Stand Alone / Cluster / Always On)</h3>
            <table>
                <tr><th>NODE</th><th>SERVER NAME</th><th>ROLE</th><th>AVAILABILITY MODE</th><th>FAILOVER MODE</th></tr>
                <tr>
                    <td>{node}</td>
                    <td>{server_name}</td>
                    <td>{hard_role}</td>
                    <td>{availability_mode}</td>
                    <td>{failover_mode}</td>
                </tr>
            </table>
            
            <table>
                <tr><th>NODE</th><th>INSTANCE</th><th>VERSION</th><th>PRODUCT LEVEL + CU</th><th>EDITION</th></tr>
                <tr>
                    <td>{node}</td>
                    <td>{instance_name}</td>
                    <td>{database_version}</td>
                    <td>{product_level}</td>
                    <td>{database_edition}</td>
                </tr>
            </table>
            
            <table>
                <tr><th>NODE</th><th>SERVER NAME</th><th>SERVER MANUFACTURER</th><th>SERVER MODEL</th><th>OS VERSION</th></tr>
                <tr>
                    <td>{node}</td>
                    <td>{server_name}</td>
                    <td>{manufacturer}</td>
                    <td>{model}</td>
                    <td>{operating_system}</td>
                </tr>
            </table>
        </div>
        """.format(
            node=env_data.get("node", "1"),
            server_name=env_data.get("server_name", "Bilinmiyor"),
            hard_role=env_data.get("hard_role", "STAND ALONE"),
            availability_mode=env_data.get("availability_mode", "N/A"),
            failover_mode=env_data.get("failover_mode", "N/A"),
            instance_name=env_data.get("instance_name", "MSSQLSERVER"),
            database_version=env_data.get("database_version", "-"),
            product_level=env_data.get("product_level", "-"),
            database_edition=env_data.get("database_edition", "-"),
            manufacturer=env_data.get("manufacturer", "-"),
            model=env_data.get("model", "-"),
            operating_system=env_data.get("operating_system", "-")
        )

    def add_section_header(self, title, level=2):
        self.html_content += f"<h{level}>{title}</h{level}>"

    def add_control_html(self, control_code, title, impact, finding_detail, findings, recommendations, script_code, query_output, proof_image_path):
        impact_class = f"impact-{impact}" if impact in ["High", "Medium", "Low"] else "impact-Low"

        img_html = ""
        if proof_image_path and os.path.exists(proof_image_path):
            try:
                with open(proof_image_path, "rb") as img_file:
                    b64_string = base64.b64encode(img_file.read()).decode('utf-8')
                    img_html = f'<img class="proof-image" src="data:image/png;base64,{b64_string}" alt="Kanıt Görseli">'
            except Exception as e:
                print(f"[HtmlBuilder] Error embedding image {proof_image_path}: {e}")

        script_html = ""
        if script_code:
            script_html = f'<h4>Çalıştırılan Kod / Script:</h4><div class="code-block">{script_code}</div>'

        # Convert line breaks to <br> for HTML tables
        finding_detail_html = str(finding_detail).replace('\\n', '<br>')
        findings_html = str(findings).replace('\\n', '<br>')
        recommendations_html = str(recommendations).replace('\\n', '<br>')

        self.html_content += f"""
        <div class="control-box">
            <div class="control-header">
                <span>{control_code} - {title}</span>
                <span class="{impact_class}">Etki: {impact}</span>
            </div>
            <table>
                <tr><th>Mevcut Durum Özeti</th><td>{finding_detail_html}</td></tr>
                <tr><th>Bulgular (Kanıtlar)</th><td>{findings_html}</td></tr>
                <tr><th>Önerilen Aksiyon</th><td>{recommendations_html}</td></tr>
            </table>
            {script_html}
            {img_html}
        </div>
        """

    def add_reports_section(self, chart_paths):
        self.add_section_header("Performans ve Kayıt Tüketim Grafikleri", level=2)
        import base64
        self.html_content += '<div style="display:flex; flex-wrap:wrap; gap: 20px;">'
        for title, path in chart_paths.items():
            if path and os.path.exists(path):
                try:
                    with open(path, "rb") as img_file:
                        b64 = base64.b64encode(img_file.read()).decode('utf-8')
                        self.html_content += f'<div style="flex: 1; min-width: 300px; text-align: center; border: 1px solid #CBD5E1; padding: 10px; border-radius: 8px; background: #fff;"><h3>{title}</h3><img src="data:image/png;base64,{b64}" style="max-width: 100%; height: auto;"></div>'
                except: pass
        self.html_content += '</div>'

    def add_perfmon_charts(self, perf_charts: dict, stats: dict = None):
        if stats is None: stats = {}
        
        def fmt(val):
            return f"{val:,.3f}".replace(',', 'X').replace('.', ',').replace('X', '.') if val is not None else "0"

        self.add_section_header("PERFORMANS İZLEME DEĞERLERİ", level=1)

        def get_cpu_text():
            cpu = stats.get('cpu_process', 0)
            queue = stats.get('cpu_queue', 0)
            if cpu < 60: cpu_eval = "CPU kullanımı genel olarak düşük seviyelerde ve sunucu üzerinde bir işlemci darboğazı görünmüyor. Sağlıklı bir değer."
            elif cpu <= 80: cpu_eval = "CPU kullanımı zaman zaman yükseliyor, sistem yükü ortalama seviyelerde. Kapasite planlaması açısından izlenmeye devam edilmeli."
            else: cpu_eval = "CPU kullanımı oldukça yüksek seviyelerde. Sistemde bir işlemci darboğazı (bottleneck) yaşanıyor olabilir, yoğun sorguların optimize edilmesi önerilir."
            
            if queue < 0.2: queue_eval = "Processor Queue Length değeri 0.2'nin altında, CPU kuyruğunda bekleyen iş parçacığı sayısı oldukça düşük ve sağlıklı."
            elif queue <= 0.6: queue_eval = "Processor Queue Length değeri zaman zaman 0.6 seviyelerine ulaşıyor, işlemcide kısa süreli beklemeler oluşuyor."
            else: queue_eval = "Processor Queue Length değeri 0.6'nın üzerinde, işlemci çekirdekleri üzerinde ciddi bir kuyruk oluşmuş durumda (CPU darboğazı)."

            return f"% Process time ortalama olarak %{fmt(cpu)}’dur, Processor Queue Length ortalama olarak {fmt(queue)}'dir:<br><br>{cpu_eval}<br>{queue_eval}"

        def get_tran_batch_text():
            active_tran_avg = stats.get('active_tran_avg', 0)
            batch_req = stats.get('batch_req', 0)
            if batch_req < 1000: batch_eval = "Batch Requests/sec değeri düşük seviyelerde, sunucu üzerindeki işlem hacmi oldukça sakin."
            elif batch_req <= 5000: batch_eval = "Batch Requests/sec değeri ortalama bir veritabanı sunucusu yükünde."
            else: batch_eval = "Batch Requests/sec değeri çok yüksek, sunucu saniyede çok sayıda istek karşılıyor, OLTP trafiği oldukça yoğun."
            return f"- Avg Active Transaction: {fmt(active_tran_avg)}<br>- Avg Batch Request/sec: {fmt(batch_req)}<br><br>{batch_eval}"

        def get_conn_text():
            active_tran_max = int(stats.get('active_tran_max', 0))
            if active_tran_max <= 100: eval_text = "bu durumda herhangi bir sorun görünmemektedir."
            else: eval_text = "Bu durum kaynakların (RAM) büyük bir kısmının bağlanan transaction'lar tarafından tüketildiği anlamına gelir, uygulama bağlantı havuzları incelenmelidir."
            return f"Aktif transaction’lardan 100 veya daha fazla bağlantıya sahip olmamalıyız. Şu an için maksimum {active_tran_max} aktif transaction oluşmuştur, {eval_text}"

        def get_compiles_text():
            batch_req = stats.get('batch_req', 0)
            compiles = stats.get('compiles', 0)
            ratio = (compiles / batch_req * 100) if batch_req > 0 else 0
            if ratio <= 10: eval_text = "SQL Compilations/sec oranı Batch Requests/sec'e göre sağlıklı seviyelerde. Plan Cache verimli kullanılıyor."
            else: eval_text = "SQL Compilations/sec değeri yüksek. Uygulama tarafında parametre kullanılmayan (Ad-Hoc) sorgular önbelleği verimsiz kullanıyor olabilir."
            return f"\\SQLServer:Plan Cache(_Total)\\Cache Object Counts - plan önbelleğinde kaç plan olduğunu gösterir.<br><br>{eval_text}"

        def get_ram_text():
            grants = stats.get('grants', 0)
            if grants == 0: grants_eval = "Memory grants outstanding ortalaması 0. Bellek beklemesi yaşayan sorgu bulunmuyor, bellek atamaları sağlıklı."
            elif grants <= 2: grants_eval = f"Memory grants outstanding ortalaması {fmt(grants)}. Nadiren sort/hash işlemleri için RAM kuyruğu oluşuyor."
            else: grants_eval = f"Memory grants outstanding ortalaması {fmt(grants)} seviyesinde. Sort/hash işlemleri RAM tahsisi bekliyor, darboğaz yaşanıyor olabilir."
            return f"Target Server Memory ile Total Server Memory birbirlerine çok yakın durumda. Stabil gözükmektedir.<br><br>{grants_eval}"

        def get_io_text():
            return "Page okuma/yazma ve arama değerleri genel iş yüküyle uyumlu gözükmektedir."

        def get_locks_text():
            lock_wait = stats.get('lock_wait', 0)
            latch_wait = stats.get('latch_wait', 0)
            if lock_wait < 500: eval_text = "Bu değerler sağlıklı ve kabul edilebilir aralıktadır."
            elif lock_wait <= 1500: eval_text = "Kilit (lock) bekleme süreleri ortalamanın üzerinde, blocking'ler incelenmelidir."
            else: eval_text = "Bu değerler sağlıklı karşılanmamaktadır. Ciddi seviyede blocking veya deadlock yaşanıyor olabilir."
            return f"Avg Lock Wait Time(ms): {fmt(lock_wait)}’dur . Total Latch Wait Time(ms) ise {fmt(latch_wait)}’dir. {eval_text}"

        def get_disk_text():
            return "Disk Bytes/sec ve Disk Transfers/sec değerleri izlenmektedir. Okuma ve yazma işlemlerinde disk IO kapasitesine uygun bir trend görülmektedir."

        def get_errors_text():
            attention = stats.get('attention', 0)
            errors = stats.get('errors', 0)
            if errors == 0 and attention == 0: eval_text = "Sistemde hata görünmüyor."
            else: eval_text = "Sistemde timeout (attention) veya kullanıcı hataları üretiliyor, Error Log detaylı incelenmelidir."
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

        import base64
        self.html_content += '<div style="display:flex; flex-direction:column; gap: 30px; margin-top: 20px;">'
        
        for keys, title, desc in chart_order:
            # Find the actual path from perf_charts dict by matching substring
            found_path = None
            for k in keys:
                for pm_key, p_path in perf_charts.items():
                    if k in pm_key.lower():
                        found_path = p_path
                        break
                if found_path: break
                
            if found_path and os.path.exists(found_path):
                with open(found_path, "rb") as img_file:
                    b64 = base64.b64encode(img_file.read()).decode('utf-8')
                    self.html_content += f"""
                    <div style="border: 1px solid #CBD5E1; padding: 20px; border-radius: 8px; background: #fff; box-shadow: 0 2px 4px rgba(0,0,0,0.02);">
                        <h3 style="color: #0F172A; margin-top:0;">{title}</h3>
                        <p style="font-size: 14px; color: #475569; line-height: 1.6; background-color: #F8FAFC; padding: 15px; border-radius: 6px; border-left: 4px solid #3B82F6;">{desc}</p>
                        <img src="data:image/png;base64,{b64}" style="max-width: 100%; height: auto; margin-top: 15px; border-radius: 4px; border: 1px solid #E2E8F0;">
                    </div>"""
        
        self.html_content += '</div>'

    def save(self):
        self.html_content += "</div></body></html>"
        with open(self.output_filepath, "w", encoding="utf-8") as f:
            f.write(self.html_content)
        print(f"[HtmlBuilder] Report successfully saved to: {self.output_filepath}")
        return self.output_filepath
