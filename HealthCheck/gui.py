"""
CustomTkinter Desktop GUI Application for MS SQL Server Health Check Automation.
Allows testing connections (Win Auth & SQL Auth), executing checks with live progress,
and launching the resulting MS Word report with 1 click.
"""

import os
import sys
import threading
import customtkinter as ctk
from PIL import Image

from config.settings import config
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner
from collector.os_collector import OSCollector
from collector.cl_collector import CLCollector
from collector.ins_collector import INSCollector
from collector.db_collector import DBCollector
from collector.qry_collector import QRYCollector
from collector.mon_collector import MONCollector
from reporter.docx_builder import DocxBuilder
from reporter.table_formatter import add_control_table
from reporter.chart_generator import ChartGenerator
from reporter.perf_chart_generator import PerfChartGenerator
from reporter.output_image_generator import OutputImageGenerator

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class HealthCheckApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("MS SQL Server Health Check Otomasyonu")
        self.geometry("1600x900")
        self.minsize(800, 650)

        self.generated_report_path = None
        self.env_data = None # Store env_data across pages

        

        self.main_container = ctk.CTkFrame(self, fg_color="#5477A5")  # OmniCheck Blue Background
        self.main_container.pack(fill="both", expand=True)
        
        self.page1_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.page2_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")

        self._create_connection_page()
        self._create_report_page()
        
        # Show Page 1 default
        self.page1_frame.pack(fill="both", expand=True)

    def _create_connection_page(self):
        if "--from-main" in sys.argv:
            top_bar = ctk.CTkFrame(self.page1_frame, fg_color="transparent")
            top_bar.pack(fill="x", padx=20, pady=(15, 0))
            back_main_btn = ctk.CTkButton(
                top_bar,
                text="⬅ Ana Menü",
                width=130,
                height=34,
                font=ctk.CTkFont(weight="bold"),
                fg_color="#475569",
                hover_color="#334155",
                text_color="#FFFFFF",
                command=self.destroy,
            )
            back_main_btn.pack(side="left")

        # Create a centered container
        center_container = ctk.CTkFrame(self.page1_frame, fg_color="transparent")
        center_container.pack(expand=True)
        
        # Login Card (Işıklı tasarım)
        login_card = ctk.CTkFrame(
            center_container, corner_radius=15, fg_color="#FFFFFF", width=420,
            border_width=0
        )
        login_card.pack(pady=(0, 20), ipady=30)
        
        header_label = ctk.CTkLabel(
            login_card,
            text="SQL Server Health Check",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#333333"
        )
        header_label.pack(pady=(0, 20))
        
        # Server Adı
        server_lbl = ctk.CTkLabel(login_card, text="SQL Server Adı / IP:", font=ctk.CTkFont(weight="bold"), text_color="#333333")
        server_lbl.pack(anchor="w", padx=40)
        self.server_entry = ctk.CTkEntry(login_card, width=300, placeholder_text="localhost", fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.server_entry.insert(0, config.db.server if config.db.server else "localhost")
        self.server_entry.pack(pady=(0, 15), padx=40)
        
        # Veritabanı
        db_lbl = ctk.CTkLabel(login_card, text="Hedef Veritabanı:", font=ctk.CTkFont(weight="bold"), text_color="#333333")
        db_lbl.pack(anchor="w", padx=40)
        self.db_entry = ctk.CTkEntry(login_card, width=300, fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.db_entry.insert(0, config.db.database)
        self.db_entry.pack(pady=(0, 15), padx=40)
        
        # Auth Mode Radio Buttons
        self.auth_var = ctk.StringVar(value="win")
        config.db.use_windows_auth = True
        
        self.win_radio = ctk.CTkRadioButton(
            login_card, text="Windows Authentication", text_color="#333333", variable=self.auth_var, value="win", command=self._toggle_auth_fields
        )
        self.win_radio.pack(anchor="w", padx=40, pady=(5, 5))
        
        self.sql_radio = ctk.CTkRadioButton(
            login_card, text="SQL Authentication", text_color="#333333", variable=self.auth_var, value="sql", command=self._toggle_auth_fields
        )
        self.sql_radio.pack(anchor="w", padx=40, pady=(0, 5))

        # Credentials Container (SQL Auth'un tam altına küçük)
        self.cred_frame = ctk.CTkFrame(login_card, fg_color="transparent")
        
        self.user_lbl = ctk.CTkLabel(self.cred_frame, text="Kullanıcı Adı:", font=ctk.CTkFont(size=11), text_color="#333333")
        self.user_entry = ctk.CTkEntry(self.cred_frame, width=280, height=25, font=ctk.CTkFont(size=11), fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        if config.db.username:
            self.user_entry.insert(0, config.db.username)

        self.pass_lbl = ctk.CTkLabel(self.cred_frame, text="Şifre:", font=ctk.CTkFont(size=11), text_color="#333333")
        self.pass_entry = ctk.CTkEntry(self.cred_frame, width=280, height=25, font=ctk.CTkFont(size=11), show="*", fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        if config.db.password:
            self.pass_entry.insert(0, config.db.password)
            
        self.user_lbl.pack(anchor="w", padx=50)
        self.user_entry.pack(pady=(0, 10), padx=50)
        self.pass_lbl.pack(anchor="w", padx=50)
        self.pass_entry.pack(pady=(0, 15), padx=50)

        # Port Field
        self.port_frame = ctk.CTkFrame(login_card, fg_color="transparent")
        self.port_lbl = ctk.CTkLabel(self.port_frame, text="Port (Opsiyonel):", font=ctk.CTkFont(size=12, weight="bold"), text_color="#333333")
        self.port_entry = ctk.CTkEntry(self.port_frame, width=300, height=30, fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        if config.db.port:
            self.port_entry.insert(0, str(config.db.port))
            
        self.port_lbl.pack(anchor="w", padx=40)
        self.port_entry.pack(pady=(0, 10), padx=40)
        self.port_frame.pack(fill="x")

        # Status Label
        self.conn_status_lbl = ctk.CTkLabel(login_card, text="", font=ctk.CTkFont(weight="bold"))
        self.conn_status_lbl.pack(pady=(10,10))

        # Test Connection Button
        self.test_btn = ctk.CTkButton(
            login_card, text="🔌 Bağlantıyı Kur ve Test Et", fg_color="#5477A5", hover_color="#3E5C85", text_color="#FFFFFF", 
            width=300, height=40, font=ctk.CTkFont(weight="bold"), command=self._start_connection_test
        )
        self.test_btn.pack(pady=(0, 10))
        
        self._toggle_auth_fields() # Initial toggle state

        # Preliminary Info Frame (Sürekli Görünür ve Işıklı)
        self.prelim_frame = ctk.CTkFrame(
            center_container, corner_radius=10, fg_color="#FFFFFF", width=420,
            border_width=0
        )
        self.prelim_frame.pack(fill="x", pady=10)
        
        self.prelim_lbl_var = ctk.StringVar(value="📌 BAĞLANTI ÖZETİ\n\n(Henüz bağlantı kurulmadı)")
        self.prelim_lbl = ctk.CTkLabel(self.prelim_frame, textvariable=self.prelim_lbl_var, justify="left", font=ctk.CTkFont(family="Consolas", size=13), text_color="#333333")
        self.prelim_lbl.pack(padx=20, pady=15, anchor="w")
        
        self.continue_btn = ctk.CTkButton(
            self.prelim_frame, text="Devam Et ➔", font=ctk.CTkFont(weight="bold"),
            fg_color="#10B981", hover_color="#059669", text_color="#FFFFFF", width=300, height=40, command=self._go_to_page2
        )
        # Continue button is initially hidden until connection is successful
        # We will pack it dynamically when connection succeeds.


    def _create_report_page(self):
        # Header (Darker)
        header_frame = ctk.CTkFrame(self.page2_frame, corner_radius=10, fg_color="#1E293B", border_width=0)
        header_frame.pack(fill="x", padx=15, pady=10)

        header_label = ctk.CTkLabel(
            header_frame,
            text="📊 SQL Server Health Check - Adım 2: Raporlama",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#FFFFFF"
        )
        header_label.pack(pady=12)
        
        # Back button
        back_frame = ctk.CTkFrame(self.page2_frame, fg_color="transparent")
        back_frame.pack(fill="x", padx=15, pady=(0,5))
        back_btn = ctk.CTkButton(back_frame, text="⬅ Geri Dön / Bağlantıyı Değiştir", width=200, fg_color="#475569", hover_color="#334155", command=self._go_to_page1)
        back_btn.pack(side="left")

        # Long Box for Settings & Actions
        self.settings_box = ctk.CTkFrame(self.page2_frame, corner_radius=10, fg_color="#3A567A")
        self.settings_box.pack(fill="x", padx=15, pady=10)

        # Row 1 in settings_box
        row1_frame = ctk.CTkFrame(self.settings_box, fg_color="transparent")
        row1_frame.pack(fill="x", padx=15, pady=10)

        # 1. Taranacaklar Toggle Button
        self.toggle_mod_btn = ctk.CTkButton(row1_frame, text="Taranacaklar ▼", width=130, fg_color="#2C3E50", hover_color="#1A252F", text_color="#FFFFFF", command=self._toggle_modules)
        self.toggle_mod_btn.pack(side="left", padx=(0, 15))

        # 2. Perfmon Frame
        perf_frame = ctk.CTkFrame(row1_frame, fg_color="transparent")
        perf_frame.pack(side="left", padx=10)
        
        perf_lbl = ctk.CTkLabel(perf_frame, text="Perfmon Dizini:", font=ctk.CTkFont(weight="bold"), text_color="#FFFFFF")
        perf_lbl.pack(side="left", padx=5)

        self.perf_entry = ctk.CTkEntry(perf_frame, width=150, fg_color="#F1F5F9", text_color="#333333")
        self.perf_entry.insert(0, "C:\\PerfLogs\\Admin\\")
        self.perf_entry.pack(side="left", padx=5)

        self.perf_btn = ctk.CTkButton(perf_frame, text="Gözat", width=60, fg_color="#2C3E50", hover_color="#1A252F", text_color="#FFFFFF", command=self._browse_perf_logs)
        self.perf_btn.pack(side="left", padx=5)

        days_lbl = ctk.CTkLabel(perf_frame, text="Gün:", font=ctk.CTkFont(weight="bold"), text_color="#FFFFFF")
        days_lbl.pack(side="left", padx=(10, 5))

        self.perf_days_entry = ctk.CTkEntry(perf_frame, width=40, fg_color="#F1F5F9", text_color="#333333")
        self.perf_days_entry.insert(0, "10")
        self.perf_days_entry.pack(side="left", padx=5)

        # 3. Action Buttons (Right Aligned)
        self.open_doc_btn = ctk.CTkButton(
            row1_frame, text="📄 Raporu Aç", width=120, height=35,
            font=ctk.CTkFont(weight="bold"), fg_color="#6B7280", hover_color="#4B5563",
            text_color="#FFFFFF", state="disabled", command=self._open_report_file
        )
        self.open_doc_btn.pack(side="right", padx=(10, 0))

        self.run_btn = ctk.CTkButton(
            row1_frame, text="🚀 Taramayı Başlat", width=150, height=35,
            font=ctk.CTkFont(weight="bold"), fg_color="#10B981", hover_color="#059669",
            text_color="#FFFFFF", command=self._start_health_check_thread
        )
        self.run_btn.pack(side="right")

        # Row 2 in settings_box (Collapsible Checkboxes)
        self.modules_dropdown = ctk.CTkFrame(self.settings_box, fg_color="#2C3E50", corner_radius=8)
        
        self.chk_os = ctk.BooleanVar(value=True)
        self.chk_cl = ctk.BooleanVar(value=True)
        self.chk_ins = ctk.BooleanVar(value=True)
        self.chk_db = ctk.BooleanVar(value=True)
        self.chk_qry = ctk.BooleanVar(value=True)
        self.chk_mon = ctk.BooleanVar(value=True)
        
        for text, var in [("OS", self.chk_os), ("Cluster", self.chk_cl), ("Instance", self.chk_ins), ("Database", self.chk_db), ("Query", self.chk_qry), ("Monitor", self.chk_mon)]:
            ctk.CTkCheckBox(self.modules_dropdown, text=text, variable=var, text_color="#FFFFFF").pack(anchor="w", padx=15, pady=5)
            
        self.modules_visible = False

        # Progress Bar & Live Status
        self.progress_frame = ctk.CTkFrame(self.page2_frame, fg_color="transparent")
        self.progress_frame.pack(fill="x", padx=15, pady=5)

        self.status_lbl = ctk.CTkLabel(self.progress_frame, text="Hazır", font=ctk.CTkFont(size=12), text_color="#FFFFFF")
        self.status_lbl.pack(anchor="w")

        self.progressbar = ctk.CTkProgressBar(self.progress_frame)
        self.progressbar.set(0)
        self.progressbar.pack(fill="x", pady=4)

        # Live Console Output Log Box (Darker)
        console_frame = ctk.CTkFrame(self.page2_frame, corner_radius=10, fg_color="#1E293B", border_width=0)
        console_frame.pack(fill="both", expand=True, padx=15, pady=(5, 15))

        console_lbl = ctk.CTkLabel(console_frame, text="Canlı İşlem Log Konsolu:", font=ctk.CTkFont(weight="bold"), text_color="#FFFFFF")
        console_lbl.pack(anchor="w", padx=10, pady=(5, 0))

        self.log_textbox = ctk.CTkTextbox(console_frame, font=ctk.CTkFont(family="Consolas", size=11), fg_color="#0F172A", text_color="#00FF00")
        self.log_textbox.pack(fill="both", expand=True, padx=10, pady=10)

    def _toggle_modules(self):
        if self.modules_visible:
            self.modules_dropdown.pack_forget()
            self.toggle_mod_btn.configure(text="Taranacaklar ▼")
            self.modules_visible = False
        else:
            # Insert the dropdown frame inside settings_box below row1
            self.modules_dropdown.pack(fill="x", padx=15, pady=(0, 10))
            self.toggle_mod_btn.configure(text="Taranacaklar ▲")
            self.modules_visible = True

    def _toggle_auth_fields(self):
        is_sql = (self.auth_var.get() == "sql")
        if is_sql:
            self.cred_frame.pack(fill="x", pady=(0, 10), before=self.port_frame)
        else:
            self.cred_frame.pack_forget()

    def _go_to_page2(self):
        self.page1_frame.pack_forget()
        self.page2_frame.pack(fill="both", expand=True)
        
    def _go_to_page1(self):
        self.page2_frame.pack_forget()
        self.page1_frame.pack(fill="both", expand=True)

    def _browse_perf_logs(self):
        folder_path = ctk.filedialog.askdirectory(title="Perfmon Log Klasörünü Seçin")
        if folder_path:
            self.perf_entry.delete(0, "end")
            self.perf_entry.insert(0, folder_path)

    def log(self, message: str):
        self.log_textbox.insert("end", message + "\n")
        self.log_textbox.see("end")

    def _update_config_from_ui(self):
        config.db.server = self.server_entry.get().strip()
        config.db.database = self.db_entry.get().strip()
        config.db.use_windows_auth = (self.auth_var.get() == "win")
        config.db.username = self.user_entry.get().strip()
        config.db.password = self.pass_entry.get().strip()
        port_val = self.port_entry.get().strip()
        if port_val.isdigit():
            config.db.port = int(port_val)
        else:
            config.db.port = None

    def _fetch_preliminary_info(self, db_exec, ps_runner):
        env_data = {}
        try:
            srv = db_exec.execute_query("SELECT @@SERVERNAME AS s")
            env_data["server_name"] = srv[0]['s'] if srv else "Unknown"
        except Exception:
            env_data["server_name"] = "Unknown"
            
        try:
            ins = db_exec.execute_query("SELECT @@SERVICENAME AS s")
            env_data["instance_name"] = ins[0]['s'] if ins else "MSSQLSERVER"
        except Exception:
            env_data["instance_name"] = "MSSQLSERVER"
            
        try:
            ver = db_exec.execute_query("SELECT SERVERPROPERTY('ProductVersion') AS v, SERVERPROPERTY('ProductLevel') AS pl, SERVERPROPERTY('ProductUpdateLevel') AS pu, SERVERPROPERTY('Edition') AS e")
            if ver:
                v = ver[0].get('v')
                pl = ver[0].get('pl')
                pu = ver[0].get('pu')
                e = ver[0].get('e')
                env_data["database_version"] = str(v) if v else "Unknown"
                env_data["product_level"] = f"{pl} {pu}" if pu else str(pl)
                env_data["database_edition"] = str(e) if e else "Unknown"
            else:
                env_data["database_version"] = "Unknown"
                env_data["product_level"] = "Unknown"
                env_data["database_edition"] = "Unknown"
        except Exception:
            env_data["database_version"] = "Unknown"
            env_data["product_level"] = "Unknown"
            env_data["database_edition"] = "Unknown"
            
        try:
            mfg = ps_runner.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Manufacturer").strip()
            env_data["manufacturer"] = mfg if mfg else "Unknown"
        except Exception:
            env_data["manufacturer"] = "Unknown"
            
        try:
            mod = ps_runner.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Model").strip()
            env_data["model"] = mod if mod else "Unknown"
        except Exception:
            env_data["model"] = "Unknown"
            
        try:
            os_ver = ps_runner.run_powershell_script("(Get-CimInstance Win32_OperatingSystem).Caption").strip()
            env_data["operating_system"] = os_ver if os_ver else "Unknown"
        except Exception:
            env_data["operating_system"] = "Unknown"

        env_data["node"] = "1"
        env_data["hard_role"] = "STAND ALONE"
        env_data["availability_mode"] = "N/A"
        env_data["failover_mode"] = "N/A"
        return env_data

    def _start_connection_test(self):
        self._update_config_from_ui()
        self.test_btn.configure(state="disabled", text="Bağlantı Kuruluyor ve Bilgiler Çekiliyor...")
        self.conn_status_lbl.configure(text="İşlem Sürüyor...", text_color="#F59E0B")
        self.prelim_lbl_var.set("Bilgiler Çekiliyor...")
        self.continue_btn.pack_forget()
        self.update_idletasks()
        
        t = threading.Thread(target=self._run_connection_test_worker, daemon=True)
        t.start()
        
    def _typewriter_effect(self, text, index=0):
        if index <= len(text):
            self.prelim_lbl_var.set(text[:index])
            # Call itself again after 15ms for typing effect
            self.after(15, self._typewriter_effect, text, index + 1)
        else:
            # Typing finished, show continue button
            self.continue_btn.pack(pady=(0,20))

    def _run_connection_test_worker(self):
        try:
            db_exec = DBExecutor(config.db)
            success, msg = db_exec.test_connection()
            if success:
                self.conn_status_lbl.configure(text="✅ Bağlantı Başarılı!", text_color="#10B981")
                ps_runner = PSRunner(diskspd_path=config.diskspd_path)
                self.env_data = self._fetch_preliminary_info(db_exec, ps_runner)
                
                raw_mfg = self.env_data.get('manufacturer', '').strip()
                clean_model = self.env_data.get('model', '').strip()
                hw_str = f"{raw_mfg} {clean_model}".strip() if raw_mfg else clean_model

                auth_user = config.db.username if not config.db.use_windows_auth else "Windows Login"
                info_text = (
                    "📌 BAĞLANTI ÖZETİ\n\n"
                    f"🖥️ Bilgisayar : {self.env_data.get('operating_system', '')}\n"
                    f"⚙️ Donanım    : {hw_str}\n\n"
                    f"🗄️ Sunucu     : {config.db.server}\n"
                    f"🗃️ Veritabanı : {config.db.database if config.db.database else 'Varsayılan (master)'}\n"
                    f"👤 Kullanıcı  : {auth_user}\n"
                )
                # Hide continue button during typing
                self.continue_btn.pack_forget()
                # Start typing effect in main thread
                self.after(0, self._typewriter_effect, info_text, 0)
            else:
                self.conn_status_lbl.configure(text="❌ Bağlantı Başarısız! Ayarlarınızı kontrol edin.", text_color="#EF4444")
        except Exception as e:
            self.conn_status_lbl.configure(text=f"❌ Hata: {e}", text_color="#EF4444")
        finally:
            self.test_btn.configure(state="normal", text="🔌 Bağlantıyı Kur ve Test Et")


    def _start_health_check_thread(self):
        self.run_btn.configure(state="disabled")
        self.open_doc_btn.configure(state="disabled", fg_color="#6B7280")
        self.progressbar.set(0.05)
        self.status_lbl.configure(text="Tarama Başlatılıyor...", text_color="#3B82F6")

        t = threading.Thread(target=self._run_health_check_worker, daemon=True)
        t.start()

    def _run_health_check_worker(self):
        try:
            self._update_config_from_ui()
            self.log("=" * 50)
            self.log("HEALTH CHECK OTOMASYON TARAMASI BAŞLATILDI")
            self.log(f"Hedef Sunucu : {config.db.server}")
            self.log(f"Kimlik Doğrulama: {'Windows Auth' if config.db.use_windows_auth else 'SQL Auth'}")
            self.log("=" * 50)

            # 1. Init DB & PS Runner
            self.log("[1/5] Veritabanı ve PowerShell Bağlantıları Hazırlanıyor...")
            db_exec = DBExecutor(config.db)
            ps_runner = PSRunner(diskspd_path=config.diskspd_path)
            img_gen = OutputImageGenerator(output_dir=os.path.join(config.output_dir, "proof_images"))

            self.progressbar.set(0.15)

            # Use the already fetched env_data, or refetch if missing
            if not self.env_data:
                self.env_data = self._fetch_preliminary_info(db_exec, ps_runner)

            # 2. Init Html Builder
            self.log("[2/5] HTML (Web) Rapor Motoru Başlatılıyor...")
            from reporter.html_builder import HtmlBuilder
            docx_builder = HtmlBuilder(output_filepath=config.output_report_file)
            docx_builder.add_cover_page()
            docx_builder.add_executive_summary()
            docx_builder.add_server_info_tables(env_data=self.env_data)

            self.progressbar.set(0.30)

            def process_check(check):
                q_out = check.get("query_output", "")
                raw_d = check.get("raw_data", None)
                
                if not q_out and not raw_d:
                    q_out = "Result\n(No data returned by query)"
                elif isinstance(q_out, str) and q_out and "\n" not in q_out and "|" not in q_out and ":" not in q_out:
                    q_out = f"Message\n{q_out}"
                
                img_path = img_gen.generate_proof_image(check["control_code"], q_out, check.get("script_code"), raw_data=raw_d)
                docx_builder.add_control_html(
                    control_code=check["control_code"],
                    title=check["title"],
                    impact=check["impact"],
                    finding_detail=check["finding_detail"],
                    findings=check["findings"],
                    recommendations=check["recommendations"],
                    script_code=check.get("script_code"),
                    query_output=check.get("query_output"),
                    proof_image_path=img_path
                )

            # 3. OS Checks
            if self.chk_os.get():
                self.log("[3/5] 1. İşletim Sistemi (OS) Kontrolleri Toplanıyor...")
                docx_builder.add_section_header("1. İşletim Sistemi ve Donanım Kontrolleri (OS)", level=2)
                os_col = OSCollector(db_exec, ps_runner)
                for check in os_col.collect_all_os_checks():
                    self.log(f"  - Kontrol İşleniyor: {check['control_code']}. {check['title']}")
                    process_check(check)
            else:
                self.log("[3/5] OS Kontrolleri Atlandı.")

            self.progressbar.set(0.40)

            # 4. Cluster Checks
            if self.chk_cl.get():
                self.log("[4/5] 2. Cluster / HA / DR Kontrolleri Toplanıyor...")
                docx_builder.add_section_header("2. Cluster / Yüksek Erişilebilirlik / Felaket Kurtarma Seviyesi Kontrolleri (CL)", level=2)
                cl_col = CLCollector(db_exec)
                for check in cl_col.collect_all_cl_checks():
                    process_check(check)
            else:
                self.log("[4/5] Cluster Kontrolleri Atlandı.")

            self.progressbar.set(0.50)

            # 5. Instance Checks
            if self.chk_ins.get():
                self.log("[5/5] 3. Instance Seviyesi Kontroller Toplanıyor...")
                docx_builder.add_section_header("3. Instance Seviyesi Kontrolleri (INS)", level=2)
                ins_col = INSCollector(db_exec)
                for check in ins_col.collect_all_ins_checks():
                    self.log(f"  - Kontrol İşleniyor: {check['control_code']}. {check['title']}")
                    process_check(check)
            else:
                self.log("[5/5] Instance Kontrolleri Atlandı.")

            self.progressbar.set(0.70)

            # 6. DB Checks
            if self.chk_db.get():
                self.log("[+] 4. Veritabanı (DB) Seviyesi Kontroller Toplanıyor...")
                docx_builder.add_section_header("4. Veritabanı Seviyesi Kontrolleri (DB)", level=2)
                db_col = DBCollector(db_exec)
                for check in db_col.collect_all_db_checks():
                    process_check(check)
            else:
                self.log("[+] DB Kontrolleri Atlandı.")
                
            self.progressbar.set(0.85)

            # 7. QRY Checks
            if self.chk_qry.get():
                self.log("[+] 5. Sorgu ve Uygulama Seviyesi Kontroller Toplanıyor...")
                docx_builder.add_section_header("5. Sorgu ve Uygulama Seviyesi Kontrolleri (QRY)", level=2)
                qry_col = QRYCollector(db_exec)
                for check in qry_col.collect_all_qry_checks():
                    process_check(check)
            else:
                self.log("[+] Sorgu Kontrolleri Atlandı.")

            self.progressbar.set(0.95)

            # 8. MON Checks
            if self.chk_mon.get():
                self.log("[+] 6. İzleme ve Kapasite Kontrolleri Toplanıyor...")
                docx_builder.add_section_header("6. İzleme ve Kapasite Planlama Seviyesi Kontrolleri (MON)", level=2)
                mon_col = MONCollector(db_exec, ps_runner)
                for check in mon_col.collect_all_mon_checks():
                    process_check(check)
            else:
                self.log("[+] İzleme Kontrolleri Atlandı.")

            # 6. Render Charts & Save Document
            self.log("[5/5] Grafikler Çiziliyor ve Word Raporu Üretiliyor...")
            self.progressbar.set(0.9)
            chart_gen = ChartGenerator(output_dir=os.path.join(config.output_dir, "charts"))

            real_db_sizes = []
            try:
                real_db_sizes = db_exec.execute_query("""
                    SELECT DB_NAME(database_id) AS name, CAST(SUM(size*8.0/1024) AS DECIMAL(18,2)) AS size_mb 
                    FROM sys.master_files GROUP BY database_id ORDER BY size_mb DESC
                """)
            except Exception as e:
                self.log(f"DB boyutları sorgulanırken hata: {e}")

            real_db_memory = []
            try:
                real_db_memory = db_exec.execute_query("""
                    SELECT ISNULL(DB_NAME(database_id), 'System/Other') AS name, 
                           CAST(COUNT(*) * 8.0 / 1024 AS DECIMAL(18,2)) AS pct
                    FROM sys.dm_os_buffer_descriptors
                    WHERE database_id > 0
                    GROUP BY database_id
                    ORDER BY pct DESC
                """)
            except Exception as e:
                self.log(f"DB bellek kullanımı sorgulanırken hata: {e}")

            real_disk_info = []
            try:
                import json
                raw_disks = ps_runner.run_powershell_script("Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, VolumeName, Size, FreeSpace | ConvertTo-Json")
                if raw_disks and (raw_disks.strip().startswith("[") or raw_disks.strip().startswith("{")):
                    disk_list = json.loads(raw_disks)
                    if isinstance(disk_list, dict):
                        disk_list = [disk_list]
                    for d in disk_list:
                        dev = d.get("DeviceID", "C:")
                        vol = d.get("VolumeName", "")
                        tot = d.get("Size", 0) / (1024**3)
                        free = d.get("FreeSpace", 0) / (1024**3)
                        used = max(0, tot - free)
                        label = f"{dev} ({vol})" if vol else f"{dev}"
                        real_disk_info.append({"label": label, "used_gb": round(used, 1), "free_gb": round(free, 1)})
            except Exception as e:
                self.log(f"Disk bilgisi sorgulanırken hata: {e}")

            chart_paths = {
                "db_sizes": chart_gen.generate_db_sizes_chart(real_db_sizes),
                "disk_usage": chart_gen.generate_disk_usage_chart(real_disk_info),
                "cpu_usage": chart_gen.generate_cpu_usage_chart(real_db_memory)
            }
            docx_builder.add_reports_section(chart_paths)

            # 6.5 Perfmon Charts
            perf_dir = self.perf_entry.get().strip()
            perf_days_str = self.perf_days_entry.get().strip()
            perf_days = int(perf_days_str) if perf_days_str.isdigit() else 10

            if perf_dir and os.path.exists(perf_dir):
                self.log(f"[+] Perfmon logları (son {perf_days} gün) işleniyor ve trend grafikleri çiziliyor...")
                try:
                    perf_gen = PerfChartGenerator(perf_dir, days=perf_days)
                    perf_charts, perf_stats = perf_gen.generate_all_charts(os.path.join(config.output_dir, "perf_charts"))
                    if perf_charts:
                        docx_builder.add_perfmon_charts(perf_charts, perf_stats)
                    else:
                        self.log("[!] Belirtilen dizinde geçerli Perfmon CSV bulunamadı.")
                except Exception as e:
                    self.log(f"Perfmon grafikleri oluşturulurken hata: {e}")

            final_report = docx_builder.save()
            self.generated_report_path = final_report

            self.progressbar.set(1.0)
            self.status_lbl.configure(text="Raporlama Tamamlandı!", text_color="#10B981")
            self.log("=" * 50)
            self.log(f"🎉 TEBRİKLER! Rapor Başarıyla Üretildi:\n{final_report}")
            self.log("=" * 50)

            # Enable Open Report Button
            self.open_doc_btn.configure(state="normal", fg_color="#10B981", hover_color="#059669", text_color="#FFFFFF")

        except Exception as e:
            self.status_lbl.configure(text="İşlem Sırasında Hata Oluştu!", text_color="#EF4444")
            self.log(f"❌ KRİTİK HATA: {e}")
        finally:
            self.run_btn.configure(state="normal")

    def _open_report_file(self):
        if self.generated_report_path and os.path.exists(self.generated_report_path):
            self.log(f"Rapor dosyası açılıyor: {self.generated_report_path}")
            os.startfile(self.generated_report_path)
        else:
            self.log("❌ Rapor dosyası bulunamadı!")

if __name__ == "__main__":
    app = HealthCheckApp()
    app.mainloop()
