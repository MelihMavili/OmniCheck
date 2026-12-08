import customtkinter as ctk
import threading
import time
import random
import openpyxl
import re
import queue
from openpyxl.styles import Font, PatternFill
from tkinter import filedialog, messagebox
from sqlalchemy import text
from query_generator import DynamicQueryGenerator

class StressTestFrame(ctk.CTkFrame):
    def __init__(self, parent, main_app, db_explorer):
        super().__init__(parent, fg_color="#3B5998")
        
        self.main_app = main_app
        self.db_explorer = db_explorer
        
        self.query_generator = None
        self.running = False
        self.active_threads = []
        
        self.query_counter = 0
        self.tps_lock = threading.Lock()
        self.slow_queries_data = [] 
        self.is_full_monitor = False

        self.custom_queries = [] 
        self.query_mode = "Sadece Otomatik"

        self.log_queue = queue.Queue()
        self.monitor_queue = queue.Queue()

        self.setup_ui()
        self.populate_databases()
        
        self.process_queues()

    def setup_ui(self):
        # =========================================================================
        # --- 1. ÜST PANEL (DB SEÇİMİ VE ŞEMA OKUMA) ---
        # =========================================================================
        self.top_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.top_frame.pack(pady=10, padx=20, fill="x")
        
        self.btn_back_menu = ctk.CTkButton(self.top_frame, text="◀ Menü", font=("Segoe UI", 13, "bold"), fg_color="#1e2f4f", hover_color="#141f33", width=70, command=self.go_back_to_menu)
        self.btn_back_menu.grid(row=0, column=0, padx=(10, 5), pady=15)

        self.lbl_db = ctk.CTkLabel(self.top_frame, text="Veritabanı:", font=("Segoe UI", 14, "bold"))
        self.lbl_db.grid(row=0, column=1, padx=5, pady=15, sticky="w")
        
        self.combo_db = ctk.CTkComboBox(self.top_frame, values=["Yükleniyor..."], state="disabled", width=140, fg_color="#1b2845", button_color="#205081", button_hover_color="#153657", dropdown_fg_color="#1b2845")
        self.combo_db.grid(row=0, column=2, padx=5, pady=15)
        
        self.btn_load_schema = ctk.CTkButton(self.top_frame, text="Şemayı Oku", width=90, command=self.start_schema_thread)
        self.btn_load_schema.grid(row=0, column=3, padx=5, pady=15)

        self.top_frame.grid_columnconfigure(4, weight=1)

        self.ent_excel_ms = ctk.CTkEntry(
            self.top_frame, 
            width=70,
            fg_color="#1b2845", 
            text_color="white",
            border_color="#205081"
        )
        self.ent_excel_ms.insert(0, "300")
        self.ent_excel_ms.grid(row=0, column=5, padx=(10, 0), pady=15, sticky="e")

        self.btn_export = ctk.CTkButton(self.top_frame, text="📥", font=("Segoe UI", 18), fg_color="darkblue", hover_color="midnightblue", state="disabled", width=35, height=35, command=self.export_slow_queries_csv)
        self.btn_export.grid(row=0, column=6, padx=(5, 15), pady=15, sticky="e")
        
        self.btn_wait_analysis = ctk.CTkButton(self.top_frame, text="🔍 Bekleyen Sorguları İncele", width=180, fg_color="#8e44ad", hover_color="#732d91", command=self.open_wait_analysis_popup)
        self.btn_wait_analysis.grid(row=0, column=7, padx=(10, 15), pady=15, sticky="e")

        # =========================================================================
        # --- 2. YÜK TESTİ KONTROL PANELİ ---
        # =========================================================================
        self.load_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.load_frame.pack(pady=5, padx=20, fill="x")

        self.lbl_thread = ctk.CTkLabel(self.load_frame, text="Thread: 5", font=("Segoe UI", 12))
        self.lbl_thread.grid(row=0, column=0, padx=10, pady=10, sticky="w")

        self.slider_thread = ctk.CTkSlider(self.load_frame, from_=1, to=20, number_of_steps=19, width=150, command=self.update_slider_label)
        self.slider_thread.set(5) 
        self.slider_thread.grid(row=0, column=1, padx=5, pady=10)

        self.lbl_repeat = ctk.CTkLabel(self.load_frame, text="Tekrar:", font=("Segoe UI", 12))
        self.lbl_repeat.grid(row=0, column=2, padx=10, pady=10, sticky="w")

        self.ent_repeat = ctk.CTkEntry(
            self.load_frame, 
            width=60,
            fg_color="#1b2845", 
            text_color="white",
            border_color="#205081"
        )
        self.ent_repeat.insert(0, "2")
        self.ent_repeat.grid(row=0, column=3, padx=5, pady=10)

        self.chk_sniffing_var = ctk.BooleanVar(value=False)
        self.chk_sniffing = ctk.CTkCheckBox(self.load_frame, text="🧠 Plan Cache Zehirle", variable=self.chk_sniffing_var, font=("Segoe UI", 11, "bold"), text_color="orange")
        self.chk_sniffing.grid(row=0, column=4, padx=15, pady=10)
        
        self.btn_start = ctk.CTkButton(self.load_frame, text="▶ Başlat", fg_color="green", hover_color="darkgreen", width=90, state="disabled", command=self.start_load_test)
        self.btn_start.grid(row=0, column=5, padx=10, pady=10)

        self.btn_stop = ctk.CTkButton(self.load_frame, text="⏹ Durdur", fg_color="#c0392b", hover_color="#962d22", width=90, state="disabled", command=self.stop_load_test)
        self.btn_stop.grid(row=0, column=6, padx=10, pady=10)

        self.btn_custom_query = ctk.CTkButton(self.load_frame, text="📝 Özel Sorgu", fg_color="#b86b1d", hover_color="#8a4f13", width=90, command=self.open_custom_query_popup)
        self.btn_custom_query.grid(row=0, column=7, padx=10, pady=10)

        self.load_frame.grid_columnconfigure(8, weight=1)

        self.btn_list_sessions = ctk.CTkButton(self.load_frame, text="🟢", font=("Segoe UI", 16), fg_color="#283747", hover_color="#1b2631", width=35, height=35, command=self.open_active_sessions_popup)
        self.btn_list_sessions.grid(row=0, column=9, padx=15, pady=10, sticky="e")
        
        # =========================================================================
        # --- 3. ARAYÜZ FİLTRE VE EKRAN KONTROLLERİ ---
        # =========================================================================
        self.controls_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.controls_frame.pack(pady=(10, 0), padx=20, fill="x")

        self.filter_container = ctk.CTkFrame(self.controls_frame, fg_color="transparent")
        self.filter_container.pack(side="left")

        self.lbl_filter = ctk.CTkLabel(self.filter_container, text="Filtre:", font=("Segoe UI", 12, "bold"))
        self.lbl_filter.pack(side="left", padx=(0, 5))
        
        self.filter_var = ctk.StringVar(value="Tümü")
        self.combo_filter = ctk.CTkOptionMenu(
            self.filter_container, 
            values=["Tümü", "Sadece Yavaşlar", "Sadece Bloklananlar", "Sadece Hatalar"],
            variable=self.filter_var,
            command=self.on_filter_changed,
            width=160,
            fg_color="#1b2845", button_color="#205081", button_hover_color="#153657", dropdown_fg_color="#1b2845"
        )
        self.combo_filter.pack(side="left")

        self.ent_slow_threshold = ctk.CTkEntry(
            self.filter_container,
            width=70,
            fg_color="#1b2845", 
            text_color="white",
            border_color="#205081"
        )
        self.ent_slow_threshold.insert(0, "300")

        self.chk_clear_on_filter_var = ctk.BooleanVar(value=False)
        self.chk_clear_on_filter = ctk.CTkCheckBox(self.controls_frame, text="🔄 Filtrede Temizle", variable=self.chk_clear_on_filter_var, font=("Segoe UI", 11))
        self.chk_clear_on_filter.pack(side="left", padx=15)

        self.center_status_frame = ctk.CTkFrame(self.controls_frame, fg_color="transparent")
        self.center_status_frame.pack(side="left", expand=True)

        self.lbl_tps = ctk.CTkLabel(self.center_status_frame, text="⚡ TPS: 0", font=("Consolas", 16, "bold"), text_color="#00FF00")
        self.lbl_tps.pack(side="left", padx=10)

        self.lbl_blocking_status = ctk.CTkLabel(self.center_status_frame, text="🛡️ Kilitlenme: Yok", font=("Consolas", 14, "bold"), text_color="cyan")
        self.lbl_blocking_status.pack(side="left", padx=10)

        self.btn_clear_monitor = ctk.CTkButton(self.controls_frame, text="🗑️ Ekranı Temizle", fg_color="#1e2f4f", hover_color="#141f33", width=110, command=self.clear_monitor)
        self.btn_clear_monitor.pack(side="right", padx=(10, 0))

        self.btn_toggle_monitor = ctk.CTkButton(self.controls_frame, text="🔍 Tam Ekran Monitör", width=150, command=self.toggle_full_monitor)
        self.btn_toggle_monitor.pack(side="right", padx=5)
        
        # =========================================================================
        # --- 4. EKRAN BÖLÜMÜ ---
        # =========================================================================
        self.display_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.display_frame.pack(pady=10, padx=20, fill="both", expand=True)
        
        self.display_frame.grid_columnconfigure(0, weight=3)
        self.display_frame.grid_columnconfigure(1, weight=7) 
        self.display_frame.grid_rowconfigure(0, weight=1)

        self.log_box = ctk.CTkTextbox(self.display_frame, font=("Consolas", 12), fg_color="#1b2845", text_color="#dcdcdc")
        self.log_box.grid(row=0, column=0, padx=5, pady=5, sticky="nsew")
        self.log_box.configure(state="disabled")

        self.monitor_box = ctk.CTkTextbox(self.display_frame, font=("Consolas", 12), fg_color="#1b2845", text_color="#2ecc71")
        self.monitor_box.grid(row=0, column=1, padx=5, pady=5, sticky="nsew")
        self.monitor_box.configure(state="disabled")
        
        self.sys_log("🚀 Stress Test Paneline geçildi. Şemayı okutarak başlayın.")
        self.monitor_log("--- CANLI SORGU MONİTÖRÜ ---")

    def go_back_to_menu(self):
        if self.running:
            self.stop_load_test()
        self.main_app.show_main_menu()

    def populate_databases(self):
        if self.db_explorer:
            db_list = self.db_explorer.get_available_databases()
            if db_list:
                self.combo_db.configure(values=db_list, state="normal")
                self.combo_db.set(db_list[0])
                self.btn_load_schema.configure(state="normal")
                self.sys_log(f"🎯 {len(db_list)} veritabanı hazır.")

    def update_slider_label(self, value):
        self.lbl_thread.configure(text=f"Thread: {int(value)}")

    def sys_log(self, message):
        self.log_queue.put(message)

    def monitor_log(self, message):
        self.monitor_queue.put(message)

    def process_queues(self):
        sys_messages = []
        while not self.log_queue.empty():
            try:
                sys_messages.append(self.log_queue.get_nowait())
            except queue.Empty:
                break
                
        if sys_messages:
            self.log_box.configure(state="normal")
            self.log_box.insert("end", "\n".join(sys_messages) + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        mon_messages = []
        while not self.monitor_queue.empty():
            try:
                mon_messages.append(self.monitor_queue.get_nowait())
            except queue.Empty:
                break
                
        if mon_messages:
            self.monitor_box.configure(state="normal")
            self.monitor_box.insert("end", "\n".join(mon_messages) + "\n")
            
            line_count = int(self.monitor_box.index('end-1c').split('.')[0])
            if line_count > 1000:
                self.monitor_box.delete("1.0", f"{line_count - 1000}.0")
                
            self.monitor_box.see("end")
            self.monitor_box.configure(state="disabled")

        self.after(50, self.process_queues)

    def toggle_full_monitor(self):
        if not self.is_full_monitor:
            self.display_frame.grid_columnconfigure(0, weight=0)
            self.log_box.grid_remove() 
            self.btn_toggle_monitor.configure(text="🌗 Çift Ekrana Dön", fg_color="#b83b1d", hover_color="#8a2b13")
            self.is_full_monitor = True
        else:
            self.display_frame.grid_columnconfigure(0, weight=3)
            self.log_box.grid() 
            self.btn_toggle_monitor.configure(text="🔍 Tam Ekran Monitör", fg_color=["#3a7ebf", "#1f538d"], hover_color=["#325882", "#14375e"]) 
            self.is_full_monitor = False

    def clear_monitor(self):
        self.monitor_box.configure(state="normal")
        self.monitor_box.delete("1.0", "end")
        self.monitor_box.insert("end", "--- CANLI SORGU MONİTÖRÜ (Temizlendi) ---\n")
        self.monitor_box.configure(state="disabled")
        self.sys_log("🧹 Canlı sorgu monitör ekranı temizlendi.")

    def on_filter_changed(self, choice):
        if choice == "Sadece Yavaşlar":
            self.ent_slow_threshold.pack(side="left", padx=(5, 0))
        else:
            self.ent_slow_threshold.pack_forget()

        if self.chk_clear_on_filter_var.get():
            self.monitor_box.configure(state="normal")
            self.monitor_box.delete("1.0", "end")
            
            if choice == "Sadece Yavaşlar":
                self.monitor_box.insert("end", f"--- CANLI SORGU MONİTÖRÜ [Filtre: {choice} (>{self.ent_slow_threshold.get()}ms)] ---\n")
            else:
                self.monitor_box.insert("end", f"--- CANLI SORGU MONİTÖRÜ [Filtre: {choice}] ---\n")
                
            self.monitor_box.configure(state="disabled")

    def export_slow_queries_csv(self):
        if not self.slow_queries_data:
            self.sys_log("⚠️ Kaydedilecek yavaş sorgu verisi bulunamadı.")
            return

        try:
            threshold_ms = float(self.ent_excel_ms.get().strip())
        except ValueError:
            threshold_ms = 300.0

        filtered_data = [row for row in self.slow_queries_data if float(row[1]) >= threshold_ms]

        if not filtered_data:
            self.sys_log(f"⚠️ {threshold_ms} ms üzerinde kaydedilecek veri bulunamadı.")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Dosyası", "*.xlsx")],
            title="Yavaş Sorgu Raporunu Kaydet"
        )
        if not file_path: return 

        try:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = f">{int(threshold_ms)}ms Sorgular"
            
            headers = ["Zaman", "Süre (ms)", "Çağrı Tipi", "Sorgu Metni"]
            ws.append(headers)

            header_font = Font(bold=True, color="FFFFFF")
            header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
            
            for cell in ws[1]:
                cell.font = header_font
                cell.fill = header_fill

            for row in filtered_data:
                ws.append(row)

            for col in ws.columns:
                max_len = max(len(str(cell.value or '')) for cell in col)
                col_letter = openpyxl.utils.get_column_letter(col[0].column)
                ws.column_dimensions[col_letter].width = max(max_len + 3, 12)

            ws_longest = wb.create_sheet(title="En Yavaş 50 Sorgu")
            ws_longest.append(headers)
            
            for cell in ws_longest[1]:
                cell.font = header_font
                cell.fill = header_fill

            sorted_logs = sorted(self.slow_queries_data, key=lambda x: float(x[1]), reverse=True)
            for row in sorted_logs[:50]:
                ws_longest.append(row)
                
            for col in ws_longest.columns:
                max_len = max(len(str(cell.value or '')) for cell in col)
                col_letter = openpyxl.utils.get_column_letter(col[0].column)
                ws_longest.column_dimensions[col_letter].width = max(max_len + 3, 12)

            wb.save(file_path)
            self.sys_log(f"✅ Excel raporu başarıyla kaydedildi:\n   {file_path}")
        except Exception as e:
            self.sys_log(f"❌ Dosya kaydedilirken hata oluştu: {e}")

    def start_schema_thread(self):
        selected_db = self.combo_db.get()
        self.sys_log(f"\n⏳ '{selected_db}' şeması okunuyor...")
        self.btn_load_schema.configure(state="disabled")
        threading.Thread(target=self.process_schema, args=(selected_db,), daemon=True).start()

    def process_schema(self, db_name):
        if self.db_explorer.connect(database=db_name):
            schema = self.db_explorer.get_all_tables_and_columns()
            if schema:
                self.sys_log(f"✅ Şema okundu! Toplam {len(schema)} tablo.")
                self.query_generator = DynamicQueryGenerator(schema)
                self.after(0, lambda: self.btn_start.configure(state="normal"))
                self.sys_log("🚀 BEYİN AKTİF! Yük testine başlayabilirsiniz.")
        else:
            self.sys_log(f"❌ '{db_name}' veritabanına bağlanılamadı.")
        self.after(0, lambda: self.btn_load_schema.configure(state="normal"))

    def start_load_test(self):
        if not self.query_generator: return
            
        is_sniffing_active = self.chk_sniffing_var.get()
        self.query_generator.set_parameter_sniffing(is_sniffing_active)
            
        self.running = True
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.slider_thread.configure(state="disabled")
        self.ent_repeat.configure(state="disabled")
        self.chk_sniffing.configure(state="disabled")
        self.btn_export.configure(state="normal") 
        self.btn_back_menu.configure(state="disabled") 
        
        self.slow_queries_data = []
        self.query_counter = 0
        
        threading.Thread(target=self.tps_monitor_loop, daemon=True).start()
        threading.Thread(target=self.blocking_monitor_loop, daemon=True).start()
        
        thread_count = int(self.slider_thread.get())
        sniff_status = "AKTİF ⚠️" if is_sniffing_active else "PASİF"
        self.sys_log(f"\n🔥 Yük testi {thread_count} thread ile BAŞLATILDI! (Sniffing: {sniff_status})")
        self.monitor_log(f"\n[{time.strftime('%H:%M:%S')}] TEST BAŞLADI (Sniffing: {sniff_status})\n" + "-"*40)

        self.active_threads = []
        for i in range(thread_count):
            t = threading.Thread(target=self.worker_loop, args=(i,), daemon=True)
            t.start()
            self.active_threads.append(t)

    def stop_load_test(self):
        self.running = False
        self.btn_stop.configure(state="disabled")
        self.sys_log("🛑 Durdurma sinyali gönderildi, aktif işlemlerin bitmesi bekleniyor...")
        threading.Thread(target=self._wait_for_threads, daemon=True).start()

    def _wait_for_threads(self):
        for t in self.active_threads:
            t.join() 
        
        self.btn_start.configure(state="normal")
        self.slider_thread.configure(state="normal")
        self.ent_repeat.configure(state="normal")
        self.chk_sniffing.configure(state="normal")
        self.btn_back_menu.configure(state="normal")
        
        self.after(0, lambda: self.lbl_tps.configure(text="⚡ TPS: 0"))
        self.after(0, lambda: self.lbl_blocking_status.configure(text="🛡️ Kilitlenme: Yok", text_color="cyan"))
        
        self.sys_log("✅ Tüm işlemler durduruldu. Sistem stabil.")
        self.monitor_log("-" * 40 + "\nTEST DURDURULDU\n")

    def tps_monitor_loop(self):
        while self.running:
            time.sleep(1.0)
            with self.tps_lock:
                current_tps = self.query_counter
                self.query_counter = 0 
            self.after(0, lambda tps=current_tps: self.lbl_tps.configure(text=f"⚡ TPS: {tps}"))

    def blocking_monitor_loop(self):
        while self.running:
            time.sleep(2.0)
            if not self.db_explorer: continue
            
            try:
                blocks = self.db_explorer.check_for_blocking()
                current_filter = self.filter_var.get()

                if blocks:
                    block_count = len(blocks)
                    self.after(0, lambda c=block_count: self.lbl_blocking_status.configure(
                        text=f"⚠️ BLOCKED! ({c} adet)", text_color="red"
                    ))
                    
                    if current_filter in ["Tümü", "Sadece Bloklananlar"]:
                        for b in blocks:
                            blocked_sql = b["query"].replace('\n', ' ')
                            if len(blocked_sql) > 50:
                                blocked_sql = blocked_sql[:50] + "..."
                            self.monitor_log(f"🚨 [BLOCKED] SPID:{b['session_id']} -> Beklenen:{b['blocking_session_id']} ({b['wait_type']}) | {blocked_sql}")
                else:
                    self.after(0, lambda: self.lbl_blocking_status.configure(
                        text="🛡️ Kilitlenme: Yok", text_color="#00FF00"
                    ))
            except Exception:
                pass

    def worker_loop(self, worker_id):
        try:
            repeat_count = int(self.ent_repeat.get().strip())
        except ValueError:
            repeat_count = 1
        
        with self.db_explorer.engine.connect() as conn:
            while self.running:
                
                if self.query_mode == "Sadece Özel" and self.custom_queries:
                    sql = random.choice(self.custom_queries)
                elif self.query_mode == "Karma" and self.custom_queries:
                    if random.choice([True, False]):
                        sql = random.choice(self.custom_queries)
                    else:
                        sql = self.query_generator.get_random_load_query()
                else:
                    sql = self.query_generator.get_random_load_query()
                
                for iteration in range(repeat_count):
                    if not self.running: break 
                        
                    start_time = time.perf_counter()
                    current_filter = self.filter_var.get()
                    
                    slow_threshold = 300
                    if current_filter == "Sadece Yavaşlar":
                        try:
                            slow_threshold = float(self.ent_slow_threshold.get().strip())
                        except:
                            slow_threshold = 300
                    
                    try:
                        conn.execute(text(sql))
                        elapsed_ms = (time.perf_counter() - start_time) * 1000
                        
                        with self.tps_lock:
                            self.query_counter += 1
                        
                        display_sql = sql.replace('\n', ' ')
                        if len(display_sql) > 60:
                            display_sql = display_sql[:60] + "..."
                            
                        attempt_mark = f"[{iteration + 1}. Çağrı]" if iteration == 0 else f"[{iteration + 1}. Çağrı (Cache)]"
                        is_slow = elapsed_ms > slow_threshold
                        
                        if elapsed_ms >= 50:
                            timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
                            self.slow_queries_data.append([timestamp, f"{elapsed_ms:.2f}", attempt_mark, sql])

                        if current_filter == "Tümü" or (current_filter == "Sadece Yavaşlar" and is_slow):
                            if is_slow:
                                self.monitor_log(f"🐌 [{elapsed_ms:8.2f} ms] {attempt_mark} | {display_sql}")
                            else:
                                self.monitor_log(f"⚡ [{elapsed_ms:8.2f} ms] {attempt_mark} | {display_sql}")
                                
                    except Exception as e:
                        if current_filter in ["Tümü", "Sadece Hatalar"]:
                            error_msg = str(e)
                            if "HY000" in error_msg or "08S01" in error_msg:
                                self.monitor_log("🛑 [ KILL ] | Sorgu sunucu tarafından zorla sonlandırıldı.")
                            else:
                                short_error = error_msg.split('\n')[0][:50]
                                self.monitor_log(f"❌ [ HATA ] | {short_error}...")
                
                time.sleep(random.uniform(0.1, 0.4))

    # =========================================================================
    # --- ÖZEL SORGU POPUP ---
    # =========================================================================
    def open_custom_query_popup(self):
        popup = ctk.CTkToplevel(self)
        popup.title("📝 Özel Sorgu Havuzu Ekle/Düzenle")
        popup.geometry("700x500")
        popup.attributes("-topmost", True)
        popup.grab_set()
        popup.configure(fg_color="#2C4372")

        ctk.CTkLabel(popup, text="Çalışma Modunu Seçin:", font=("Segoe UI", 12, "bold"), text_color="white").pack(pady=(15, 5), padx=20, anchor="w")
        
        mode_var = ctk.StringVar(value=self.query_mode)
        
        frame_modes = ctk.CTkFrame(popup, fg_color="transparent")
        frame_modes.pack(fill="x", padx=20, pady=5)
        
        ctk.CTkRadioButton(frame_modes, text="Sadece Otomatik", variable=mode_var, value="Sadece Otomatik", text_color="white").pack(side="left", padx=(0, 15))
        ctk.CTkRadioButton(frame_modes, text="Sadece Özel", variable=mode_var, value="Sadece Özel", text_color="white").pack(side="left", padx=15)
        ctk.CTkRadioButton(frame_modes, text="Karma (İkisini de Gönder)", variable=mode_var, value="Karma", text_color="white").pack(side="left", padx=15)

        ctk.CTkLabel(popup, text="Sorgularınızı Yapıştırın (Birden fazlaysa aralarına GO yazın):", font=("Segoe UI", 12, "bold"), text_color="white").pack(pady=(15, 5), padx=20, anchor="w")
        
        txt_query = ctk.CTkTextbox(popup, font=("Consolas", 12), height=250, fg_color="#1b2845", text_color="white")
        txt_query.pack(fill="both", expand=True, padx=20, pady=5)
        
        if self.custom_queries:
            txt_query.insert("1.0", "\nGO\n".join(self.custom_queries))

        def save_and_close():
            self.query_mode = mode_var.get()
            raw_text = txt_query.get("1.0", "end").strip()
            
            parsed_queries = [q.strip() for q in re.split(r'(?im)^\s*GO\s*$', raw_text) if q.strip()]
            self.custom_queries = parsed_queries
            
            if self.query_mode in ["Sadece Özel", "Karma"] and not self.custom_queries:
                messagebox.showwarning("Uyarı", "Özel sorgu veya Karma modu seçtiniz ancak geçerli bir sorgu girmediniz!")
                return
                
            self.sys_log(f"📝 Özel Sorgu Modu Güncellendi: [{self.query_mode}] - {len(self.custom_queries)} Özel Sorgu Eklendi.")
            popup.destroy()

        ctk.CTkButton(popup, text="Kaydet ve Kapat", fg_color="#27ae60", hover_color="#1e8449", font=("Segoe UI", 13, "bold"), command=save_and_close).pack(pady=15)
        
    def open_active_sessions_popup(self):
        if not self.db_explorer: return

        popup = ctk.CTkToplevel(self)
        popup.title("🔴 Aktif Oturumlar")
        popup.geometry("900x500")
        popup.attributes("-topmost", True)
        popup.configure(fg_color="#2C4372")

        top_bar = ctk.CTkFrame(popup, fg_color="transparent")
        top_bar.pack(pady=10, padx=15, fill="x")
        
        ctk.CTkLabel(top_bar, text="Aktif Oturumlar Listesi", font=("Segoe UI", 16, "bold"), text_color="white").pack(side="left")
        
        btn_refresh = ctk.CTkButton(top_bar, text="🔄 Yenile", fg_color="#205081", hover_color="#153657", width=100, command=lambda: refresh_list())
        btn_refresh.pack(side="right")

        scroll_frame = ctk.CTkScrollableFrame(popup, fg_color="#1b2845", width=850, height=400)
        scroll_frame.pack(pady=5, padx=15, fill="both", expand=True)

        def kill_session_from_list(spid):
            self.sys_log(f"🔪 Tablodan seçilen SPID {spid} sonlandırılıyor...")
            success = self.db_explorer.kill_session(spid)
            if success:
                self.sys_log(f"✅ SPID {spid} başarıyla öldürüldü.")
                refresh_list()
            else:
                self.sys_log(f"❌ SPID {spid} sonlandırılamadı.")

        def refresh_list():
            if not popup.winfo_exists(): return
                
            for widget in scroll_frame.winfo_children(): widget.destroy()

            sessions = self.db_explorer.get_active_sessions()
            
            if not sessions:
                ctk.CTkLabel(scroll_frame, text="Şu anda sunucuda çalışan aktif kullanıcı sorgusu yok.", font=("Segoe UI", 14), text_color="#2ecc71").pack(pady=50)
            else:
                header_frame = ctk.CTkFrame(scroll_frame, fg_color="transparent")
                header_frame.pack(fill="x", pady=(0, 5))
                
                ctk.CTkLabel(header_frame, text="SPID", width=60, font=("Segoe UI", 12, "bold"), text_color="#A3B8DE").pack(side="left", padx=5)
                ctk.CTkLabel(header_frame, text="Süre (sn)", width=80, font=("Segoe UI", 12, "bold"), text_color="#A3B8DE").pack(side="left", padx=5)
                ctk.CTkLabel(header_frame, text="Durum", width=100, font=("Segoe UI", 12, "bold"), text_color="#A3B8DE").pack(side="left", padx=5)
                ctk.CTkLabel(header_frame, text="Sorgu Özeti", anchor="w", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE").pack(side="left", padx=10, fill="x", expand=True)
                ctk.CTkLabel(header_frame, text="İşlem", width=80, font=("Segoe UI", 12, "bold"), text_color="#A3B8DE").pack(side="right", padx=15)

                for s in sessions:
                    spid = s['spid']
                    row_frame = ctk.CTkFrame(scroll_frame, fg_color="#205081", corner_radius=5)
                    row_frame.pack(fill="x", pady=2, ipady=5)
                    
                    ctk.CTkLabel(row_frame, text=str(spid), width=60, font=("Consolas", 12), text_color="white").pack(side="left", padx=5)
                    
                    time_color = "#ff5252" if s['elapsed_sec'] > 5 else "white"
                    ctk.CTkLabel(row_frame, text=f"{s['elapsed_sec']} sn", width=80, text_color=time_color, font=("Consolas", 12)).pack(side="left", padx=5)
                    
                    ctk.CTkLabel(row_frame, text=s['status'], width=100, text_color="#f1c40f").pack(side="left", padx=5)
                    
                    short_query = s['query'][:80] + "..." if len(s['query']) > 80 else s['query']
                    ctk.CTkLabel(row_frame, text=short_query, anchor="w", justify="left", font=("Consolas", 11), text_color="white").pack(side="left", padx=10, fill="x", expand=True)
                    
                    btn_kill = ctk.CTkButton(
                        row_frame, text="🔪 KILL", fg_color="#900C3F", hover_color="#581845", 
                        width=70, height=24, font=("Segoe UI", 11, "bold"),
                        command=lambda current_spid=spid: kill_session_from_list(current_spid)
                    )
                    btn_kill.pack(side="right", padx=10, pady=5)

        refresh_list()
    
    def open_wait_analysis_popup(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Kuyruk Analizi ve Bekleyen Sorgular")
        popup.geometry("800x500")
        popup.attributes("-topmost", True)
        popup.configure(fg_color="#2C4372")
        
        top_bar = ctk.CTkFrame(popup, fg_color="transparent")
        top_bar.pack(pady=(15, 5), padx=20, fill="x")
        
        ctk.CTkLabel(top_bar, text="Anlık Bekleyen İşlemler", font=("Segoe UI", 20, "bold"), text_color="white").pack(side="left")
        
        btn_refresh = ctk.CTkButton(top_bar, text="🔄 Yenile", fg_color="#3a7ebf", width=100, command=lambda: refresh_wait_list())
        btn_refresh.pack(side="right")
        
        scroll_frame = ctk.CTkScrollableFrame(popup, fg_color="#1b2845", width=750, height=400)
        scroll_frame.pack(pady=10, padx=20, fill="both", expand=True)
        
        wait_insights = {
            "LCK_M_X": "Özel Kilit (Exclusive Lock) Bekleniyor. Başka bir işlem bu veriyi güncelliyor veya siliyor, bu sorgu onun bitmesini beklemek zorunda.",
            "LCK_M_S": "Paylaşımlı Kilit (Shared Lock) Bekleniyor. Başka bir işlem bu tabloyu kilitlediği için okuma yapılamıyor.",
            "PAGEIOLATCH_SH": "Disk Okuma Darboğazı. SQL Server veriyi RAM'de bulamadı, diskten okumaya çalışıyor ancak disk I/O hızı yetişemiyor.",
            "PAGEIOLATCH_EX": "Disk Yazma Darboğazı. Veri diske yazılmaya çalışılıyor ancak depolama birimi aşırı yüklü.",
            "ASYNC_NETWORK_IO": "Ağ (Network) Darboğazı. SQL Server veriyi hazırladı ancak uygulamaya (veya DR sunucusuna) gönderirken ağ yavaş kalıyor.",
            "CXPACKET": "Paralel İşlem Beklemesi. Sorgu birden fazla CPU çekirdeğine bölündü, hızlı biten çekirdekler yavaş bitenleri bekliyor (Normal bir durum olabilir)."
        }

        def refresh_wait_list():
            if not popup.winfo_exists(): return
            
            for widget in scroll_frame.winfo_children():
                widget.destroy()
                
            response = self.db_explorer.get_waiting_queries()
            
            if "error" in response:
                ctk.CTkLabel(scroll_frame, text=f"Hata: {response['error']}", text_color="#ff5252").pack(pady=20)
                return
                
            waits = response["success"]
            
            if not waits:
                ctk.CTkLabel(scroll_frame, text="✅ Şu anda sistemde bekleyen veya bloklanan hiçbir sorgu yok.", font=("Segoe UI", 14), text_color="#2ecc71").pack(pady=50)
                return

            header_frame = ctk.CTkFrame(scroll_frame, fg_color="transparent")
            header_frame.pack(fill="x", pady=5)
            ctk.CTkLabel(header_frame, text="SPID", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE", width=50).pack(side="left")
            ctk.CTkLabel(header_frame, text="Bekleme Türü", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE", width=200).pack(side="left")
            ctk.CTkLabel(header_frame, text="Süre (ms)", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE", width=80).pack(side="left")
            ctk.CTkLabel(header_frame, text="Bloklayan SPID", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE", width=100).pack(side="left")

            for wait in waits:
                row_frame = ctk.CTkFrame(scroll_frame, fg_color="#205081", corner_radius=5)
                row_frame.pack(fill="x", pady=2, ipady=5)
                
                spid = wait["session_id"]
                
                ctk.CTkLabel(row_frame, text=str(spid), text_color="white", width=50).pack(side="left")
                ctk.CTkLabel(row_frame, text=wait["wait_type"], text_color="#f1c40f", width=200).pack(side="left")
                ctk.CTkLabel(row_frame, text=str(wait["wait_time_ms"]), text_color="white", width=80).pack(side="left")
                
                blocker = wait["blocking_spid"]
                blocker_text = str(blocker) if blocker != 0 else "-"
                blocker_color = "#ff5252" if blocker != 0 else "white"
                ctk.CTkLabel(row_frame, text=blocker_text, text_color=blocker_color, width=100).pack(side="left")
                
                def show_details(w_info=wait):
                    insight = wait_insights.get(w_info["wait_type"], "Bilinmeyen bekleme türü. Sistem genel bir kaynağın serbest kalmasını bekliyor.")
                    
                    detail_popup = ctk.CTkToplevel(popup)
                    detail_popup.title(f"SPID {w_info['session_id']} Detayları")
                    detail_popup.geometry("600x400")
                    detail_popup.attributes("-topmost", True)
                    
                    detail_popup.grab_set() 
                    detail_popup.focus_force()
                    
                    detail_popup.configure(fg_color="#1b2845")
                    
                    ctk.CTkLabel(detail_popup, text="💡 Hata / Bekleme Sebebi", font=("Segoe UI", 16, "bold"), text_color="#f1c40f").pack(pady=(15, 5))
                    
                    lbl_insight = ctk.CTkLabel(detail_popup, text=insight, text_color="white", wraplength=550, justify="left")
                    lbl_insight.pack(padx=20, pady=5)
                    
                    if w_info["blocking_spid"] != 0:
                        ctk.CTkLabel(detail_popup, text=f"⚠️ DİKKAT: Bu sorgu, {w_info['blocking_spid']} numaralı SPID tarafından bloklanıyor!", text_color="#ff5252", font=("Segoe UI", 12, "bold")).pack(pady=5)
                    
                    ctk.CTkLabel(detail_popup, text="📜 Takılan Sorgu Metni", font=("Segoe UI", 16, "bold"), text_color="#2ecc71").pack(pady=(20, 5))
                    
                    txt_query = ctk.CTkTextbox(detail_popup, font=("Consolas", 12), fg_color="#2C4372", text_color="white")
                    txt_query.pack(fill="both", expand=True, padx=20, pady=(0, 20))
                    txt_query.insert("1.0", w_info["query_text"] or "Sorgu metni okunamadı.")
                    txt_query.configure(state="disabled")

                def kill_waiting_session(target_spid=spid):
                    self.sys_log(f"🔪 Kuyruk tablosundan seçilen SPID {target_spid} sonlandırılıyor...")
                    success = self.db_explorer.kill_session(target_spid)
                    if success:
                        self.sys_log(f"✅ SPID {target_spid} başarıyla öldürüldü.")
                        refresh_wait_list()
                    else:
                        self.sys_log(f"❌ SPID {target_spid} sonlandırılamadı.")

                btn_detail = ctk.CTkButton(row_frame, text="Sebep Göster", width=100, fg_color="#d35400", hover_color="#a84300", command=show_details)
                btn_detail.pack(side="right", padx=(5, 10))

                btn_kill = ctk.CTkButton(row_frame, text="🔪 KILL", width=70, font=("Segoe UI", 11, "bold"), fg_color="#900C3F", hover_color="#581845", command=kill_waiting_session)
                btn_kill.pack(side="right", padx=5)
        
        refresh_wait_list()