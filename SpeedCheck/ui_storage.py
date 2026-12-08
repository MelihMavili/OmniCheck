import customtkinter as ctk
import threading
import time
import openpyxl
from tkinter import filedialog
from storage_tester import StorageTestEngine

class StorageTestFrame(ctk.CTkFrame):
    def __init__(self, parent, main_app, db_explorer):
        super().__init__(parent, fg_color="#3B5998")
        
        self.main_app = main_app
        self.db_explorer = db_explorer
        self.storage_engine = None
        
        if self.db_explorer:
            self.storage_engine = StorageTestEngine(self.db_explorer)
            
        self.running = False
        self.active_threads = []
        self.storage_logs_data = [] 
        self.is_full_monitor = False

        self.setup_ui()
        self.refresh_button_states()

    def setup_ui(self):
        # =========================================================================
        # --- 1. ÜST PANEL (TÜM BUTONLAR VE KONTROLLER BURADA) ---
        # =========================================================================
        self.top_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.top_frame.pack(pady=10, padx=20, fill="x")
        
        self.btn_back_menu = ctk.CTkButton(self.top_frame, text="◀ Menü", font=("Segoe UI", 13, "bold"), fg_color="#1e2f4f", hover_color="#141f33", width=70, command=self.go_back_to_menu)
        self.btn_back_menu.pack(side="left", padx=15, pady=15)
        
        self.lbl_drive = ctk.CTkLabel(self.top_frame, text="Test Diski:", font=("Segoe UI", 12, "bold"), text_color="white")
        self.lbl_drive.pack(side="left", padx=(10, 5))
        
        import os
        available_drives = [f"{d}:\\" for d in "CDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{d}:\\")]
        self.combo_drive = ctk.CTkComboBox(self.top_frame, values=available_drives, width=70, command=self.on_drive_changed, fg_color="#1b2845", button_color="#205081", button_hover_color="#153657", dropdown_fg_color="#1b2845")
        
        if "C:\\" in available_drives:
            self.combo_drive.set("C:\\")
        elif available_drives:
            self.combo_drive.set(available_drives[0])
            
        self.combo_drive.pack(side="left", padx=(0, 15), pady=15)

        self.btn_storage_drop = ctk.CTkButton(self.top_frame, text="🗑️ Dosyayı Sil", width=110, fg_color="#900C3F", hover_color="#581845", command=self.drop_storage_table)
        self.btn_storage_drop.pack(side="left", padx=10, pady=15)

        self.lbl_storage_thread = ctk.CTkLabel(self.top_frame, text="Thread: 2", font=("Segoe UI", 12), text_color="white")
        self.lbl_storage_thread.pack(side="left", padx=(15, 5), pady=15)
        
        self.slider_storage_thread = ctk.CTkSlider(self.load_frame if hasattr(self, 'load_frame') else self.top_frame, from_=1, to=16, number_of_steps=15, width=120, command=self.update_storage_slider_label)
        self.slider_storage_thread.set(2)
        self.slider_storage_thread.pack(side="left", padx=5, pady=15)

        self.btn_start_storage = ctk.CTkButton(self.top_frame, text="▶ Başlat", width=90, fg_color="#27ae60", hover_color="#1e8449", command=self.start_storage_test)
        self.btn_start_storage.pack(side="left", padx=(20, 10), pady=15)

        self.btn_export = ctk.CTkButton(self.top_frame, text="📥", font=("Segoe UI", 18), fg_color="#1F4E78", hover_color="#12304f", state="disabled", width=35, height=35, command=self.export_storage_queries_excel)
        self.btn_export.pack(side="right", padx=15, pady=15)

        self.btn_clear_monitor = ctk.CTkButton(self.top_frame, text="🗑️", font=("Segoe UI", 16), fg_color="#1e2f4f", hover_color="#141f33", width=35, height=35, command=self.clear_monitor)
        self.btn_clear_monitor.pack(side="right", padx=5, pady=15)

        self.btn_toggle_monitor = ctk.CTkButton(self.top_frame, text="🔍 Tam Ekran", fg_color="#205081", hover_color="#153657", width=110, height=35, command=self.toggle_full_monitor)
        self.btn_toggle_monitor.pack(side="right", padx=10, pady=15)

        # =========================================================================
        # --- 2. EKRAN BÖLÜMÜ ---
        # =========================================================================
        self.display_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.display_frame.pack(pady=(0, 15), padx=20, fill="both", expand=True)
        
        self.display_frame.grid_columnconfigure(0, weight=3)
        self.display_frame.grid_columnconfigure(1, weight=7) 
        self.display_frame.grid_rowconfigure(0, weight=1)

        self.log_box = ctk.CTkTextbox(self.display_frame, font=("Consolas", 12), fg_color="#1b2845", text_color="#dcdcdc")
        self.log_box.grid(row=0, column=0, padx=5, pady=5, sticky="nsew")
        self.log_box.configure(state="disabled")

        self.monitor_box = ctk.CTkTextbox(self.display_frame, font=("Consolas", 12), fg_color="#1b2845", text_color="#2ecc71")
        self.monitor_box.grid(row=0, column=1, padx=5, pady=5, sticky="nsew")
        self.monitor_box.configure(state="disabled")
        
        self.sys_log("💾 DiskSpd Storage Test Paneline geçildi. Disk seçip testi başlatabilirsiniz.")
        self.monitor_log("--- CANLI DİSKSPD MONİTÖRÜ ---")

    def refresh_button_states(self):
        if not self.storage_engine: return
        self.combo_drive.configure(state="normal")
        self.btn_start_storage.configure(state="normal")
        self.slider_storage_thread.configure(state="normal")

    def on_drive_changed(self, choice):
        if self.storage_engine:
            self.storage_engine.set_drive(choice)
            self.sys_log(f"ℹ️ Hedef disk değiştirildi: [{choice}]")

    def go_back_to_menu(self):
        if self.running:
            self.stop_load_test()
        self.main_app.show_main_menu()

    def update_storage_slider_label(self, value):
        self.lbl_storage_thread.configure(text=f"Thread: {int(value)}")

    def sys_log(self, message):
        self.after(0, self._append_text, self.log_box, message)

    def monitor_log(self, message):
        self.after(0, self._append_text, self.monitor_box, message)

    def _append_text(self, textbox, message):
        textbox.configure(state="normal")
        textbox.insert("end", message + "\n")
        textbox.see("end")
        textbox.configure(state="disabled")

    def toggle_full_monitor(self):
        if not self.is_full_monitor:
            self.display_frame.grid_columnconfigure(0, weight=0)
            self.log_box.grid_remove() 
            self.btn_toggle_monitor.configure(text="🌗 Çift Ekrana Dön", fg_color="#b83b1d", hover_color="#8a2b13")
            self.is_full_monitor = True
        else:
            self.display_frame.grid_columnconfigure(0, weight=3)
            self.log_box.grid() 
            self.btn_toggle_monitor.configure(text="🔍 Tam Ekran", fg_color="#205081", hover_color="#153657") 
            self.is_full_monitor = False

    def clear_monitor(self):
        self.monitor_box.configure(state="normal")
        self.monitor_box.delete("1.0", "end")
        self.monitor_box.insert("end", "--- CANLI DİSKSPD MONİTÖRÜ (Temizlendi) ---\n")
        self.monitor_box.configure(state="disabled")
        self.sys_log("🧹 Monitör ekranı temizlendi.")

    def drop_storage_table(self):
        if not self.storage_engine: return
        self.sys_log("🧹 Seçili diskteki test dosyası temizleniyor...")
        if self.storage_engine.drop_storage_table():
            self.sys_log("✅ Test dosyası başarıyla silindi.")
        else:
            self.sys_log("❌ Dosya silinemedi veya zaten yok.")

    def start_storage_test(self):
        if not self.storage_engine: return
        
        selected_drive = self.combo_drive.get()
        self.storage_engine.set_drive(selected_drive)

        self.running = True
        self.btn_start_storage.configure(state="disabled")
        self.btn_back_menu.configure(state="disabled")
        self.slider_storage_thread.configure(state="disabled")
        self.combo_drive.configure(state="disabled")
        self.btn_export.configure(state="disabled")
        
        self.storage_logs_data = [] 
        thread_count = int(self.slider_storage_thread.get())
        
        self.sys_log(f"\n🔥 DiskSpd Benchmark Testi Başlatıldı [Disk: {selected_drive}, Thread: {thread_count}]")
        self.monitor_log(f"\n[{time.strftime('%H:%M:%S')}] DİSKSPD BENCHMARK ÇALIŞIYOR ({selected_drive})...\n" + "-"*40)

        self.active_threads = [threading.Thread(target=self.storage_worker_loop, args=(thread_count,), daemon=True)]
        self.active_threads[0].start()

    def storage_worker_loop(self, thread_count):
        timestamp = str(time.strftime('%Y-%m-%d %H:%M:%S'))
        
        try:
            result = self.storage_engine.run_diskspd_test(
                thread_count=thread_count, 
                block_size="64K", 
                duration_sec=5, 
                write_percent=50
            )
            
            if not self.running: 
                return

            if result:
                total_speed = float(result["total_mb_sec"])
                raw_out = str(result["raw_output"])
                
                log_text = f"DiskSpd Testi ({self.storage_engine.base_drive}) -> Toplam Hız: {total_speed:.2f} MB/s"
                
                self.storage_logs_data.append([timestamp, "DISKSPD BENCHMARK", f"{total_speed:.2f}", log_text, raw_out])
                
                self.monitor_log(f"📊 [SONUÇ - {self.storage_engine.base_drive}] Bant Genişliği: {total_speed:.2f} MB/s")
                self.monitor_log("-" * 40)
                for line in raw_out.splitlines():
                    if any(k in line.lower() for k in ["total", "mb/s", "iops", "bytes"]):
                        self.monitor_log(f"  {line}")
            else:
                self.monitor_log("❌ DiskSpd çıktısı okunamadı.")

        except Exception as e:
            self.monitor_log(f"❌ Hata: {str(e)}")

        self.after(0, self.stop_load_test)

    def stop_load_test(self):
        self.running = False
        threading.Thread(target=self._wait_for_threads, daemon=True).start()

    def _wait_for_threads(self):
        for t in self.active_threads:
            t.join() 
            
        self.refresh_button_states() 
        self.btn_back_menu.configure(state="normal")
        
        if self.storage_logs_data:
            self.btn_export.configure(state="normal")
        
        self.sys_log("✅ DiskSpd test süreci tamamlandı.")
        self.monitor_log("-" * 40 + "\nTEST OTOMATİK SONLANDI\n")

    def export_storage_queries_excel(self):
        if not self.storage_logs_data:
            self.sys_log("⚠️ Kaydedilecek veri bulunamadı.")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Dosyası", "*.xlsx")],
            title="DiskSpd Performans Raporunu Kaydet"
        )
        if not file_path: return 

        try:
            from openpyxl.styles import Font, PatternFill
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "Performans Özeti"

            headers = ["Test Zamanı", "Disk", "İşlem Tipi", "Bytes", "I/Os", "Hız (MiB/s)", "I/O per s", "Ort. Gecikme (AvgLat)"]
            ws.append(headers)

            header_font = Font(bold=True, color="FFFFFF")
            header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
            for cell in ws[1]:
                cell.font = header_font
                cell.fill = header_fill

            for row_data in self.storage_logs_data:
                timestamp = row_data[0]
                desc = row_data[3]
                raw_out = row_data[4]
                
                disk_name = "Belirsiz"
                if "(" in desc and ")" in desc:
                    disk_name = desc.split("(")[1].split(")")[0]

                total_lines = [line.strip() for line in raw_out.splitlines() if line.strip().startswith("total:")]
                labels = ["Genel Toplam", "Okuma", "Yazma"]
                
                for i, line in enumerate(total_lines):
                    if i < 3:
                        label = labels[i]
                        clean_line = line.replace("total:", "").strip()
                        parts = [p.strip() for p in clean_line.split("|")]
                        
                        if len(parts) >= 5:
                            bytes_val = float(parts[0]) if parts[0].replace('.', '', 1).isdigit() else parts[0]
                            ios_val = int(parts[1]) if parts[1].isdigit() else parts[1]
                            mib_val = float(parts[2]) if parts[2].replace('.', '', 1).isdigit() else parts[2]
                            iops_val = float(parts[3]) if parts[3].replace('.', '', 1).isdigit() else parts[3]
                            avglat_val = float(parts[4]) if parts[4].replace('.', '', 1).isdigit() else parts[4]
                            
                            ws.append([timestamp, disk_name, label, bytes_val, ios_val, mib_val, iops_val, avglat_val])

                ws.append([])

            for col in ws.columns:
                max_len = 0
                col_letter = col[0].column_letter
                for cell in col:
                    try:
                        if cell.value is not None and len(str(cell.value)) > max_len:
                            max_len = len(str(cell.value))
                    except:
                        pass
                ws.column_dimensions[col_letter].width = max_len + 3

            wb.save(file_path)
            self.sys_log(f"✅ Temiz Excel raporu başarıyla kaydedildi:\n   {file_path}")
        except Exception as e:
            self.sys_log(f"❌ Excel kayıt hatası: {e}")