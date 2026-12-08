import customtkinter as ctk
import threading
import time
from tkinter import messagebox
from database_engine import DatabaseExplorer
from alwayson_tester import AlwaysOnEngine

class AlwaysOnTestFrame(ctk.CTkFrame):
    def __init__(self, parent, main_app, db_explorer):
        super().__init__(parent, fg_color="#3B5998")
        
        self.main_app = main_app
        self.primary_db = db_explorer
        self.dr_db = None
        self.alwayson_engine = None
        
        self.running = False
        self.active_threads = []
        
        self.test_duration_sec = 60
        self.start_time = 0
        self.metrics_history = {"log_send": [], "redo": []}
        
        self.setup_ui()
        
        self.after(500, self.show_environment_warning)

    def show_environment_warning(self):
        msg = (
            "💡 TAVSİYE:\n\n"
            "Eğer sunucu PROD (Canlı) ortam değilse, veritabanında doğal bir trafik olmayacaktır.\n\n"
            "Daha doğru sonuç almak ve AlwaysOn darboğazlarını test edebilmek için:\n"
            "Ek bir pencerede (uygulamayı ikinci kez açarak) Stress Test modülünü çalıştırın ve sunucuya yük bindirin."
        )
        messagebox.showinfo("Ortam Uyarısı", msg)

    def setup_ui(self):
        # =========================================================================
        # --- 1. ÜST PANEL (NODE BAĞLANTILARI VE SÜRE) ---
        # =========================================================================
        self.top_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.top_frame.pack(pady=10, padx=20, fill="x")
        
        self.btn_back_menu = ctk.CTkButton(self.top_frame, text="◀ Menü", font=("Segoe UI", 13, "bold"), fg_color="#1e2f4f", hover_color="#141f33", width=70, command=self.go_back_to_menu)
        self.btn_back_menu.pack(side="left", padx=15, pady=15)
        
        primary_server = self.primary_db.server if self.primary_db else "Bağlı Değil"
        self.lbl_primary = ctk.CTkLabel(self.top_frame, text=f"👑 Primary: {primary_server}", font=("Segoe UI", 13, "bold"), text_color="#2ecc71")
        self.lbl_primary.pack(side="left", padx=15)
        
        self.lbl_dr = ctk.CTkLabel(self.top_frame, text="🛡️ DR Node:", font=("Segoe UI", 12), text_color="white")
        self.lbl_dr.pack(side="left", padx=(15, 5))
        
        self.ent_dr_server = ctk.CTkEntry(self.top_frame, placeholder_text="SQL-DR", width=120, fg_color="#1b2845", text_color="white")
        self.ent_dr_server.insert(0, "SQL-DR")
        self.ent_dr_server.pack(side="left", padx=5)
        
        self.btn_dr_connect = ctk.CTkButton(self.top_frame, text="Bağlan", width=70, fg_color="#205081", hover_color="#153657", command=self.connect_to_dr)
        self.btn_dr_connect.pack(side="left", padx=5)

        self.lbl_duration = ctk.CTkLabel(self.top_frame, text="⏱ Test Süresi:", font=("Segoe UI", 12, "bold"), text_color="white")
        self.lbl_duration.pack(side="left", padx=(20, 5))
        
        self.combo_duration = ctk.CTkComboBox(self.top_frame, values=["1 Dakika", "3 Dakika", "5 Dakika"], width=100, fg_color="#1b2845", button_color="#205081", button_hover_color="#153657", dropdown_fg_color="#1b2845")
        self.combo_duration.set("1 Dakika")
        self.combo_duration.pack(side="left", padx=5)

        self.btn_start_monitor = ctk.CTkButton(self.top_frame, text="▶ Testi Başlat", width=110, fg_color="#27ae60", hover_color="#1e8449", state="disabled", command=self.start_monitor)
        self.btn_start_monitor.pack(side="right", padx=15)

        self.btn_stop_monitor = ctk.CTkButton(self.top_frame, text="⏹ Durdur/İptal", width=100, fg_color="#c0392b", hover_color="#962d22", state="disabled", command=self.stop_monitor)
        self.btn_stop_monitor.pack(side="right", padx=5)

        # =========================================================================
        # --- 2. DURUM KARTLARI (METRİKLER) ---
        # =========================================================================
        self.cards_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.cards_frame.pack(pady=5, padx=20, fill="x")
        
        self.lbl_sync_state = ctk.CTkLabel(self.cards_frame, text="Senkronizasyon: Bekleniyor...", font=("Consolas", 14, "bold"), text_color="#f1c40f")
        self.lbl_sync_state.pack(side="left", padx=20, pady=10)
        
        self.lbl_log_send = ctk.CTkLabel(self.cards_frame, text="Log Send Queue: 0 KB", font=("Consolas", 14), text_color="white")
        self.lbl_log_send.pack(side="left", padx=20, pady=10)
        
        self.lbl_redo_queue = ctk.CTkLabel(self.cards_frame, text="Redo Queue: 0 KB", font=("Consolas", 14), text_color="white")
        self.lbl_redo_queue.pack(side="left", padx=20, pady=10)
        
        self.lbl_timer = ctk.CTkLabel(self.cards_frame, text="Kalan Süre: 00:00", font=("Consolas", 14, "bold"), text_color="#00ffff")
        self.lbl_timer.pack(side="right", padx=20, pady=10)

        # =========================================================================
        # --- 3. MONİTÖR EKRANI ---
        # =========================================================================
        self.display_frame = ctk.CTkFrame(self, fg_color="#2C4372")
        self.display_frame.pack(pady=10, padx=20, fill="both", expand=True)

        self.monitor_box = ctk.CTkTextbox(self.display_frame, font=("Consolas", 12), fg_color="#1b2845", text_color="#2ecc71")
        self.monitor_box.pack(fill="both", expand=True, padx=5, pady=5)
        self.monitor_box.configure(state="disabled")
        
        self.monitor_log("🔗 AlwaysOn Availability Groups Analiz Aracına geçildi.")
        self.monitor_log("Lütfen Secondary (DR) sunucu bağlantısını gerçekleştirin.")

    def go_back_to_menu(self):
        self.stop_monitor()
        self.main_app.show_main_menu()

    def monitor_log(self, message):
        self.monitor_box.configure(state="normal")
        self.monitor_box.insert("end", message + "\n")
        self.monitor_box.see("end")
        self.monitor_box.configure(state="disabled")

    def connect_to_dr(self):
        dr_server = self.ent_dr_server.get().strip()
        if not dr_server: return
        
        self.monitor_log(f"⏳ {dr_server} sunucusuna bağlanılıyor...")
        self.btn_dr_connect.configure(state="disabled")
        threading.Thread(target=self._dr_connect_thread, args=(dr_server,), daemon=True).start()

    def _dr_connect_thread(self, server_name):
        temp_dr = DatabaseExplorer(
            server=server_name, 
            port=self.primary_db.port,
            use_windows_auth=self.primary_db.use_windows_auth,
            username=self.primary_db.username,
            password=self.primary_db.password
        )
        
        if temp_dr.connect(database="master"):
            self.dr_db = temp_dr
            self.after(0, lambda: self.monitor_log(f"✅ İkincil sunucuya ({server_name}) başarıyla bağlanıldı."))
            self.after(0, lambda: self.btn_dr_connect.configure(text="Bağlı", text_color="#2ecc71"))
            self.after(0, lambda: self.btn_start_monitor.configure(state="normal"))
        else:
            self.after(0, lambda: self.monitor_log(f"❌ {server_name} bağlantısı başarısız!"))
            self.after(0, lambda: self.btn_dr_connect.configure(state="normal"))

    def start_monitor(self):
        self.running = True
        
        duration_str = self.combo_duration.get()
        if "1" in duration_str: self.test_duration_sec = 60
        elif "3" in duration_str: self.test_duration_sec = 180
        elif "5" in duration_str: self.test_duration_sec = 300
        
        self.metrics_history = {"log_send": [], "redo": []}
        self.start_time = time.time()
        
        self.btn_start_monitor.configure(state="disabled")
        self.combo_duration.configure(state="disabled")
        self.btn_dr_connect.configure(state="disabled")
        self.btn_back_menu.configure(state="disabled")
        self.btn_stop_monitor.configure(state="normal")
        
        self.monitor_box.configure(state="normal")
        self.monitor_box.delete("1.0", "end")
        self.monitor_box.configure(state="disabled")
        
        self.monitor_log("-" * 65)
        self.monitor_log(f"🚀 {duration_str} Süreli AlwaysOn Senkronizasyon Testi Başlatıldı...")
        self.monitor_log("-" * 65)
        
        self.alwayson_engine = AlwaysOnEngine(self.primary_db)
        monitor_thread = threading.Thread(target=self.monitor_worker_loop, daemon=True)
        self.active_threads.append(monitor_thread)
        monitor_thread.start()

    def monitor_worker_loop(self):
        while self.running:
            elapsed_time = time.time() - self.start_time
            remaining_time = max(0, int(self.test_duration_sec - elapsed_time))
            
            mins, secs = divmod(remaining_time, 60)
            self.after(0, lambda m=mins, s=secs: self.lbl_timer.configure(text=f"Kalan Süre: {m:02d}:{s:02d}"))
            
            if remaining_time <= 0:
                self.after(0, self.generate_test_report)
                break
                
            result = self.alwayson_engine.get_ag_metrics()
            
            if "error" in result:
                self.after(0, lambda e=result["error"]: self.monitor_log(f"⚠️ DMV Hatası: {e}"))
                self.after(0, self.stop_monitor)
                break
                
            if "success" in result:
                for metric in result["success"]:
                    sync_state = metric['sync_state']
                    log_send = metric['log_send_kb']
                    redo_queue = metric['redo_queue_kb']
                    
                    self.metrics_history["log_send"].append(log_send)
                    self.metrics_history["redo"].append(redo_queue)
                    
                    state_color = "#2ecc71" if sync_state in ["SYNCHRONIZED", "SYNCHRONIZING"] else "#ff5252"
                    
                    self.after(0, lambda s=sync_state, c=state_color: self.lbl_sync_state.configure(text=f"Durum: {s}", text_color=c))
                    self.after(0, lambda l=log_send: self.lbl_log_send.configure(text=f"Log Send: {l} KB"))
                    self.after(0, lambda r=redo_queue: self.lbl_redo_queue.configure(text=f"Redo Queue: {r} KB"))
            
            time.sleep(2.0)
            
    def generate_test_report(self):
        self.running = False
        self.monitor_log("\n" + "=" * 65)
        self.monitor_log("📊 TEST SÜRESİ DOLDU - ANALİZ RAPORU OLUŞTURULUYOR...")
        self.monitor_log("=" * 65)
        
        log_sends = self.metrics_history["log_send"]
        redos = self.metrics_history["redo"]
        
        if not log_sends or not redos:
            self.monitor_log("❌ Yeterli veri toplanamadı.")
            self.reset_ui_states()
            return
            
        avg_log = sum(log_sends) / len(log_sends)
        max_log = max(log_sends)
        min_log = min(log_sends)
        
        avg_redo = sum(redos) / len(redos)
        max_redo = max(redos)
        min_redo = min(redos)
        
        self.monitor_log(f"📈 [Log Send Queue (Ağ İletimi)] -> Min: {min_log:.1f} KB | Max: {max_log:.1f} KB | Avg: {avg_log:.1f} KB")
        self.monitor_log(f"📉 [Redo Queue (DR Diske Yazma)] -> Min: {min_redo:.1f} KB | Max: {max_redo:.1f} KB | Avg: {avg_redo:.1f} KB")
        self.monitor_log("-" * 65)
        
        # --- AKILLI DARBOĞAZ YORUMLAMA (INSIGHTS) ---
        threshold = 500 
        
        if avg_log > threshold and avg_redo < threshold:
            insight = "💡 BULGU: Ağ (Network) bant genişliğiniz yetersiz kalıyor! Ana sunucu veriyi işliyor ancak DR sunucusuna gönderirken yolda loglar yığılıyor."
        elif avg_redo > threshold and avg_log < threshold:
            insight = "💡 BULGU: Ağ bağlantınız mükemmel, veri anında DR'a ulaşıyor. Ancak DR sunucusunun diskleri çok yavaş! Gelen veriyi diske yazamayıp kuyrukta (Redo) bekletiyor."
        elif avg_log > threshold and avg_redo > threshold:
            insight = "💡 BULGU: KRİTİK DARBOĞAZ! Hem iki sunucu arasındaki ağ hızınız yetersiz, hem de DR sunucusunun diskleri gelen yükü kaldıramıyor."
        elif max_log > 0 or max_redo > 0:
            insight = "💡 BULGU: Sistem stabil. Test sırasında ufak yığılmalar oldu ancak sistem bu veriyi hızlıca eriterek darboğaza izin vermedi."
        else:
            insight = "💡 BULGU: Mükemmel Senkronizasyon! Test boyunca kuyrukta tek bir KB bile beklemedi (Yeterli yük bindirilmemiş olabilir)."
            
        self.monitor_log(insight)
        self.monitor_log("=" * 65)
        
        self.reset_ui_states()

    def stop_monitor(self):
        self.running = False
        self.monitor_log("🛑 Test kullanıcı tarafından iptal edildi.")
        self.reset_ui_states()
        
    def reset_ui_states(self):
        self.btn_start_monitor.configure(state="normal")
        self.combo_duration.configure(state="normal")
        self.btn_dr_connect.configure(state="normal")
        self.btn_back_menu.configure(state="normal")
        self.btn_stop_monitor.configure(state="disabled")
        self.lbl_timer.configure(text="Kalan Süre: 00:00")