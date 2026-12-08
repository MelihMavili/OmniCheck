import customtkinter as ctk
import threading
import os
import sys
from database_engine import DatabaseExplorer
from ui_stress import StressTestFrame
from ui_storage import StorageTestFrame
from ui_alwayson import AlwaysOnTestFrame

# =========================================================================
# --- EXE İÇİN DİNAMİK FONT YÜKLEME ---
# =========================================================================
def get_resource_path(relative_path):
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.abspath(os.path.dirname(__file__)), relative_path)

font_path = get_resource_path("Orbitron.ttf") 

try:

    ctk.FontManager.load_font(font_path)
except Exception as e:
    print(f"Font yüklenemedi: {e}")
# =========================================================================

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class ProMasterApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SQL Performance Tester")
        self.geometry("1200x700")
        
        self.configure(fg_color="#3B5998")
        self.db_explorer = None
        
        self.last_conn_info = {
            "server": "localhost",
            "port": "1433",
            "auth_type": 1,  
            "user": "",
            "pwd": ""
        }
        
        self.container = ctk.CTkFrame(self, fg_color="transparent")
        self.container.pack(fill="both", expand=True)
        
        self.show_main_menu()

    def clear_container(self):
        """Konteyner içindeki tüm arayüz elemanlarını temizler."""
        for widget in self.container.winfo_children():
            widget.destroy()

    def show_main_menu(self):
        self.clear_container()

        if "--from-main" in sys.argv:
            btn_back_main = ctk.CTkButton(
                self.container,
                text="⬅ Ana Menü",
                width=130,
                height=34,
                font=("Segoe UI", 13, "bold"),
                fg_color="#475569",
                hover_color="#334155",
                text_color="#FFFFFF",
                command=self.destroy,
            )
            btn_back_main.place(relx=0.02, rely=0.03, anchor="nw")

        self.lbl_brand = ctk.CTkLabel(self.container, text="OMNICHECK", font=("Orbitron", 34, "bold"), text_color="#A3B8DE")
        self.lbl_brand.place(relx=0.97, rely=0.91, anchor="se")
        
        self.lbl_info = ctk.CTkLabel(self.container, text="SQL PERFORMANCE & AUDIT SUITE", font=("Segoe UI", 12, "bold"), text_color="#A3B8DE")
        self.lbl_info.place(relx=0.97, rely=0.95, anchor="se")
        
        self.lbl_crt = ctk.CTkLabel(self.container, text="Created By Melih Mavili", font=("Segoe UI", 10, "bold"), text_color="#A3B8DE")
        self.lbl_crt.place(relx=0.97, rely=0.99, anchor="se")
                
        self.container.grid_rowconfigure(0, weight=1)
        self.container.grid_rowconfigure(6, weight=1)
        self.container.grid_columnconfigure(0, weight=1)
        self.container.grid_columnconfigure(2, weight=1)

        lbl_menu_title = ctk.CTkLabel(self.container, text="SQL Server Test", font=("Segoe UI", 48, "bold"), text_color="white")
        lbl_menu_title.grid(row=1, column=1, pady=(0, 60))

        btn_kwargs = {
            "font": ("Segoe UI", 16), "height": 45, "width": 280, 
            "fg_color": "#205081", "border_width": 1, 
            "border_color": "#2C4372", "text_color": "white", 
            "hover_color": "#153657", "corner_radius": 22
        }

        self.btn_menu_connect = ctk.CTkButton(self.container, text="SQL Bağlanma", command=self.open_connection_popup, **btn_kwargs)
        self.btn_menu_connect.grid(row=2, column=1, pady=12)
        
        self.btn_menu_stress = ctk.CTkButton(self.container, text="Stress Test", state="disabled", command=self.open_stress_test, **btn_kwargs)
        self.btn_menu_stress.grid(row=3, column=1, pady=12)

        self.btn_menu_storage = ctk.CTkButton(self.container, text="Storage Test", state="disabled", command=self.open_storage_test, **btn_kwargs)
        self.btn_menu_storage.grid(row=4, column=1, pady=12)

        self.btn_menu_alwayson = ctk.CTkButton(self.container, text="AlwaysOn Test Monitor", state="disabled", command=self.open_alwayson_test, **btn_kwargs)
        self.btn_menu_alwayson.grid(row=5, column=1, pady=12)
        
        self.lbl_menu_status = ctk.CTkLabel(self.container, text="Bağlantı Bekleniyor...", font=("Segoe UI", 12), text_color="#dcdcdc")
        self.lbl_menu_status.grid(row=6, column=1, sticky="n", pady=20)
        
        if self.db_explorer:
            self.lbl_menu_status.configure(text=f"🟢 Bağlı: {self.db_explorer.server}", text_color="#2ecc71")
            self.btn_menu_connect.configure(text="SQL Bağlantısını Değiştir", text_color="#2ecc71", border_color="#2ecc71")
            self.btn_menu_stress.configure(state="normal")
            self.btn_menu_storage.configure(state="normal")
            self.btn_menu_alwayson.configure(state="normal")

    # =========================================================================
    # --- YÖNLENDİRME METOTLARI ---
    # =========================================================================
    def open_stress_test(self):
        self.clear_container()
        StressTestFrame(self.container, self, self.db_explorer).pack(fill="both", expand=True)

    def open_storage_test(self):
        self.clear_container()
        StorageTestFrame(self.container, self, self.db_explorer).pack(fill="both", expand=True)

    def open_alwayson_test(self):
        self.clear_container()
        AlwaysOnTestFrame(self.container, self, self.db_explorer).pack(fill="both", expand=True)

    # =========================================================================
    # --- BAĞLANTI POPUP VE VERİTABANI YÖNETİMİ ---
    # =========================================================================
    def open_connection_popup(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Sunucu Bağlantı Ayarları")
        popup.attributes("-topmost", True)
        popup.grab_set()
        popup.configure(fg_color="#2C4372")
        
        ctk.CTkLabel(popup, text="Sunucu Adresi:", font=("Segoe UI", 12, "bold"), text_color="white").pack(pady=(20, 0), padx=20, anchor="w")
        ent_server = ctk.CTkEntry(popup, placeholder_text="localhost", width=380, fg_color="#1b2845", text_color="white")
        ent_server.insert(0, self.last_conn_info["server"]) 
        ent_server.pack(pady=(5, 10), padx=20)
        
        ctk.CTkLabel(popup, text="Port (Boş bırakılabilir):", font=("Segoe UI", 12, "bold"), text_color="white").pack(pady=0, padx=20, anchor="w")
        ent_port = ctk.CTkEntry(popup, placeholder_text="1433", width=380, fg_color="#1b2845", text_color="white")
        ent_port.insert(0, self.last_conn_info["port"])
        ent_port.pack(pady=(5, 15), padx=20)
        
        ctk.CTkLabel(popup, text="Kimlik Doğrulama Türü:", font=("Segoe UI", 12, "bold"), text_color="white").pack(pady=0, padx=20, anchor="w")
        auth_var = ctk.IntVar(value=self.last_conn_info["auth_type"])
        
        sql_auth_frame = ctk.CTkFrame(popup, fg_color="transparent")
        
        ctk.CTkLabel(sql_auth_frame, text="Kullanıcı Adı:", font=("Segoe UI", 12), text_color="white").pack(pady=(5, 0), padx=20, anchor="w")
        ent_user = ctk.CTkEntry(sql_auth_frame, width=380, fg_color="#1b2845", text_color="white")
        ent_user.insert(0, self.last_conn_info["user"])
        ent_user.pack(pady=(5, 10), padx=20)
        
        ctk.CTkLabel(sql_auth_frame, text="Şifre:", font=("Segoe UI", 12), text_color="white").pack(pady=0, padx=20, anchor="w")
        ent_pass = ctk.CTkEntry(sql_auth_frame, width=380, show="*", fg_color="#1b2845", text_color="white")
        ent_pass.insert(0, self.last_conn_info["pwd"])
        ent_pass.pack(pady=(5, 20), padx=20)
        
        btn_connect = ctk.CTkButton(popup, text="Bağlan", font=("Segoe UI", 14, "bold"), fg_color="#27ae60", hover_color="#1e8449")
        
        def toggle_auth_fields():
            btn_connect.pack_forget() 
            
            if auth_var.get() == 1: 
                sql_auth_frame.pack_forget() 
                popup.geometry("420x350")    
            else: 
                sql_auth_frame.pack(fill="x") 
                popup.geometry("420x490")     
                
            btn_connect.pack(pady=10) 

        ctk.CTkRadioButton(popup, text="Windows Authentication", variable=auth_var, value=1, command=toggle_auth_fields, text_color="white").pack(pady=(10, 5), padx=20, anchor="w")
        ctk.CTkRadioButton(popup, text="SQL Server Authentication", variable=auth_var, value=2, command=toggle_auth_fields, text_color="white").pack(pady=5, padx=20, anchor="w")
        
        toggle_auth_fields()
        
        def on_connect_click():
            server = ent_server.get().strip()
            port = ent_port.get().strip()
            auth_type = auth_var.get()
            use_win = (auth_type == 1)
            user = ent_user.get().strip()
            pwd = ent_pass.get()
            
            if not server:
                return
            
            self.last_conn_info = {
                "server": server,
                "port": port,
                "auth_type": auth_type,
                "user": user,
                "pwd": pwd
            }
            
            self.lbl_menu_status.configure(text="⏳ Bağlanılıyor...", text_color="#f1c40f")
            self.btn_menu_connect.configure(state="disabled")
            popup.destroy() 
            threading.Thread(target=self.process_connection, args=(server, port, use_win, user, pwd), daemon=True).start()

        btn_connect.configure(command=on_connect_click)

    def process_connection(self, server, port, use_win, user, pwd):
        temp_db_explorer = DatabaseExplorer(server=server, port=port, use_windows_auth=use_win, username=user, password=pwd)
        if temp_db_explorer.connect():
            self.db_explorer = temp_db_explorer
            self.after(0, self.show_main_menu)
        else:
            self.after(0, lambda: self.lbl_menu_status.configure(text="❌ Bağlantı Başarısız", text_color="#ff5252"))
            self.after(0, lambda: self.btn_menu_connect.configure(state="normal"))

if __name__ == "__main__":
    app = ProMasterApp()
    app.mainloop()