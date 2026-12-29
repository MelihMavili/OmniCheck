"""
MS SQL Server Kontrol Merkezi (v3 Main Launcher).
Health Check ve Security Check modüllerine geçiş sağlayan ana ekran.
"""

import os
import sys
import subprocess
import threading
import customtkinter as ctk

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class MainLauncherApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("OmniCheck — MS SQL Server, Windows & Ağ Kontrol Merkezi")
        self.geometry("900x690")
        self.minsize(820, 620)

        self.app_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self._active_process = None

        self.main_container = ctk.CTkFrame(self, fg_color="#5477A5", corner_radius=0)
        self.main_container.pack(fill="both", expand=True)

        self._build_ui()

    def _build_ui(self):
        center_container = ctk.CTkFrame(self.main_container, fg_color="transparent")
        center_container.pack(expand=True, padx=30, pady=30)

        # Ana beyaz kart (HealthCheck ile aynı tema)
        card = ctk.CTkFrame(
            center_container,
            corner_radius=15,
            fg_color="#FFFFFF",
            border_width=0,
        )
        card.pack(ipadx=30, ipady=25)

        header_label = ctk.CTkLabel(
            card,
            text="OmniCheck",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color="#1E293B",
        )
        header_label.pack(pady=(10, 4))

        subtitle_label = ctk.CTkLabel(
            card,
            text="SQL Server, Windows, WAF & Ağ Güvenliği Tam Kapsamlı Denetim Merkezi — Bir modül seçin",
            font=ctk.CTkFont(size=13),
            text_color="#64748B",
        )
        subtitle_label.pack(pady=(0, 20))

        # Modül kartları (simetrik 2x2 grid)
        cards_grid = ctk.CTkFrame(card, fg_color="transparent")
        cards_grid.pack(padx=20, pady=(0, 6))

        self._create_module_card(
            parent=cards_grid,
            title="🩺 Health Check",
            description=(
                "SQL Server performans, yapılandırma,\n"
                "kaynak kullanımı ve sağlık kontrollerini\n"
                "çalıştırın ve rapor oluşturun."
            ),
            button_text="Health Check'i Aç ➔",
            button_color="#5477A5",
            button_hover="#3E5C85",
            command=lambda: self._launch_module("HealthCheck", "gui.py"),
        ).grid(row=0, column=0, padx=12, pady=10)

        self._create_module_card(
            parent=cards_grid,
            title="🛡️ Security Check",
            description=(
                "SQL Server, Windows CIS ve Çoklu WAF\n"
                "güvenlik, bypass, sıkılaştırma ve Jenkins\n"
                "denetimlerini çalıştırıp raporlayın."
            ),
            button_text="Security Check'i Aç ➔",
            button_color="#1E293B",
            button_hover="#334155",
            command=lambda: self._launch_module("SecurityCheck", "gui.py"),
        ).grid(row=0, column=1, padx=12, pady=10)

        self._create_module_card(
            parent=cards_grid,
            title="⚡ Speed Check",
            description=(
                "SQL Server stres, disk I/O (Storage)\n"
                "ve AlwaysOn performans testlerini\n"
                "çalıştırın ve ölçümleyin."
            ),
            button_text="Speed Check'i Aç ➔",
            button_color="#205081",
            button_hover="#153657",
            command=lambda: self._launch_module("SpeedCheck", "main.py"),
        ).grid(row=1, column=0, padx=12, pady=10)

        self._create_module_card(
            parent=cards_grid,
            title="🌐 Net Check",
            description=(
                "Yerel ağ cihaz/port keşfi, TLS denetimi,\n"
                "Drift & ARP Spoofing takibi ve Canary\n"
                "tuzak port alarmlarını yönetin."
            ),
            button_text="Net Check'i Aç ➔",
            button_color="#0F766E",
            button_hover="#115E59",
            command=lambda: self._launch_module("NetCheck", "gui.py"),
        ).grid(row=1, column=1, padx=12, pady=10)

        # Durum bilgisi
        self.status_lbl = ctk.CTkLabel(
            card,
            text="",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#475569",
        )
        self.status_lbl.pack(pady=(14, 0))

    def _create_module_card(
        self,
        parent,
        title: str,
        description: str,
        button_text: str,
        button_color: str,
        button_hover: str,
        command,
    ):
        box = ctk.CTkFrame(
            parent,
            width=330,
            height=205,
            corner_radius=12,
            fg_color="#F8FAFC",
            border_width=1,
            border_color="#CBD5E1",
        )
        box.pack_propagate(False)

        title_lbl = ctk.CTkLabel(
            box,
            text=title,
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#1E293B",
        )
        title_lbl.pack(pady=(22, 10))

        desc_lbl = ctk.CTkLabel(
            box,
            text=description,
            font=ctk.CTkFont(size=12),
            text_color="#475569",
            justify="center",
        )
        desc_lbl.pack(padx=16, pady=(0, 20))

        action_btn = ctk.CTkButton(
            box,
            text=button_text,
            width=220,
            height=40,
            corner_radius=8,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=button_color,
            hover_color=button_hover,
            text_color="#FFFFFF",
            command=command,
        )
        action_btn.pack(side="bottom", pady=(0, 22))

        return box

    def _launch_module(self, folder_name: str, script_name: str):
        module_dir = os.path.join(self.app_root, folder_name)
        script_path = os.path.join(module_dir, script_name)

        if not os.path.isfile(script_path):
            self.status_lbl.configure(
                text=f"❌ Modül bulunamadı: {folder_name}/{script_name}",
                text_color="#EF4444",
            )
            return

        self.status_lbl.configure(
            text=f"⏳ {folder_name} başlatılıyor...",
            text_color="#475569",
        )
        self.update_idletasks()

        try:
            proc = subprocess.Popen(
                [sys.executable, script_path, "--from-main"],
                cwd=module_dir,
            )
            self._active_process = proc
        except Exception as exc:
            self.status_lbl.configure(
                text=f"❌ {folder_name} başlatılamadı: {exc}",
                text_color="#EF4444",
            )
            return

        # Alt modül açıkken ana ekranı gizle, kapanınca geri getir
        self.withdraw()
        threading.Thread(
            target=self._wait_for_module,
            args=(proc, folder_name),
            daemon=True,
        ).start()

    def _wait_for_module(self, proc: subprocess.Popen, folder_name: str):
        return_code = proc.wait()
        self.after(0, lambda: self._restore_window(folder_name, return_code))

    def _restore_window(self, folder_name: str, return_code: int):
        self._active_process = None
        self.deiconify()
        self.lift()
        self.focus_force()

        if return_code != 0:
            self.status_lbl.configure(
                text=f"⚠️ {folder_name} beklenmedik bir hata ile kapandı (kod: {return_code}).",
                text_color="#DC2626",
            )
        else:
            self.status_lbl.configure(text="", text_color="#475569")


if __name__ == "__main__":
    app = MainLauncherApp()
    app.mainloop()
